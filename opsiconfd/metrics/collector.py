# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
metrics.collector
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import psutil
from opsi.time import unix_timestamp
from redis import ResponseError
from starlette.concurrency import run_in_threadpool

from opsiconfd.backend.mysql import MySQLConnection
from opsiconfd.backend.rpc.depot import TRANSFER_SLOT_COUNT_SCRIPT, TransferSlotType, transfer_slot_redis_key
from opsiconfd.config import config, get_server_role
from opsiconfd.logging import get_logger
from opsiconfd.metrics.metric import AggregationType, DepotMetric, Metric, NodeMetric, SystemMetric, WorkerMetric, ZeroIfMissingType
from opsiconfd.metrics.registry import MetricsRegistry
from opsiconfd.redis import async_eval_script, async_redis_client

if TYPE_CHECKING:
	from opsiconfd.messagebus.websocket import MessagebusWebsocketStatistics
	from opsiconfd.worker import Worker

logger = get_logger("opsiconfd.metrics")


class MetricsCollector:
	_metric_type = Metric

	def __init__(self) -> None:
		self._interval = 5
		self._values_lock = asyncio.Lock()
		self._last_timestamp = 0
		self._should_stop = False
		self._labels: dict[str, str] = {}
		self._metrics: dict[str, Metric] = {m.id: m for m in MetricsRegistry().get_metrics(self._metric_type)}
		self._values: dict[str, dict[int, Any]] = {metric_id: {} for metric_id in self._metrics}
		self._missing_metric_ids: list[str] = []
		self._enabled = config.collect_metrics

	def stop(self) -> None:
		self._should_stop = True

	async def _fetch_values(self) -> None:
		pass

	async def add_value(self, metric_id: str, value: float, timestamp: int | None = None) -> None:
		if metric_id not in self._metrics:
			return

		timestamp = timestamp or int(unix_timestamp(millis=True))

		logger.trace("add_value metric_id=%r, value=%r, timestamp=%r", metric_id, value, timestamp)

		async with self._values_lock:
			self._values[metric_id][timestamp] = value

	async def _write_values_to_redis(self) -> None:
		timestamp = int(unix_timestamp(millis=True))

		values: dict[str, list[float]] = {}
		# lock self._values as short as possible, to not block add_value
		async with self._values_lock:
			for metric_id, tspvals in self._values.items():
				values[metric_id] = [tspvals.pop(tsp) for tsp in list(tspvals) if tsp <= timestamp]

		cmds = []
		for metric_id, metric in self._metrics.items():
			vals = values.get(metric_id, [])
			value = sum(vals)
			count = len(vals)

			if count == 0:
				if metric.zero_if_missing == ZeroIfMissingType.NONE:
					continue
				if metric.zero_if_missing == ZeroIfMissingType.ONE:
					if metric_id in self._missing_metric_ids:
						# Marked as missing, a zero was inserted before, nothing to do
						continue
					# Mark as missing and insert one zero
					self._missing_metric_ids.append(metric_id)
				# If zero_if_missing == ZeroIfMissingType.CONTINUOUS always insert a zero
			else:
				if metric_id in self._missing_metric_ids:
					# Marked as missing, insert a zero before adding new values
					# because gaps in diagrams will be conneced with straight lines.
					last_timestamp = timestamp - self._interval * 1000
					cmds.append(self._redis_ts_cmd(metric, "ADD", 0, last_timestamp, **self._labels))
					self._missing_metric_ids.remove(metric_id)

			if metric.aggregation == AggregationType.AVG and count > 0:
				value /= count

			cmd = self._redis_ts_cmd(metric, "ADD", value, timestamp, **self._labels)
			logger.trace("Redis ts cmd %s", cmd)
			cmds.append(cmd)

		try:
			await self._execute_redis_command(*cmds)
		except ResponseError as err:
			if str(err).lower().startswith("unknown command"):
				logger.error("RedisTimeSeries module missing, metrics collector ending")
				self.stop()
			logger.error("%s while executing redis commands: %s", err, cmds, exc_info=True)

	async def main_loop(self) -> None:
		while True:
			if self._enabled:
				try:
					await self._fetch_values()
					await self._write_values_to_redis()
				except Exception as err:
					logger.error(err, exc_info=True)
			for _ in range(self._interval):
				if self._should_stop:
					return
				await asyncio.sleep(1)

	@staticmethod
	def _redis_ts_cmd(metric: Metric, cmd: str, value: float, timestamp: int | None = None, **labels: str) -> str:
		timestamp_str: str = str(timestamp or "*")
		# ON_DUPLICATE SUM needs Redis Time Series >= 1.4.6
		if cmd == "ADD":
			ts_cmd = [
				"TS.ADD",
				metric.get_redis_key(**labels),
				timestamp_str,
				value,
				"RETENTION",
				metric.retention,
				"ON_DUPLICATE",
				"SUM",
				"LABELS",
			]
		elif cmd == "INCRBY":
			ts_cmd = [
				"TS.INCRBY",
				metric.get_redis_key(**labels),
				value,
				timestamp_str,
				"RETENTION",
				metric.retention,
				"ON_DUPLICATE",
				"SUM",
				"LABELS",
			]
		else:
			raise ValueError(f"Invalid command {cmd}")
		return " ".join([str(x) for x in ts_cmd] + [p for pairs in labels.items() for p in pairs])

	@staticmethod
	async def _execute_redis_command(*cmd: str) -> Any:
		def str_cmd(cmd_obj: Any) -> str:
			if isinstance(cmd_obj, list):
				return " ".join([str(x) for x in cmd_obj])
			return cmd_obj

		redis = await async_redis_client()
		if len(cmd) == 1:
			return await redis.execute_command(str_cmd(cmd[0]))

		async with redis.pipeline(transaction=False) as pipe:
			for a_cmd in cmd:
				a_cmd = str_cmd(a_cmd)
				logger.trace("Adding redis command to pipe: %s", a_cmd)
				await pipe.execute_command(a_cmd)
			logger.trace("Executing redis pipe (%d commands)", len(cmd))
			return await pipe.execute()


class NodeMetricsCollector(MetricsCollector):
	_metric_type = NodeMetric

	def __init__(self) -> None:
		super().__init__()

		self._labels = {"node_name": config.node_name}
		self._net_interface = "lo"
		for iface in psutil.net_if_addrs():
			if iface != "lo":
				self._net_interface = iface
				break
		self._last_bytes_sent = 0
		self._last_bytes_recv = 0
		self._last_redis_cpu_time: float | None = None  # CPU time sys + user, expressed in seconds, as reported by the getrusage() call
		self._is_config_server = get_server_role() == "configserver"
		if self._is_config_server:
			self._last_mysql_queries: int | None = None
			self._mysql: MySQLConnection | None = None

	def _get_mysql_connection(self) -> MySQLConnection | None:
		if self._mysql:
			return self._mysql
		try:
			self._mysql = MySQLConnection()
			self._mysql.connect(read_tables=False)
		except Exception as err:
			logger.debug("Failed to connect to MySQL: %s", err)
			self._mysql = None
		return None

	def _get_mysql_metrics(self, queries: bool, processes: bool) -> tuple[int, int]:
		num_queries = 0
		num_processes = 0
		mysql = self._get_mysql_connection()
		if mysql:
			with mysql.session() as session:
				try:
					if queries:
						res = session.execute("SHOW STATUS LIKE 'Queries'").fetchone()
						sum_queries = max(int(res[1] if res else 0), 0)
						logger.trace("MySQL Queries status: %r", num_queries)
						if self._last_mysql_queries is None:
							# First run, just store the value
							self._last_mysql_queries = sum_queries
						else:
							num_queries = max(sum_queries - self._last_mysql_queries, 0)
							self._last_mysql_queries = sum_queries

					if processes:
						res = session.execute(
							"SELECT COUNT(*) FROM information_schema.processlist WHERE user = :username and Command = 'Query'",
							params={"username": mysql.username},
						).fetchone()
						num_processes = max(int(res[0] if res else 0), 0)
						logger.trace("Running MySQL processes: %r", num_processes)

				except Exception as err:
					logger.warning("Failed to get MySQL metrics: %s", err)
		return num_queries, num_processes

	async def _get_redis_metrics(self) -> None:
		redis_connections = "node:avg_redis_connections" in self._metrics
		redis_memory_used = "node:avg_redis_memory_used" in self._metrics
		redis_cpu_time = "node:avg_redis_cpu_time" in self._metrics
		if not (redis_connections or redis_memory_used or redis_cpu_time):
			return

		redis = await async_redis_client()

		if redis_connections:
			info = await redis.info("clients")
			await self.add_value("node:avg_redis_connections", info["connected_clients"])

		if redis_memory_used:
			info = await redis.info("memory")
			await self.add_value("node:avg_redis_memory_used", info["used_memory"])

		if redis_cpu_time:
			info = await redis.info("cpu")
			cur_redis_cpu_time = max(info["used_cpu_sys"] + info["used_cpu_user"], 0.0)
			redis_cpu_time_diff: float | None = None
			if self._last_redis_cpu_time is not None:
				redis_cpu_time_diff = cur_redis_cpu_time - self._last_redis_cpu_time
				if redis_cpu_time_diff < 0:
					# Counter was reset (Redis restarted), CPU time since restart is the best estimate
					redis_cpu_time_diff = cur_redis_cpu_time
			self._last_redis_cpu_time = cur_redis_cpu_time
			if redis_cpu_time_diff is not None:
				await self.add_value("node:avg_redis_cpu_time", redis_cpu_time_diff)

	async def _fetch_values(self) -> None:
		if "node:avg_load" in self._metrics:
			await self.add_value("node:avg_load", psutil.getloadavg()[0])

		if "node:sum_network_bits_sent" in self._metrics or "node:sum_network_bits_received" in self._metrics:
			stats = (await run_in_threadpool(psutil.net_io_counters, pernic=True, nowrap=True)).get(self._net_interface)  # ty: ignore[missing-union-attribute]
			if stats:
				if self._last_bytes_sent:
					await self.add_value("node:sum_network_bits_sent", (stats.bytes_sent - self._last_bytes_sent) * 8)
				if self._last_bytes_recv:
					await self.add_value("node:sum_network_bits_received", (stats.bytes_recv - self._last_bytes_recv) * 8)
				self._last_bytes_sent = stats.bytes_sent
				self._last_bytes_recv = stats.bytes_recv
			else:
				logger.warning("No network stats for interface %r", self._net_interface)

		await self._get_redis_metrics()

		if self._is_config_server:
			mysql_queries = "node:avg_mysql_queries" in self._metrics
			mysql_processes = "node:avg_mysql_processes" in self._metrics
			if mysql_processes or mysql_queries:
				num_queries, num_processes = await run_in_threadpool(self._get_mysql_metrics, mysql_queries, mysql_processes)
				if mysql_processes:
					await self.add_value("node:avg_mysql_processes", num_processes)
				if mysql_queries:
					await self.add_value("node:avg_mysql_queries", num_queries)


class DepotMetricsCollector(MetricsCollector):
	_metric_type = DepotMetric

	def __init__(self, depot_id: str) -> None:
		super().__init__()
		self._interval = 30
		self._depot_id = depot_id
		self._labels = {"depot_id": depot_id}

	async def _fetch_values(self) -> None:
		if "depot:avg_product_data_transfer_slots" in self._metrics:
			redis = await async_redis_client()
			keys = [transfer_slot_redis_key(self._depot_id, slot_type) for slot_type in TransferSlotType]
			used_slots = await async_eval_script(redis, TRANSFER_SLOT_COUNT_SCRIPT, keys)
			await self.add_value("depot:avg_product_data_transfer_slots", used_slots)


class SystemMetricsCollector(MetricsCollector):
	"""Collect metrics that apply to the complete opsi system."""

	_metric_type = SystemMetric

	def __init__(self) -> None:
		"""Initialize the system metrics collector."""
		super().__init__()
		self._interval = 60
		self._mysql: MySQLConnection | None = None

	def _get_mysql_connection(self) -> MySQLConnection:
		"""Return a connected MySQL client."""
		if not self._mysql:
			self._mysql = MySQLConnection()
			self._mysql.connect(read_tables=False)
		return self._mysql

	def _get_product_action_request_count(self) -> int:
		"""Return the number of pending product action requests."""
		with self._get_mysql_connection().session() as session:
			result = session.execute(
				"SELECT COUNT(*) FROM `PRODUCT_ON_CLIENT` WHERE `actionRequest` IS NOT NULL AND `actionRequest` NOT IN ('', 'none')"
			).fetchone()
		return max(int(result[0] if result else 0), 0)

	async def _fetch_values(self) -> None:
		"""Fetch enabled system metric values."""
		if "system:avg_product_action_requests" in self._metrics:
			count = await run_in_threadpool(self._get_product_action_request_count)
			await self.add_value("system:avg_product_action_requests", count)


statistics: MessagebusWebsocketStatistics | None = None


class WorkerMetricsCollector(MetricsCollector):
	_metric_type = WorkerMetric

	def __init__(self, worker: Worker) -> None:
		super().__init__()
		self._labels = {"node_name": worker.node_name, "worker_num": str(worker.worker_num)}
		self._worker = worker
		self._proc: psutil.Process | None = None
		self._last_messagebus_messages_sent = 0
		self._last_messagebus_messages_received = 0

		global statistics

		from opsiconfd.messagebus.websocket import statistics

	@property
	def worker_num(self) -> int:
		return self._worker.worker_num

	async def _fetch_values(self) -> None:
		if not self._proc:
			self._proc = psutil.Process()

		for metric_id, value in (
			("worker:avg_mem_allocated", self._proc.memory_info().rss),
			("worker:avg_cpu_percent", self._proc.cpu_percent()),
			("worker:avg_thread_number", self._proc.num_threads()),
			("worker:avg_filehandle_number", self._proc.num_fds()),
			("worker:avg_connection_number", self._worker.get_connection_count()),
		):
			# Do not add 0-values
			if value:
				await self.add_value(metric_id, value)

		assert statistics

		if "worker:sum_messagebus_messages_sent" in self._metrics:
			value = statistics.messages_sent - self._last_messagebus_messages_sent
			if value:
				await self.add_value("worker:sum_messagebus_messages_sent", value)
				self._last_messagebus_messages_sent = statistics.messages_sent

		if "worker:sum_messagebus_messages_received" in self._metrics:
			value = statistics.messages_received - self._last_messagebus_messages_received
			if value:
				await self.add_value("worker:sum_messagebus_messages_received", value)
				self._last_messagebus_messages_received = statistics.messages_received
