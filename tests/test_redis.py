# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
redis tests
"""

import asyncio
import re
import time
from datetime import UTC, datetime
from random import randbytes
from threading import Thread
from unittest.mock import patch

import pytest

from opsiconfd.metrics.collector import NodeMetricsCollector
from opsiconfd.metrics.metric import AggregationType, NodeMetric
from opsiconfd.metrics.registry import MetricsRegistry
from opsiconfd.metrics.statistics import setup_metric_downsampling
from opsiconfd.redis import (
	AsyncConnection,
	AsyncConnectionPool,
	AsyncRedis,
	Connection,
	ConnectionPool,
	Redis,
	async_delete_locks,
	async_delete_recursively,
	async_eval_script,
	async_get_redis_info,
	async_redis_client,
	async_redis_lock,
	decode_redis_result,
	delete_locks,
	delete_recursively,
	dump,
	eval_script,
	get_redis_connections,
	get_redis_version,
	pool_disconnect_connections,
	redis_client,
	redis_lock,
	redis_supports_xtrim_minid,
	restore,
)
from opsiconfd.utils import asyncio_create_task

from .utils import Config, config  # noqa: F401


def test_get_redis_connections(config: Config) -> None:  # noqa: F811
	key = config.redis_key("test_get_redis_connections")
	connections = get_redis_connections()

	client1 = redis_client()
	client2 = redis_client()

	def reader(client: Redis) -> None:
		client.xread(streams={key: "0"}, block=2000, count=1)

	Thread(target=reader, args=[client1], daemon=True).start()
	Thread(target=reader, args=[client2], daemon=True).start()

	time.sleep(1)

	new_connections = [c for c in get_redis_connections() if c not in connections]
	assert len(new_connections) == 2
	for con in new_connections:
		assert isinstance(con, Connection)

	time.sleep(3)
	new_connections = [c for c in get_redis_connections() if c not in connections]
	assert len(new_connections) == 0


async def test_get_async_redis_connections(config: Config) -> None:  # noqa: F811
	key = config.redis_key("test_get_async_redis_connections")
	connections = get_redis_connections()

	client1 = await async_redis_client()
	client2 = await async_redis_client()

	asyncio_create_task(client1.xread(streams={key: "0"}, block=2000, count=1))
	asyncio_create_task(client2.xread(streams={key: "0"}, block=2000, count=1))

	await asyncio.sleep(1)
	await pool_disconnect_connections(inuse_connections=False)

	new_connections = [c for c in get_redis_connections() if c not in connections]
	assert len(new_connections) == 2
	for con in new_connections:
		assert isinstance(con, AsyncConnection)

	await asyncio.sleep(3)
	new_connections = [c for c in get_redis_connections() if c not in connections]
	assert len(new_connections) == 0

	await pool_disconnect_connections(inuse_connections=True)
	assert len(get_redis_connections()) == 0


async def test_async_redis_pool(config: Config) -> None:  # noqa: F811
	base_key = config.redis_key()
	num_connections = 250
	pool: AsyncConnectionPool = (await async_redis_client()).connection_pool
	coroutines = []
	for _ in range(num_connections):
		redis = await async_redis_client()
		assert redis.connection_pool is pool
		coroutines.append(redis.get(base_key))

	assert len(await asyncio.gather(*coroutines)) == num_connections
	assert len(pool._in_use_connections) == 0

	connections = []
	for _ in range(num_connections):
		connections.append(await pool.get_connection())
	assert len(connections) == num_connections
	assert len(pool._in_use_connections) == num_connections

	await asyncio.gather(*[pool.release(con) for con in connections])
	assert len(pool._in_use_connections) == 0


def test_sync_redis_pool(config: Config) -> None:  # noqa: F811
	base_key = config.redis_key()
	num_connections = 250
	pool: ConnectionPool = redis_client().connection_pool

	for _ in range(num_connections):
		redis = redis_client()
		assert redis.connection_pool is pool
		redis.get(base_key)

	assert len(pool._in_use_connections) == 0

	connections = []
	for _ in range(num_connections):
		connections.append(pool.get_connection())
	assert len(connections) == num_connections
	assert len(pool._in_use_connections) == num_connections

	for con in connections:
		pool.release(con)
	assert len(pool._in_use_connections) == 0


async def test_async_redis_client(config: Config) -> None:  # noqa: F811
	base_key = config.redis_key()
	num_connections = 10
	pool = (await async_redis_client()).connection_pool
	assert len(pool._in_use_connections) == 0
	for _ in range(num_connections):
		client = await async_redis_client()
		assert client.connection_pool is pool
		await client.get(base_key)
		# Connection is released automatically
		assert len(pool._in_use_connections) == 0


def test_sync_redis_client(config: Config) -> None:  # noqa: F811
	base_key = config.redis_key()
	num_connections = 10
	redis_client()
	pool = redis_client().connection_pool
	assert len(pool._in_use_connections) == 0
	for _ in range(num_connections):
		client = redis_client()
		assert client.connection_pool is pool
		client.get(base_key)
		# Connection is released automatically
		assert len(pool._in_use_connections) == 0


async def test_async_redis_pipeline(config: Config) -> None:  # noqa: F811
	redis = await async_redis_client()
	async with redis.pipeline() as pipe:
		pipe.scan_iter(f"{config.redis_key()}:*", count=1000)
		await pipe.execute()


@pytest.mark.parametrize(
	"piped",
	(False, True),
)
async def test_async_delete_recursively(config: Config, piped: bool) -> None:  # noqa: F811
	client = await async_redis_client()
	base_key = config.redis_key("delete_recursively")
	for idx in range(10):
		for idx2 in range(5):
			await client.set(f"{base_key}:{idx}:{idx2}", b"test")

	keys = [k async for k in client.scan_iter(f"{base_key}:*", count=1000)]
	assert len(keys) == 50

	await async_delete_recursively(base_key, piped=piped)

	keys = [k async for k in client.scan_iter(f"{base_key}:*", count=1000)]
	assert len(keys) == 0


@pytest.mark.parametrize(
	"piped",
	(False, True),
)
def test_delete_recursively(config: Config, piped: bool) -> None:  # noqa: F811
	client = redis_client()
	base_key = config.redis_key("delete_recursively")
	for idx in range(10):
		for idx2 in range(5):
			client.set(f"{base_key}:{idx}:{idx2}", b"test")

	keys = list(client.scan_iter(f"{base_key}:*", count=1000))
	assert len(keys) == 50

	delete_recursively(base_key, piped=piped)

	keys = list(client.scan_iter(f"{base_key}:*", count=1000))
	assert len(keys) == 0


def test_redis_lock(config: Config) -> None:  # noqa: F811
	lock_name = "test-lock"
	redis_key = f"{config.redis_key('locks')}:{lock_name}"

	client = redis_client()
	assert not client.get(redis_key)

	with redis_lock(lock_name, acquire_timeout=1.0):
		# Lock acquired
		assert client.get(redis_key)
		with pytest.raises(TimeoutError):
			# Lock cannot be acquired twice => TimeoutError
			with redis_lock(lock_name, acquire_timeout=2.0):
				time.sleep(3.0)

	assert not client.get(redis_key)

	with redis_lock(lock_name, acquire_timeout=1.0, lock_timeout=2.0):
		# Lock acquired, lock will be auto removed from redis after 2 seconds
		time.sleep(3.0)
		assert not client.get(redis_key)
		with redis_lock(lock_name, acquire_timeout=1.0):
			time.sleep(1.0)

	assert not client.get(redis_key)


async def test_async_redis_lock(config: Config) -> None:  # noqa: F811
	lock_name = "test-lock"
	redis_key = f"{config.redis_key('locks')}:{lock_name}"
	client = await async_redis_client()

	assert not await client.get(redis_key)

	async with async_redis_lock("test-lock", acquire_timeout=1.0):
		# Lock acquired
		assert await client.get(redis_key)
		with pytest.raises(TimeoutError):
			# Lock cannot be acquired twice => TimeoutError
			async with async_redis_lock("test-lock", acquire_timeout=2.0):
				await asyncio.sleep(3.0)

	assert not await client.get(redis_key)

	async with async_redis_lock("test-lock", acquire_timeout=1.0, lock_timeout=2.0):
		# Lock acquired, lock will be auto removed from redis after 2 seconds
		await asyncio.sleep(3.0)
		assert not await client.get(redis_key)
		async with async_redis_lock("test-lock", acquire_timeout=3.0):
			await asyncio.sleep(1.0)

	assert not await client.get(redis_key)


def test_delete_redis_lock(config: Config) -> None:  # noqa: F811
	"""
	Test that redis_lock deletes the lock key after the lock is released.
	"""
	base_key = config.redis_key("locks")
	lock_names = ("test-lock1", "test-lock2", "test-lock3")
	client = redis_client()
	for lock_name in lock_names:
		assert not client.get(f"{base_key}:{lock_name}")

	with redis_lock("test-lock1", acquire_timeout=1.0), redis_lock("test-lock2", acquire_timeout=1.0):
		with redis_lock("test-lock3", acquire_timeout=1.0):
			# Locks acquired
			for lock_name in lock_names:
				assert client.get(f"{base_key}:{lock_name}")
			delete_locks("test-lock1", "test-lock3")
			assert not client.get(f"{base_key}:test-lock1")
			assert client.get(f"{base_key}:test-lock2")
			assert not client.get(f"{base_key}:test-lock3")
			delete_locks()
			assert not client.get(f"{base_key}:test-lock2")


async def test_async_delete_redis_lock(config: Config) -> None:  # noqa: F811
	"""
	Test that redis_lock deletes the lock key after the lock is released.
	"""
	base_key = config.redis_key("locks")
	lock_names = ("test-lock1", "test-lock2", "test-lock3")
	client = await async_redis_client()
	for lock_name in lock_names:
		assert not await client.get(f"{base_key}:{lock_name}")

	with redis_lock("test-lock1", acquire_timeout=1.0), redis_lock("test-lock2", acquire_timeout=1.0):
		with redis_lock("test-lock3", acquire_timeout=1.0):
			# Locks acquired
			for lock_name in lock_names:
				assert await client.get(f"{base_key}:{lock_name}")
			await async_delete_locks("test-lock1", "test-lock3")
			assert not await client.get(f"{base_key}:test-lock1")
			assert await client.get(f"{base_key}:test-lock2")
			assert not await client.get(f"{base_key}:test-lock3")
			await async_delete_locks()
			assert not await client.get(f"{base_key}:test-lock2")


async def test_dump_restore(config: Config) -> None:  # noqa: F811
	base_key = config.redis_key("dump_recursively")
	metric = NodeMetric(
		id="opsiconfd:pytest:metric",
		name="opsiconfd pytest metric",
		retention=24 * 3600 * 1000,
		grafana_config=None,
		downsampling=(
			("minute", 2 * 24 * 3600 * 1000, AggregationType.AVG),
			("hour", 60 * 24 * 3600 * 1000, AggregationType.AVG),
		),  # keep minutes longer
	)
	metric.redis_key_prefix = f"{base_key}:stats"
	metrics_registry = MetricsRegistry()
	metrics_registry.register(metric)
	setup_metric_downsampling()

	current_timestamp = 0

	def mock_unix_timestamp(millis: bool = False) -> int:
		# Return unix timestamp (UTC) in millis
		return current_timestamp

	collector = NodeMetricsCollector()
	with patch("opsiconfd.metrics.collector.unix_timestamp", mock_unix_timestamp):
		now_ts = int(datetime.now(tz=UTC).timestamp() * 1000)
		num_values = 7200
		start_ts = now_ts - num_values * 1000
		for val_num in range(num_values):
			current_timestamp = start_ts + val_num * 1000
			await collector.add_value(metric_id=metric.id, value=10.0)
			await collector._write_values_to_redis()

	await asyncio.sleep(1)
	rand = randbytes(3000)
	num1 = 30
	num2 = 30

	client = await async_redis_client()

	async def check_time_series(client: AsyncRedis) -> None:
		num_found = 0
		async for key_b in client.scan_iter(f"{base_key}:stats:*", count=1000):
			num_found += 1
			assert isinstance(key_b, bytes)
			key = key_b.decode("utf-8")
			result = decode_redis_result(await client.execute_command("TS.INFO", key))
			info = result if isinstance(result, dict) else dict(zip(result[::2], result[1::2], strict=True))
			# print(key, info)

			assert info["firstTimestamp"]
			if not key.endswith((":minute", ":hour")):
				assert len(info["rules"]) == 2
				destinations = info["rules"] if isinstance(info["rules"], dict) else [rule[0] for rule in info["rules"]]
				assert set(destinations) == {f"{key}:minute", f"{key}:hour"}

			cmd = ("TS.RANGE", key, start_ts, now_ts, "AGGREGATION", "avg", 1000)
			# print(cmd)
			vals = await client.execute_command(*cmd)
			# print(len(vals))
			if key.endswith(":hour"):
				assert len(vals) == 1
			elif key.endswith(":minute"):
				assert len(vals) in (118, 119)
			else:
				assert len(vals) == 7200
			assert float(vals[0][1]) == 10.0
			assert float(vals[-1][1]) == 10.0
		assert num_found == 3

	await check_time_series(client)

	for idx in range(num1):
		for idx2 in range(num2):
			ex = None if idx % 2 else 30
			await client.set(f"{base_key}:{idx}:{idx2}", rand, ex=ex)

	dumped_keys = list(dump(base_key, excludes=[f"{base_key}:1", f"{base_key}:2"]))
	assert len(dumped_keys) == (num1 - 2) * num2 + 3

	dumped_keys = list(dump(base_key))
	assert len(dumped_keys) == num1 * num2 + 3

	delete_recursively(base_key)

	restore(dumped_keys)
	setup_metric_downsampling()

	dumped_keys2 = list(dump(base_key))

	dumped_keys2.sort(key=lambda dk: dk.name)
	dumped_keys.sort(key=lambda dk: dk.name)
	assert len(dumped_keys2) == len(dumped_keys)
	for idx in range(len(dumped_keys)):
		assert dumped_keys2[idx].name == dumped_keys[idx].name
		assert dumped_keys2[idx].value == dumped_keys[idx].value
		if dumped_keys2[idx].expires is None:
			assert dumped_keys[idx].expires is None
		else:
			assert abs((dumped_keys2[idx].expires or 0) - (dumped_keys[idx].expires or 0)) < 3000

	await check_time_series(client)


def test_get_redis_version() -> None:
	ver = get_redis_version()
	assert re.match(r"\d+\.\d+\.\d+", ver)


@pytest.mark.parametrize(
	"redis_version, supports_xtrim_minid",
	(
		("5.9.1", False),
		("6.1.9", False),
		("6.2.0", True),
		("6.2", True),
		("6.3", True),
		("7", True),
		("7.0", True),
	),
)
def test_redis_supports_xtrim_minid(redis_version: str, supports_xtrim_minid: bool) -> None:
	with patch("opsiconfd.redis.get_redis_version", return_value=redis_version):
		redis_supports_xtrim_minid.cache_clear()
		assert redis_supports_xtrim_minid() == supports_xtrim_minid


async def test_async_get_redis_info_key_info(config: Config) -> None:  # noqa: F811
	redis = redis_client()
	prefix = config.redis_key("perftest-info")
	keys = [f"{config.redis_key('session')}:{prefix}-{num}" for num in range(700)]
	keys += [f"{prefix}:stream", f"{prefix}:string", f"{prefix}:hash"]
	try:
		with redis.pipeline(transaction=False) as pipe:
			for key in keys[:700]:
				pipe.hset(key, mapping={"a": "b"})
			pipe.xadd(f"{prefix}:stream", {"a": "1"})
			pipe.xadd(f"{prefix}:stream", {"a": "2"})
			pipe.set(f"{prefix}:string", "x" * 1000)
			pipe.hset(f"{prefix}:hash", mapping={"a": "b"})
			pipe.execute()

		info = await async_get_redis_info(await async_redis_client())

		# Compare with the values of the single commands
		expected = {"session": {"keys": 0, "memory": 0, "entries": 0}, "misc": {"keys": 0, "memory": 0, "entries": 0}}
		for key_b in redis.scan_iter(f"{config.redis_key()}:*", count=1000):
			key_type = "session" if key_b.decode().startswith(config.redis_key("session")) else "misc"
			if key_type == "misc" and not key_b.decode().startswith(prefix):
				continue
			expected[key_type]["keys"] += 1
			expected[key_type]["memory"] += redis.memory_usage(key_b) or 0
			try:
				expected[key_type]["entries"] += redis.xlen(key_b)
			except Exception:
				pass
		assert info["key_info"]["session"]["keys"] >= 700
		assert info["key_info"]["session"]["keys"] == expected["session"]["keys"]
		assert info["key_info"]["session"]["memory"] == expected["session"]["memory"]
		assert info["key_info"]["session"]["entries"] == expected["session"]["entries"] == 0
		assert info["key_info"]["misc"]["keys"] >= 3
		assert info["key_info"]["misc"]["entries"] >= 2
		assert info["key_info"]["misc"]["memory"] >= 1000
		assert info["slowlog"] is not None
	finally:
		redis.unlink(*keys)


async def test_eval_script() -> None:
	script = "return ARGV[1] .. ':' .. KEYS[1]"
	redis = redis_client()
	async_redis = await async_redis_client()
	redis.script_flush()

	# Script is not cached in redis (fallback to EVAL), afterwards EVALSHA is used
	assert eval_script(redis, script, ["key"], "arg") == b"arg:key"
	with patch.object(Redis, "eval", side_effect=AssertionError("EVAL used")):
		assert eval_script(redis, script, ["key"], "arg2") == b"arg2:key"

	await async_redis.script_flush()
	assert await async_eval_script(async_redis, script, ["key"], "arg") == b"arg:key"
	with patch.object(AsyncRedis, "eval", side_effect=AssertionError("EVAL used")):
		assert await async_eval_script(async_redis, script, ["key"], "arg2") == b"arg2:key"
