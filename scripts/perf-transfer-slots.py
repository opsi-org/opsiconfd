# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
Load test for depot_acquireTransferSlot against a real redis and database.
Not part of the test suite.

Every worker process runs the backend method in a thread pool of --threads threads
(like the executor workers of an opsiconfd worker process).
The latency of a call is measured from its (scheduled) arrival until it is completed,
so it includes the time a call waits for a free thread or for a lock.

The maximum number of slots of the test depot is higher than the number of calls.
Every call that returns retry_after is therefore a failed call (lock timeout in the old implementation).

Uses an own redis key prefix (default: opsiconfd_perftest) and creates a temporary depot, which is removed at the end.
Connections are configured like opsiconfd does (OPSICONFD_REDIS_INTERNAL_URL, OPSICONFD_MYSQL_INTERNAL_URL, ...).

Examples:
uv run scripts/perf-transfer-slots.py
uv run scripts/perf-transfer-slots.py --calls 2000 --workers 8 --threads 16 --background-keys 44000
uv run scripts/perf-transfer-slots.py --calls 600 --rate 60
"""

import argparse
import multiprocessing
import os
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

SCRIPT_ARGS = sys.argv[1:]
os.environ.setdefault("OPSICONFD_REDIS_PREFIX", "opsiconfd_perftest")
# opsiconfd parses sys.argv on import
sys.argv = [sys.argv[0], "status"]

from opsi.opsi.service.model.object import OpsiDepotserver, generate_opsi_host_key

from opsiconfd import contextvar_client_session
from opsiconfd.backend import get_unprotected_backend
from opsiconfd.backend.rpc.depot import TRANSFER_SLOT_CONFIGS, TransferSlotType
from opsiconfd.config import config
from opsiconfd.redis import redis_client

DEPOT_ID = "depot-perftest-transfer-slot.opsi.test"
SLOT_CONFIG_ID = TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC]


def run_worker(worker_num: int, calls: int, threads: int, rate: float, barrier: Any, queue: Any, release: bool) -> None:
	backend = get_unprotected_backend()
	redis_client(test_connection=True)
	results: list[tuple[float, bool]] = []
	slots: list[tuple[str, str]] = []

	def call(arrival: float, num: int) -> None:
		contextvar_client_session.set(object())  # ty: ignore[invalid-argument-type]
		host = f"client-{worker_num}-{num}.perftest.opsi.test"
		try:
			slot = backend.depot_acquireTransferSlot(depot=DEPOT_ID, host=host)
			failed = slot.retry_after is not None
			if not failed:
				slots.append((host, str(slot.slot_id)))
		except Exception as err:
			print(f"Call failed: {err!r}", file=sys.stderr)
			failed = True
		results.append((time.perf_counter() - arrival, failed))

	with ThreadPoolExecutor(max_workers=threads) as executor:
		# Warm up connections, threads and caches
		executor.submit(call, time.perf_counter(), -1).result()
		results.clear()
		slots.clear()
		barrier.wait()
		start = time.perf_counter()
		for num in range(calls):
			arrival = start + (num / rate if rate else 0.0)
			delay = arrival - time.perf_counter()
			if delay > 0:
				time.sleep(delay)
			executor.submit(call, arrival, num)
	wall = time.perf_counter() - start

	if release:
		contextvar_client_session.set(object())  # ty: ignore[invalid-argument-type]
		for host, slot_id in slots:
			backend.depot_releaseTransferSlot(depot=DEPOT_ID, host=host, slot_id=slot_id)
	queue.put((results, wall))


def percentile(values: list[float], percent: float) -> float:
	values = sorted(values)
	return values[min(len(values) - 1, int(len(values) * percent / 100))]


def main() -> int:
	parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
	parser.add_argument("--calls", type=int, default=500, help="Total number of acquire calls (default: 500)")
	parser.add_argument("--workers", type=int, default=4, help="Number of worker processes (default: 4)")
	parser.add_argument("--threads", type=int, default=16, help="Threads per worker process, like executor-workers (default: 16)")
	parser.add_argument("--rate", type=float, default=0.0, help="Total calls per second. Default: all calls at once")
	parser.add_argument("--background-keys", type=int, default=44000, help="Number of unrelated redis keys (default: 44000)")
	parser.add_argument("--repeat", type=int, default=1, help="Number of runs (default: 1)")
	parser.add_argument("--max-median-ms", type=float, default=50.0)
	parser.add_argument("--max-p99-ms", type=float, default=500.0)
	args = parser.parse_args(SCRIPT_ARGS)

	backend = get_unprotected_backend()
	redis = redis_client(test_connection=True)
	prefix = config.redis_key("perftest-filler")
	slot_prefix = config.redis_key("slot")
	print(f"redis prefix: {config.redis_prefix}, opsiconfd: {os.path.dirname(sys.modules['opsiconfd'].__file__ or '')}")

	def cleanup_redis() -> None:
		for pattern in (f"{prefix}:*", f"{slot_prefix}:{DEPOT_ID}:*", f"{config.redis_key('locks')}:transfer-slot-*"):
			for key in redis.scan_iter(pattern, count=1000):
				redis.delete(key)

	cleanup_redis()
	config_created = not backend.config_getIdents(id=SLOT_CONFIG_ID)
	if config_created:
		backend.config_create(id=SLOT_CONFIG_ID, defaultValues=[1000])
	backend.host_createObjects([OpsiDepotserver(id=DEPOT_ID, opsiHostKey=generate_opsi_host_key())])
	backend.configState_create(configId=SLOT_CONFIG_ID, objectId=DEPOT_ID, values=[args.calls * 2 + 10])

	exit_code = 0
	try:
		with redis.pipeline(transaction=False) as pipe:
			for num in range(args.background_keys):
				pipe.set(f"{prefix}:{num}", "x", ex=3600)
			pipe.execute()
		print(f"redis keys: {redis.dbsize()}")

		ctx = multiprocessing.get_context("spawn")
		for run in range(1, args.repeat + 1):
			barrier = ctx.Barrier(args.workers)
			queue = ctx.Queue()
			per_worker = [args.calls // args.workers + (1 if num < args.calls % args.workers else 0) for num in range(args.workers)]
			processes = [
				ctx.Process(
					target=run_worker,
					args=(num, per_worker[num], args.threads, args.rate / args.workers, barrier, queue, True),
				)
				for num in range(args.workers)
			]
			for process in processes:
				process.start()
			outputs = [queue.get(timeout=1800) for _ in processes]
			for process in processes:
				process.join()

			latencies_ms = [latency * 1000 for results, _ in outputs for latency, _ in results]
			failed = sum(1 for results, _ in outputs for _, failed in results if failed)
			wall = max(wall for _, wall in outputs)
			median = statistics.median(latencies_ms)
			p99 = percentile(latencies_ms, 99)
			print(
				f"run {run}: calls={len(latencies_ms)} failed(retry_after/lock timeout/error)={failed} wall={wall:.2f}s "
				f"throughput={len(latencies_ms) / wall:.0f}/s median={median:.1f}ms p90={percentile(latencies_ms, 90):.1f}ms "
				f"p99={p99:.1f}ms max={max(latencies_ms):.1f}ms"
			)
			ok = failed == 0 and median < args.max_median_ms and p99 < args.max_p99_ms
			print(
				f"run {run}: target (median < {args.max_median_ms}ms, p99 < {args.max_p99_ms}ms, no failures): {'OK' if ok else 'MISSED'}"
			)
			exit_code = exit_code or (0 if ok else 1)
	finally:
		cleanup_redis()
		backend.configState_delete(configId=SLOT_CONFIG_ID, objectId=DEPOT_ID)
		backend.host_deleteObjects([OpsiDepotserver(id=DEPOT_ID)])
		if config_created:
			backend.config_delete(id=SLOT_CONFIG_ID)
	return exit_code


if __name__ == "__main__":
	sys.exit(main())
