# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
Test opsiconfd.manager
"""

import asyncio
import os
import signal
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager
from unittest.mock import patch

import psutil
import pytest

from opsiconfd.manager import Manager, WorkerManager, WorkerState
from opsiconfd.redis import redis_client

from .utils import (  # noqa: F401
	UnprotectedBackend,
	backend,
	clean_health_check_cache,
	clean_redis,
	get_config,
	sync_clean_health_check_cache,
	sync_clean_redis,
)


@contextmanager
def run_manager(interval: None | int = None) -> Generator[Manager]:
	with (
		patch("opsiconfd.manager.WorkerManager.run", lambda *args, **kwargs: None),
		patch("opsiconfd.manager.init_logging", lambda *args, **kwargs: None),
		patch("opsiconfd.manager.register_opsi_services", lambda *args, **kwargs: asyncio.sleep(0.1)),
		patch("opsiconfd.manager.unregister_opsi_services", lambda *args, **kwargs: asyncio.sleep(0.1)),
	):
		Manager.reset_singleton()
		man = Manager()
		if interval is not None:
			man._interval = interval
		man.run()
		try:
			yield man
		finally:
			man.stop()
			Manager.reset_singleton()


def test_manager_signals() -> None:
	# signal_handler is replaced in conftest
	with run_manager() as manager:
		test_reload = False
		test_stop = ""

		def reload(self) -> None:
			nonlocal test_reload
			test_reload = True

		def stop(self, force: bool = False) -> None:
			nonlocal test_stop
			test_stop = "force" if force else "normal"

		with patch("opsiconfd.manager.Manager.reload", reload), patch("opsiconfd.manager.WorkerManager.stop", stop):
			manager._last_reload = 0
			manager.orig_signal_handler(signal.SIGHUP, None)  # ty: ignore[missing-attribute]
			assert test_reload is True

			test_reload = False
			manager._last_reload = int(time.time())
			manager.orig_signal_handler(signal.SIGHUP, None)  # ty: ignore[missing-attribute]
			assert test_reload is False

			manager.orig_signal_handler(signal.SIGKILL, None)  # ty: ignore[missing-attribute]
			assert manager._should_stop is True
			assert test_stop == "normal"
			time.sleep(0.1)
			manager.orig_signal_handler(signal.SIGKILL, None)  # ty: ignore[missing-attribute]
			assert manager._should_stop is True
			assert test_stop == "force"


@pytest.mark.parametrize("cert_changed", (False, True))
def test_check_server_cert(cert_changed: bool) -> None:
	with run_manager():
		test_restarted = False

		def restart_workers(self: WorkerManager) -> None:
			nonlocal test_restarted
			test_restarted = True

		with (
			patch("opsiconfd.manager.WorkerManager.restart_workers", restart_workers),
			patch("opsiconfd.manager.setup_ssl", lambda: cert_changed),
			get_config({"ssl_server_cert_check_interval": 0.00001}),
		):
			time.sleep(2)
			assert test_restarted == cert_changed


def test_run_health_check(clean_health_check_cache: None) -> None:  # noqa: F811
	for _ in range(3):
		with get_config({"health-check-interval": 1}), run_manager(interval=2) as man:
			keys = redis_client().keys("*checkcache*")
			assert not keys

			last_health_check_time = man._health_check_time
			deadline = time.monotonic() + 30
			while man._health_check_time == last_health_check_time and time.monotonic() < deadline:
				time.sleep(0.1)
			assert man._health_check_time > last_health_check_time
			keys = redis_client().keys("*checkcache*")
			assert keys

		sync_clean_health_check_cache()
		time.sleep(1)


def test_worker_manager_and_workers() -> None:
	def wait_for_workers_running(worker_manager: WorkerManager, count: int, timeout: int = 10) -> None:
		for _ in range(timeout):
			if len(worker_manager.workers) == count:
				num_running = 0
				for worker in worker_manager.workers.values():
					if worker.worker_state == WorkerState.RUNNING:
						try:
							proc = psutil.Process(worker.pid)
						except psutil.NoSuchProcess:
							continue
						if proc.is_running():
							num_running += 1
				if num_running == count:
					return
			time.sleep(1)
		raise RuntimeError("Timed out while waiting for workers")

	redis = redis_client()
	with get_config({"port": 4444, "workers": 2}) as config:
		worker_manager = WorkerManager()
		worker_manager.init_logging = lambda *args: None
		worker_manager.worker_restart_gap = 0.0
		worker_manager.worker_check_interval = 2.0
		worker_manager_thread = threading.Thread(target=worker_manager.run, daemon=True)
		worker_manager_thread.start()
		try:
			wait_for_workers_running(worker_manager, count=2)

			# Assert startup phase not yet set to completed
			assert not worker_manager.startup_completed.is_set()
			worker_manager.startup_completed.wait(worker_manager.startup_time + 10)
			# Assert startup phase set to completed
			assert worker_manager.startup_completed.is_set()

			assert len(worker_manager.workers) == 2
			assert worker_manager.workers[f"{worker_manager.node_name}:1"].worker_num == 1
			assert worker_manager.workers[f"{worker_manager.node_name}:2"].worker_num == 2
			pid1 = worker_manager.workers[f"{worker_manager.node_name}:1"].pid
			pid2 = worker_manager.workers[f"{worker_manager.node_name}:2"].pid
			proc1 = psutil.Process(pid1)
			proc2 = psutil.Process(pid2)
			assert proc1.is_running()
			assert proc2.is_running()

			data = {
				k.decode("utf-8"): v.decode("utf-8")
				for k, v in redis.hgetall(f"{config.redis_key('state')}:workers:{worker_manager.node_name}:1").items()
			}
			assert data["worker_num"] == "1"
			assert data["node_name"] == worker_manager.node_name
			assert data["pid"] == str(pid1)
			data = {
				k.decode("utf-8"): v.decode("utf-8")
				for k, v in redis.hgetall(f"{config.redis_key('state')}:workers:{worker_manager.node_name}:2").items()
			}
			assert data["worker_num"] == "2"
			assert data["node_name"] == worker_manager.node_name
			assert data["pid"] == str(pid2)

			# Kill worker process
			os.kill(pid1, signal.SIGKILL)
			for _ in range(10):
				if not proc1.is_running():
					break
				time.sleep(1)

			assert not proc1.is_running()
			assert proc2.is_running()

			# Assert that worker state gets deleted
			state_deleted = False
			for _ in range(50):
				state_deleted = not redis.exists(f"{config.redis_key('state')}:workers:{worker_manager.node_name}:1")
				if state_deleted:
					break
				time.sleep(0.1)
			assert state_deleted

			# Assert that worker process is restarted with new pid
			wait_for_workers_running(worker_manager, count=2)
			assert worker_manager.workers[f"{worker_manager.node_name}:1"].pid != pid1
			assert worker_manager.workers[f"{worker_manager.node_name}:2"].pid == pid2
			pid1 = worker_manager.workers[f"{worker_manager.node_name}:1"].pid
			pid2 = worker_manager.workers[f"{worker_manager.node_name}:2"].pid
			proc1 = psutil.Process(pid1)
			proc2 = psutil.Process(pid2)
			assert proc1.is_running()
			assert proc2.is_running()

			data = {}
			for _ in range(10):
				data = {
					k.decode("utf-8"): v.decode("utf-8")
					for k, v in redis.hgetall(f"{config.redis_key('state')}:workers:{worker_manager.node_name}:1").items()
				}
				if data.get("worker_num"):
					break
				time.sleep(1)

			assert data["worker_num"] == "1"
			assert data["node_name"] == worker_manager.node_name
			assert data["pid"] == str(pid1)

			for _ in range(10):
				data = {
					k.decode("utf-8"): v.decode("utf-8")
					for k, v in redis.hgetall(f"{config.redis_key('state')}:workers:{worker_manager.node_name}:2").items()
				}
				if data.get("worker_num"):
					break
				time.sleep(1)

			assert data["worker_num"] == "2"
			assert data["node_name"] == worker_manager.node_name
			assert data["pid"] == str(pid2)

			# Restart workers
			worker_manager.restart_workers(wait=True)
			for _ in range(10):
				if not proc1.is_running() and not proc2.is_running():
					break
				time.sleep(1)
			assert not proc1.is_running()
			assert not proc2.is_running()

			# Assert that worker processes are restarted with new pid
			wait_for_workers_running(worker_manager, count=2)
			time.sleep(2)

			assert worker_manager.workers[f"{worker_manager.node_name}:1"].pid != pid1
			assert worker_manager.workers[f"{worker_manager.node_name}:2"].pid != pid2
			pid1 = worker_manager.workers[f"{worker_manager.node_name}:1"].pid
			pid2 = worker_manager.workers[f"{worker_manager.node_name}:2"].pid

			data = {
				k.decode("utf-8"): v.decode("utf-8")
				for k, v in redis.hgetall(f"{config.redis_key('state')}:workers:{worker_manager.node_name}:1").items()
			}
			assert data["worker_num"] == "1"
			assert data["node_name"] == worker_manager.node_name
			assert data["pid"] == str(pid1)
			data = {
				k.decode("utf-8"): v.decode("utf-8")
				for k, v in redis.hgetall(f"{config.redis_key('state')}:workers:{worker_manager.node_name}:2").items()
			}
			assert data["worker_num"] == "2"
			assert data["node_name"] == worker_manager.node_name
			assert data["pid"] == str(pid2)

		finally:
			worker_manager.stop()
			worker_manager_thread.join()


def test_check_modules(backend: UnprotectedBackend) -> None:  # noqa: F811
	scalability_available = "scalability1" in backend.backend_getLicensingInfo()["available_modules"]
	with get_config({"port": 4444, "workers": 2, "log_mode": "local"}) as config:
		worker_manager = WorkerManager()
		worker_manager.check_modules()
		if scalability_available:
			assert config.workers == 2
		else:
			assert config.workers == 1
