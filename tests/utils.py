# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test utils
"""

from __future__ import annotations

import asyncio
import contextvars
import io
import os
import socket
import struct
import sys
import time
import types
import zlib
from collections.abc import Callable, Generator
from contextlib import closing, contextmanager
from queue import Empty, Queue
from threading import Event, Thread
from typing import Any, Self
from unittest.mock import patch
from uuid import uuid4

import msgpack
import pytest
from anyio import EndOfStream
from fastapi.testclient import TestClient
from httpx._auth import BasicAuth
from httpx._models import Cookies
from httpx._types import AuthTypes
from opsi.logging import LOG_NONE, LOG_WARNING, get_logger, use_logging_config
from opsi.opsi.messagebus import Message
from opsi.opsi.service.model.object import LocalbootProduct, ProductOnDepot, deserialize, serialize
from starlette.testclient import WebSocketTestSession
from starlette.types import Receive, Scope, Send

from opsiconfd.application import app
from opsiconfd.application.main import BaseMiddleware
from opsiconfd.backend import get_unprotected_backend
from opsiconfd.backend.auth import RPCACE
from opsiconfd.backend.mysql import MySQLConnection
from opsiconfd.backend.rpc.main import ProtectedBackend, UnprotectedBackend
from opsiconfd.backend.rpc.obj_audit_hardware import get_audit_hardware_database_config
from opsiconfd.check.cache import check_cache_clear
from opsiconfd.check.common import check_manager
from opsiconfd.config import Config, OpsiConfig, get_configserver_id
from opsiconfd.config import config as _config
from opsiconfd.config import opsi_config as _opsi_config
from opsiconfd.main.opsiconfd import opsiconfd_main
from opsiconfd.manager import Manager
from opsiconfd.redis import async_redis_client, redis_client
from opsiconfd.session import session_manager
from opsiconfd.ssl import setup_opsi_ca, setup_server_cert
from opsiconfd.worker import Worker

ADMIN_USER = "adminuser"
ADMIN_PASS = "adminuser"

logger = get_logger()


class OpsiconfdTestClient(TestClient):
	def __init__(self) -> None:
		super().__init__(app, "https://opsiserver:4447")
		self.context: contextvars.Context | None = None
		self._address = ("127.0.0.1", 12345)
		self._username: str | None = None
		self._password: str | None = None

	def __enter__(self) -> Self:
		super().__enter__()
		return self

	@property
	def auth(self) -> tuple[str, str] | None:
		if self._username is None or self._password is None:
			return None
		return self._username, self._password

	@auth.setter
	def auth(self, auth: AuthTypes) -> None:
		if not isinstance(auth, tuple):
			raise TypeError("Auth type not supported")

		self._username = str(auth[0]) if auth[0] else None
		self._password = str(auth[1]) if auth[1] else None
		if self._username and self._password:
			self._auth = BasicAuth(self._username, self._password)
		else:
			self._auth = None

	def reset_cookies(self) -> None:
		self.cookies = Cookies()

	def set_client_address(self, host: str, port: int) -> None:
		self._address = (host, port)

	def get_client_address(self) -> tuple[str, int]:
		return self._address

	def jsonrpc20(self, method: str, params: dict[str, Any] | list[Any] | None = None, id: int | str | None = None) -> Any:
		params = serialize(params or {})
		rpc = {"jsonrpc": "2.0", "id": id or str(uuid4()), "method": method, "params": params}
		res = self.post("/rpc", json=rpc)
		res.raise_for_status()
		return deserialize(res.json(), deep=True)


@pytest.fixture()
def test_client() -> Generator[OpsiconfdTestClient]:
	client = OpsiconfdTestClient()

	def before_send(self: BaseMiddleware, scope: Scope, receive: Receive, send: Send) -> None:
		self._generate_default_headers()
		# Get the context out for later use
		client.context = contextvars.copy_context()

	def get_client_address(asgi_adapter: Any, scope: Scope) -> tuple[str, int]:
		return client.get_client_address()

	with (
		patch("opsiconfd.application.main.BaseMiddleware.get_client_address", get_client_address),
		patch("opsiconfd.application.main.BaseMiddleware.before_send", before_send),
	):
		session_manager.reset()
		yield client


@pytest.fixture
def config() -> Config:
	return _config


@contextmanager
def get_config(values: dict[str, Any] | list[str], with_env: bool = False) -> Generator[Config]:
	environ = os.environ.copy()
	conf = _config._config.__dict__.copy()
	args = _config._args.copy()
	sub_command = _config._sub_command
	try:
		if not with_env:
			for key in list(os.environ):
				if key.startswith("OPSICONFD_"):
					del os.environ[key]
		if isinstance(values, dict):
			for key in list(values):
				if key not in _config._config.__dict__:
					key2 = key.replace("-", "_")
					if key2 in _config._config.__dict__:
						values[key2] = values.pop(key)
			_config._config.__dict__.update(values)
			_config._post_process_config()
		else:
			_config._set_args(values)
			_config._parse_args()
		from opsiconfd.audit_log import audit_log_event_enabled

		audit_log_event_enabled.cache_clear()
		yield _config
	finally:
		_config._config.__dict__ = conf
		_config._args = args
		_config._sub_command = sub_command
		from opsiconfd.audit_log import audit_log_event_enabled

		audit_log_event_enabled.cache_clear()
		if not with_env:
			os.environ.update(environ)


@pytest.fixture
def opsi_config() -> OpsiConfig:
	return _opsi_config


@contextmanager
def get_opsi_config(values: list[dict[str, Any]]) -> Generator[OpsiConfig]:
	try:
		for value in values:
			_opsi_config.set(value["category"], value["config"], value=value["value"])
		yield _opsi_config
	finally:
		OpsiConfig.reset_singleton()
		_opsi_config.read_config_file()


async def async_clean_redis() -> None:
	redis = await async_redis_client()
	async for key in redis.scan_iter(f"{_config.redis_key()}:*", count=1000):
		await redis.delete(key)


def sync_clean_redis() -> None:
	redis = redis_client()
	for key in redis.scan_iter(f"{_config.redis_key()}:*", count=1000):
		redis.delete(key)


def sync_clean_health_check_cache() -> None:
	redis = redis_client()
	for key in redis.scan_iter("*checkcache*", count=1000):
		redis.delete(key)


@pytest.fixture(autouse=False)
def clean_health_check_cache() -> Generator[None]:
	sync_clean_health_check_cache()
	yield
	sync_clean_health_check_cache()


@pytest.fixture(autouse=True)
def clean_redis() -> None:
	sync_clean_redis()


@pytest.fixture
def worker_state() -> None:
	worker = Worker._instance
	if not worker:
		raise RuntimeError("No worker instance")
	redis_client().hset(
		f"{_config.redis_key('state')}:workers:{_config.node_name}:{worker.worker_num}",
		key=None,
		value=None,
		mapping={"worker_pid": worker.pid, "node_name": _config.node_name, "worker_num": worker.worker_num},
	)


def delete_mysql_data() -> None:
	tables = [
		"AUDIT_PRODUCT_ACTION_REQUEST",
		"AUDIT_AUTHENTICATION",
		"AUDIT_LOG",
		"LICENSE_ON_CLIENT",
		"SOFTWARE_CONFIG",
		"SOFTWARE_LICENSE_TO_LICENSE_POOL",
		"WINDOWS_SOFTWARE_ID_TO_PRODUCT",
		"AUDIT_SOFTWARE_TO_LICENSE_POOL",
		"SOFTWARE_LICENSE",
		"LICENSE_POOL",
		"LICENSE_CONTRACT",
		"CONFIG_STATE",
		"CONFIG_VALUE",
		"CONFIG",
		"OBJECT_TO_GROUP",
		"PRODUCT_ID_TO_LICENSE_POOL",
		"PRODUCT_ON_CLIENT",
		"PRODUCT_ON_DEPOT",
		"PRODUCT_PROPERTY",
		"PRODUCT_PROPERTY_STATE",
		"PRODUCT_PROPERTY_VALUE",
		"PRODUCT_DEPENDENCY",
		"PRODUCT_ICON",
		"PRODUCT",
		"SOFTWARE",
		"HOST",
		"GROUP",
		"USER",
	]
	for hw_class in get_audit_hardware_database_config():
		tables.extend([f"HARDWARE_CONFIG_{hw_class.upper()}", f"HARDWARE_DEVICE_{hw_class.upper()}"])

	mysql = MySQLConnection()
	with mysql.connection(), mysql.session() as session:
		for table in tables:
			if table == "HOST":
				session.execute("DELETE FROM `HOST` WHERE hostId != :configserver_id", {"configserver_id": get_configserver_id()})
			else:
				session.execute(f"DELETE FROM `{table}`")


@pytest.fixture(autouse=True)
def clean_mysql() -> None:
	delete_mysql_data()


def create_depot_jsonrpc(client: OpsiconfdTestClient, base_url: str, host_id: str, host_key: str | None = None) -> dict[str, Any]:
	rpc = {
		"id": 1,
		"method": "host_createOpsiDepotserver",
		"params": [
			host_id,
			host_key,
			"file:///var/lib/opsi/depot",
			"smb://172.17.0.101/opsi_depot",
			None,
			"file:///var/lib/opsi/repository",
			"webdavs://172.17.0.101:4447/repository",
		],
	}
	res = client.post(f"{base_url}/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)
	res.raise_for_status()
	return res.json()["result"]


@contextmanager
def depot_jsonrpc(client: OpsiconfdTestClient, base_url: str, host_id: str, host_key: str | None = None) -> Generator[dict[str, Any]]:
	depot = create_depot_jsonrpc(client, base_url, host_id, host_key)
	try:
		yield depot
	finally:
		rpc = {"id": 1, "method": "host_delete", "params": [host_id]}
		client.post(f"{base_url}/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)


@contextmanager
def create_client_via_jsonrpc(
	client: OpsiconfdTestClient,
	base_url: str,
	host_id: str,
	host_key: str | None = None,
	hardware_address: str | None = None,
	ip_address: str | None = None,
) -> Generator[dict[str, Any]]:
	rpc = {"id": 1, "method": "host_createOpsiClient", "params": [host_id, host_key, "", "", hardware_address, ip_address]}
	res = client.post(f"{base_url}/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)
	res.raise_for_status()
	try:
		yield res.json()["result"]
	finally:
		rpc = {"id": 1, "method": "host_delete", "params": [host_id]}
		client.post(f"{base_url}/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)


def create_products_jsonrpc(client: OpsiconfdTestClient, base_url: str, products: list[dict[str, Any]]) -> None:
	products = [LocalbootProduct(**product).to_hash() for product in products]
	rpc = {"id": 1, "method": "product_createObjects", "params": [products]}
	res = client.post(f"{base_url}/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)
	res.raise_for_status()


def delete_products_jsonrpc(client: OpsiconfdTestClient, base_url: str, products: list[dict[str, Any]]) -> None:
	products = [LocalbootProduct(**product).to_hash() for product in products]
	rpc = {"id": 1, "method": "product_deleteObjects", "params": [products]}
	res = client.post(f"{base_url}/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)
	res.raise_for_status()


@contextmanager
def products_jsonrpc(
	client: OpsiconfdTestClient, base_url: str, products: list[dict[str, Any]], depots: list[str] | None = None
) -> Generator[None]:
	create_products_jsonrpc(client, base_url, products)
	if depots:
		product_on_depots = []
		for depot_id in depots:
			product_on_depots.extend(
				[
					ProductOnDepot(
						productType="LocalbootProduct",
						productId=product["id"],
						productVersion=product["productVersion"],
						packageVersion=product["packageVersion"],
						depotId=depot_id,
					).to_hash()
					for product in products
				]
			)
		rpc = {"id": 1, "method": "productOnDepot_createObjects", "params": [product_on_depots]}
		res = client.post(f"{base_url}/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)
		res.raise_for_status()
	try:
		yield
	finally:
		delete_products_jsonrpc(client, base_url, products)


def create_poc_jsonrpc(
	http_client: OpsiconfdTestClient,
	base_url: str,
	opsi_client: str,
	product_id: str,
	install_state: str | None = None,
	action_request: str | None = None,
	action_result: str | None = None,
) -> None:
	product = [product_id, "LocalbootProduct", opsi_client, install_state, action_request, None, None, action_result]
	rpc = {"id": 1, "method": "productOnClient_create", "params": product}
	res = http_client.post(f"{base_url}/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)
	res.raise_for_status()


def delete_poc_jsonrpc(http_client: OpsiconfdTestClient, base_url: str, opsi_client: str, product_id: str) -> None:
	product = [product_id, opsi_client]
	rpc = {"id": 1, "method": "productOnClient_delete", "params": product}
	res = http_client.post(f"{base_url}/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)
	res.raise_for_status()


@contextmanager
def poc_jsonrpc(
	http_client: OpsiconfdTestClient,
	base_url: str,
	opsi_client: str,
	product_id: str,
	install_state: str | None = None,
	action_request: str | None = None,
	action_result: str | None = None,
) -> Generator[None]:
	create_poc_jsonrpc(http_client, base_url, opsi_client, product_id, install_state, action_request, action_result)
	try:
		yield
	finally:
		delete_poc_jsonrpc(http_client, base_url, opsi_client, product_id)


def get_one_depot_id_jsonrpc(client: OpsiconfdTestClient) -> str:
	rpc = {"id": 1, "method": "host_getIdents", "params": ["str", {"type": "OpsiDepotserver"}]}
	res = client.post("/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)
	res.raise_for_status()
	return res.json()["result"][0]


def get_product_ordering_jsonrpc(client: OpsiconfdTestClient, depot_id: str) -> dict[str, list[str]]:
	rpc = {"id": 1, "method": "getProductOrdering", "params": [depot_id]}
	res = client.post("/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=rpc)
	res.raise_for_status()
	return res.json()["result"]


def make_png(size: int = 256, shade: int = 0) -> bytes:
	"""Create a valid square PNG image, `shade` makes the image data (and its hash) differ."""

	def chunk(chunk_type: bytes, body: bytes = b"") -> bytes:
		return struct.pack(">I", len(body)) + chunk_type + body + struct.pack(">I", zlib.crc32(chunk_type + body))

	row = b"\x00" + bytes([shade]) * size * 4
	return (
		b"\x89PNG\r\n\x1a\n"
		+ chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
		+ chunk(b"IDAT", zlib.compress(row * size))
		+ chunk(b"IEND")
	)


def get_dummy_products(count: int) -> list[dict[str, Any]]:
	return [
		{
			"id": f"dummy-prod-{num}",
			"productVersion": "1.0",
			"packageVersion": "1",
			"name": "Dummy PRODUCT {num}",
			"priority": num % 8,
			"setupScript": "setup.opsiscript",
		}
		for num in range(count)
	]


@pytest.fixture
def database_connection() -> Generator[MySQLConnection]:
	mysql = MySQLConnection()
	with mysql.connection():
		yield mysql


@pytest.fixture()
def backend() -> UnprotectedBackend:
	return get_unprotected_backend()


@contextmanager
def opsiconfd_server(server_config: dict[str, Any] | None = None) -> Generator[Config]:
	with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
		sock.bind(("", 0))
		sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
		port = sock.getsockname()[1]

	defaults = {
		"action": "start",
		"port": port,
		"skip_setup": "all",
		"workers": 1,
		"run_as_user": None,
		"log_mode": "local",
		"log_level_stderr": LOG_WARNING,
		"log_level_file": LOG_NONE,
		"zeroconf": False,
		"collect_metrics": False,
		"check_running": False,
	}
	if server_config:
		defaults.update(server_config)
	server_config = defaults

	# Use use_logging_config to return to the previous log level
	with use_logging_config(stderr_level=server_config["log_level_stderr"]):  # ty: ignore[invalid-argument-type]
		with get_config(server_config, with_env=False) as conf:
			setup_opsi_ca()
			setup_server_cert()
			session_manager.reset()
			Manager.reset_singleton()
			manager = Manager(install_signal_handlers=False)
			thread = Thread(target=opsiconfd_main, daemon=True)
			thread.start()
			try:
				if not manager.startup_completed.wait(20):
					raise RuntimeError("Startup failed")
				yield conf
			finally:
				manager.stop()
				thread.join(10)
				Manager.reset_singleton()


class WebSocketMessageReader(Thread):
	def __init__(
		self, websocket: WebSocketTestSession, decode: bool = True, messagebus_messages: bool = False, print_raw_data: int = 32
	) -> None:
		super().__init__(daemon=True)
		self.decode = decode
		self.messagebus_messages = messagebus_messages
		self.print_raw_data = print_raw_data
		self.websocket = websocket
		self.messages: Queue[dict[str, Any] | bytes | Message] = Queue()
		self.should_stop = False
		self.running = Event()

	def __enter__(self) -> Self:
		self.start()
		return self

	def __exit__(
		self, exc_type: type[BaseException] | None, exc_value: BaseException | None, traceback: types.TracebackType | None
	) -> None:
		self.stop()

	def run(self) -> None:
		while not self.should_stop:
			self.running.set()
			try:
				data = self.websocket.receive()
			except EndOfStream:
				break
			if self.should_stop:
				break
			if not data:
				continue
			if data["type"] == "websocket.close":
				break
			if data["type"] == "websocket.send":
				raw = data["bytes"]
				if self.messagebus_messages:
					msg = Message.from_dict(msgpack.loads(raw))
				elif self.decode:
					msg = msgpack.loads(raw)
				else:
					msg = raw
				self.messages.put(msg)
				logger.debug("WebSocketMessageReader received message (size: %d, raw: %s, qsize: %d)", len(raw), raw, self.messages.qsize())
				if self.print_raw_data:
					print(
						f"WebSocketMessageReader received message (size: {len(raw)}, raw: {raw[: self.print_raw_data]}...), qsize: {self.messages.qsize()}"
					)

	def stop(self) -> None:
		self.should_stop = True
		self.join(3)

	def purge_messages(self) -> None:
		try:
			while True:
				self.messages.get_nowait()
		except Empty:
			pass

	def wait_for_message(self, count: int = 1, timeout: float = 10.0, error_on_timeout: bool = True) -> None:
		logger.debug("WebSocketMessageReader waiting for %d messages with timeout %f", count, timeout)
		print(f"WebSocketMessageReader waiting for {count} messages with timeout {timeout}")
		start = time.time()
		while True:
			if self.messages.qsize() >= count:
				return
			if time.time() - start >= timeout:
				if error_on_timeout:
					messages = []
					try:
						while True:
							messages.append(self.messages.get_nowait())
					except Empty:
						pass
					logger.error("Timed out while waiting for messages (got %d, expected %d)\nMessages: %s", len(messages), count, messages)
					raise RuntimeError(
						f"Timed out while waiting for messages (got {len(messages)}, expected {count})\nMessages: {messages}"
					)
				logger.debug("Timed out while waiting for messages (got %d, expected %d)", self.messages.qsize(), count)
				print(f"Timed out while waiting for messages (got {self.messages.qsize()}, expected {count} max)")
				return
			time.sleep(0.1)

	async def async_wait_for_message(self, count: int = 1, timeout: float = 10.0, error_on_timeout: bool = True) -> None:
		logger.debug("WebSocketMessageReader waiting for %d messages with timeout %f", count, timeout)
		print(f"WebSocketMessageReader waiting for {count} messages with timeout {timeout}")
		start = time.time()
		while True:
			if self.messages.qsize() >= count:
				return
			if time.time() - start >= timeout:
				if error_on_timeout:
					messages = []
					try:
						while True:
							messages.append(self.messages.get_nowait())
					except Empty:
						pass
					logger.error("Timed out while waiting for messages (got %d, expected %d)\nMessages: %s", len(messages), count, messages)
					raise RuntimeError(
						f"Timed out while waiting for messages (got {len(messages)}, expected {count})\nMessages: {messages}"
					)
				logger.debug("Timed out while waiting for messages (got %d, expected %d max)", self.messages.qsize(), count)
				print(f"Timed out while waiting for messages (got {self.messages.qsize()}, expected {count} max)")
				return
			await asyncio.sleep(0.1)

	def get_messagbus_messages(self) -> Generator[Message]:
		try:
			while True:
				msg = self.messages.get_nowait()
				assert isinstance(msg, Message)
				yield msg
		except Empty:
			pass

	def get_messages(self) -> Generator[dict[str, Any]]:
		try:
			while True:
				msg = self.messages.get_nowait()
				assert isinstance(msg, dict)
				yield msg
		except Empty:
			pass

	def get_raw_messages(self) -> Generator[bytes]:
		try:
			while True:
				msg = self.messages.get_nowait()
				assert isinstance(msg, bytes)
				yield msg
		except Empty:
			pass


ACL_CONF_41 = """# -*- coding: utf-8 -*-
#
# = = = = = = = = = = = = = = = = = = = =
# =      backend acl configuration      =
# = = = = = = = = = = = = = = = = = = = =
#
# This file configures access control to protected backend methods.
# Entries has to follow the form:
# <regular expression to match method name(s)> : <semicolon separated list of acl entries>
#
# acl enrties are specified like:
# <entry type>[(<comma separated list of names/ids>[,attributes(<comma separated list of allowed/denied attributes>)])]
#
# For every method the first entry which allows (partial) access is decisive.
#
# Possible types of entries are:
#    all                : everyone
#    sys_user           : a system user
#    sys_group          : a system group
#    opsi_depotserver   : an opsi depot server
#    opsi_client        : an opsi client
#    self               : the object to be read or written
#
# Examples:
#    host_getObjects : self
#       allow clients to read their own host objects
#    host_deleteObjects : sys_user(admin,opsiadmin),sys_group(opsiadmins)
#       allow system users "admin", "opsiadmin" and members of system group "opsiadmins" to delete hosts
#    product_.* : opsi_client(client1.uib.local),opsi_depotserver
#       allow access to product objects to opsi client "client1.uib.local" and all opsi depot servers
#    host_getObjects : sys_user(user1,attributes(id,description,notes))
#       allow partial access to host objects to system user "user1". "user1" is allowed to read object attributes "id", "description", "notes"
#    host_getObjects : sys_group(group1,attributes(!opsiHostKey))
#       allow partial access to host objects to members of system group "group1". Members are allowed to read all object attributes except "opsiHostKey"

backend_deleteBase     : sys_group(opsiadmin)
backend_.*             : all
hostControl.*          : sys_group(opsiadmin); opsi_depotserver
host_get.*             : sys_group(opsiadmin); opsi_depotserver; self; opsi_client(attributes(!opsiHostKey,!description,!lastSeen,!notes,!hardwareAddress,!inventoryNumber))
auditSoftware_delete.* : sys_group(opsiadmin); opsi_depotserver
auditSoftware_.*       : sys_group(opsiadmin); opsi_depotserver; opsi_client
auditHardware_delete.* : sys_group(opsiadmin); opsi_depotserver
auditHardware_.*       : sys_group(opsiadmin); opsi_depotserver; opsi_client
user_setCredentials    : sys_group(opsiadmin); opsi_depotserver
user_getCredentials    : opsi_depotserver; opsi_client
.*_get.*               : sys_group(opsiadmin); opsi_depotserver; opsi_client
get(Raw){0,1}Data      : sys_group(opsiadmin); opsi_depotserver
.*                     : sys_group(opsiadmin); opsi_depotserver; self
"""


def captured_function_output(func: Callable, **kwargs: Any) -> str:
	captured_output = io.StringIO()
	sys.stdout = captured_output
	func(**kwargs)
	sys.stdout = sys.__stdout__
	return captured_output.getvalue()


@pytest.fixture(autouse=True)
def cache_clear() -> None:
	check_cache_clear("all")


@pytest.fixture(autouse=True)
def cleanup_checks() -> None:
	check_cache_clear("all")
	check_manager.remove_check(check_id="all")


@pytest.fixture()
def default_acl() -> Generator[dict[str, list[RPCACE]]]:
	protected_backend = ProtectedBackend()
	try:
		with get_config({"acl_file": "opsiconfd_data/etc/backendManager/acl.conf"}):
			protected_backend._read_acl_file()
		yield protected_backend._acl
	finally:
		# Restore original ACL
		protected_backend._read_acl_file()


class MockProcess:
	def __init__(self, exit_code: int = 0, stdout: str | bytes = "", stderr: str | bytes = "") -> None:
		self.exit_code = exit_code
		self.stdout = stdout.decode() if isinstance(stdout, bytes) else stdout
		self.stderr = stderr.decode() if isinstance(stderr, bytes) else stderr

	def get_stdout_text(self) -> str:
		return self.stdout

	def get_stdout_lines(self) -> list[str]:
		return self.stdout.splitlines()

	def get_stderr_text(self) -> str:
		return self.stderr

	def get_stderr_lines(self) -> list[str]:
		return self.stderr.splitlines()
