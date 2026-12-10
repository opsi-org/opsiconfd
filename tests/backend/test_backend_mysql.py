# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test opsiconfd.backend.mysql
"""

import re
import textwrap
import time
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import MagicMock, patch

import pytest
from opsi.exception import OpsiServicePermissionError
from opsi.opsi.service.model.object import OpsiClient, UnicodeConfig
from sqlalchemy.event import listen

from opsiconfd import contextvar_client_session, contextvar_server_timing, server_timing
from opsiconfd.backend.auth import RPCACE
from opsiconfd.backend.mysql import MySQLConnection, TimedQueuePool
from opsiconfd.backend.rpc.obj_audit_hardware_on_host import RPCAuditHardwareOnHostMixin
from tests.utils import UnprotectedBackend, backend, get_config  # noqa: F401


def test_config_backend_mysql_conf(tmp_path: Path) -> None:
	config_file = tmp_path / "mysql.conf"
	with get_config({"backend_config_dir": str(tmp_path), "mysql_internal_url": None}):
		config = textwrap.dedent(
			"""
			# -*- coding: utf-8 -*-

			module = 'MySQL'
			config = {
				"username" : "usernameö$",
				"database" : "databaseö$",
				"address" : "addressö$",
				"password" : "passwordö$",
				"databaseCharset" : "charset",
				"driver": "drivername",
				"connectionPoolMaxOverflow" : 11,
				"connectionPoolTimeout" : 12,
				"connectionPoolSize" : 13,
				"connectionPoolRecycling" : -1,
				"unique_hardware_addresses": True
			}
			"""
		)
		expected = {
			"username": "usernameö$",
			"database": "databaseö$",
			"address": "addressö$",
			"port": 3306,
			"password": "passwordö$",
			"_driver": "drivername",
			"_database_charset": "charset",
			"_connection_pool_max_overflow": 11,
			"_connection_pool_timeout": 12,
			"_connection_pool_size": 13,
			"_connection_pool_recycling": -1,
			"unique_hardware_addresses": True,
		}
		config_file.write_text(config, encoding="utf-8")

		con = MySQLConnection()
		for key, value in expected.items():
			assert getattr(con, key) == value

		# Test unique_hardware_addresses = False
		config = textwrap.dedent(
			"""
			config = {
				"unique_hardware_addresses": False
			}
			"""
		)
		expected = {
			"unique_hardware_addresses": False,
		}
		config = "\n".join(line.strip() for line in config.split("\n"))
		config_file.write_text(config, encoding="utf-8")
		con = MySQLConnection()
		for key, value in expected.items():
			assert getattr(con, key) == value


def test_upgrade_config_file(tmp_path: Path) -> None:
	config_file = tmp_path / "mysql.conf"
	workers = 4
	with get_config({"backend_config_dir": str(tmp_path), "workers": workers}):
		# Test upgrading old config
		config = textwrap.dedent(
			"""
			# -*- coding: utf-8 -*-

			module = 'MySQL'
			config = {
				"username" : "user",
				"database" : "db",
				"address" : "addr",
				"password" : "pw",
				"connectionPoolSize": 10,
				"connectionPoolMaxOverflow" : 20,
			}
			"""
		)
		config_file.write_text(config, encoding="utf-8")

		mysql = MySQLConnection()
		mysql.upgrade_config_file()

		new_config = config_file.read_text(encoding="utf-8")
		expected_config = textwrap.dedent(
			"""
			# -*- coding: utf-8 -*-

			module = 'MySQL'
			config = {
				"username" : "user",
				"database" : "db",
				"address" : "addr",
				"password" : "pw",
				# connectionPoolSize was automatically converted to connection_pool_size, which is now per server instead of per worker.
				# "connectionPoolSize": 10,
				"connection_pool_size": 40,
				# connectionPoolMaxOverflow was automatically converted to connection_pool_max_overflow, which is now per server instead of per worker.
				# "connectionPoolMaxOverflow" : 20,
				"connection_pool_max_overflow" : 80,
			}
			"""
		)
		assert new_config == expected_config

		# Test already upgraded config (should not change)
		mysql = MySQLConnection()
		mysql.upgrade_config_file()
		assert config_file.read_text(encoding="utf-8") == expected_config

		# Test config without pool size options (should not change)
		config = textwrap.dedent(
			"""
			# -*- coding: utf-8 -*-

			module = 'MySQL'
			config = {
				"username" : "user",
				"database" : "db",
				"address" : "addr",
				"password" : "pw",
			}
			"""
		)
		config_file.write_text(config, encoding="utf-8")
		mysql = MySQLConnection()
		mysql.upgrade_config_file()
		assert config_file.read_text(encoding="utf-8") == config

		# Assert upgrade_config_file does not fail if config file does not exist
		config_file.unlink()
		mysql = MySQLConnection()
		mysql.upgrade_config_file()
		assert not config_file.exists()


def test_update_config_file(tmp_path: Path) -> None:
	config_file = tmp_path / "mysql.conf"
	with get_config({"backend_config_dir": str(tmp_path)}):
		config = textwrap.dedent(
			"""
			# -*- coding: utf-8 -*-

			module = 'MySQL'
			config = {
				"username" : "???",
				"database" : "???",
				"address" : "???",
				"password" : "???"
			}
			"""
		)
		config_file.write_text(config, encoding="utf-8")
		con = MySQLConnection()
		con.address = "address"
		con.database = "database"
		con.username = "username"
		con.password = "password"
		con.update_config_file()
		new_config = config_file.read_text(encoding="utf-8")
		assert new_config == textwrap.dedent(
			"""
			# -*- coding: utf-8 -*-

			module = 'MySQL'
			config = {
				"username" : "username",
				"database" : "database",
				"address" : "address",
				"password" : "password",
			}
			"""
		)


@pytest.mark.parametrize(
	"mysql_internal_url, expected_uri, expected_config",
	(
		(
			"mysql+drivername://mysql-host/opsidb?databaseCharset=utf8&username=opsiuser&password=opsipass",
			"mysql+drivername://opsiuser:opsipass@mysql-host:3306/opsidb?charset=utf8mb4&ssl=false",
			{
				"username": "opsiuser",
				"database": "opsidb",
				"address": "mysql-host",
				"port": 3306,
				"password": "opsipass",
				"_database_charset": "utf8mb4",
				"_driver": "drivername",
				"unique_hardware_addresses": True,
			},
		),
		(
			"mysql+drivername://mysql-host:3307/opsidb?databaseCharset=utf8&username=opsiuser&password=opsipass",
			"mysql+drivername://opsiuser:opsipass@mysql-host:3307/opsidb?charset=utf8mb4&ssl=false",
			{
				"username": "opsiuser",
				"database": "opsidb",
				"address": "mysql-host",
				"port": 3307,
				"password": "opsipass",
				"_database_charset": "utf8mb4",
				"_driver": "drivername",
				"unique_hardware_addresses": True,
			},
		),
		(
			"mysql://username:p%C3%A4ssw%C3%B6rd%24@host:3306/opsidb?connectionPoolRecycling=100",
			"mysql+mysqldb://username:p%C3%A4ssw%C3%B6rd%24@host:3306/opsidb?charset=utf8mb4&ssl=false",
			{
				"username": "username",
				"database": "opsidb",
				"address": "host",
				"password": "pässwörd$",
				"_connection_pool_recycling": 100,
			},
		),
		(
			(
				"mysql://u:p@localhost:3306/db?databaseCharset=charset"
				"&connection_pool_max_overflow=11&connectionPoolTimeout=12&connection_pool_size=13&unique_hardware_addresses=0"
			),
			"mysql+mysqldb://u:p@localhost:3306/db?charset=charset&ssl=false",
			{
				"username": "u",
				"database": "db",
				"address": "localhost",
				"password": "p",
				"_database_charset": "charset",
				"_connection_pool_max_overflow": 11,
				"_connection_pool_timeout": 12,
				"_connection_pool_size": 13,
				"_connection_pool_recycling": -1,
				"unique_hardware_addresses": False,
			},
		),
		(
			"mysql://u:p@localhost:3306/db?unique_system_uuids=false&unique_hardware_addresses=true",
			"mysql+mysqldb://u:p@localhost:3306/db?charset=utf8mb4&ssl=false",
			{
				"username": "u",
				"database": "db",
				"address": "localhost",
				"password": "p",
				"unique_system_uuids": False,
				"unique_hardware_addresses": True,
			},
		),
	),
)
def test_config_mysql_internal_url(tmp_path: Path, mysql_internal_url: str, expected_uri: str, expected_config: dict[str, Any]) -> None:
	config_file = tmp_path / "mysql.conf"
	with get_config({"backend_config_dir": str(tmp_path), "mysql_internal_url": mysql_internal_url}, with_env=False):
		config = textwrap.dedent(
			"""
			# -*- coding: utf-8 -*-

			module = 'MySQL'
			config = {
				"address" : "address"
			}
			"""
		)
		config_file.write_text(config, encoding="utf-8")

		con = MySQLConnection()
		for key, value in expected_config.items():
			assert getattr(con, key) == value

		uri_used = None

		def _create_engine(self: MySQLConnection, uri: str) -> None:
			nonlocal uri_used
			uri_used = uri

		class MockResult:
			def __init__(self, result: list[str]) -> None:
				self.result = result

			def fetchone(self) -> list[str]:
				return self.result

		class MockSession:
			count = 0

			def execute(self, query: str) -> MockResult:
				self.count += 1
				if self.count == 1:
					return MockResult(["MariaDB 10.1"])
				return MockResult(["2024-01-01 00:00:00"])

		@contextmanager
		def session(self: MySQLConnection) -> Generator[MockSession]:
			yield MockSession()

		with (
			patch("opsiconfd.backend.mysql.MySQLConnection._create_engine", _create_engine),
			patch("opsiconfd.backend.mysql.MySQLConnection.session", session),
		):
			con._init_connection()
			assert uri_used == expected_uri

		config_file.unlink()
		con = MySQLConnection()
		for key, value in expected_config.items():
			assert getattr(con, key) == value


def test_connect() -> None:
	con = MySQLConnection()
	with con.connection(), con.session() as session:
		assert session.execute("SELECT 999").fetchone()[0] == 999


def test_session_variables() -> None:
	con = MySQLConnection()
	with con.connection():
		executed_statements: list[str] = []

		def before_cursor_execute(conn: Any, cursor: Any, statement: str, *args: Any) -> None:
			executed_statements.append(statement)

		listen(con._engine, "before_cursor_execute", before_cursor_execute)
		for _ in range(3):
			# Session variables must be set on every connection, but only once per DBAPI connection
			with con.session() as session:
				row = session.execute(
					"SELECT @@SESSION.sql_mode, @@SESSION.group_concat_max_len, @@SESSION.lock_wait_timeout, @@SESSION.time_zone"
				).fetchone()
				sql_mode, group_concat_max_len, lock_wait_timeout, time_zone = row
				for mode in ("ONLY_FULL_GROUP_BY", "NO_ZERO_IN_DATE", "NO_ZERO_DATE", "STRICT_TRANS_TABLES"):
					assert mode not in sql_mode.split(",")
				assert group_concat_max_len == 1000000
				assert lock_wait_timeout == 60
				assert time_zone == "+00:00"
		assert not any(statement.lstrip().upper().startswith("SET") for statement in executed_statements)


def test_big_query() -> None:
	class QueryThread(Thread):
		def __init__(self, con: MySQLConnection, query: str) -> None:
			super().__init__()
			self.con = con
			self.query = query
			self.error: Exception | None = None

		def run(self) -> None:
			try:
				with self.con.session() as session:
					assert session.execute(query).fetchone()[0]
			except Exception as err:
				self.error = err

	query_size = 500_000
	connection = MySQLConnection()
	where = "10000 = 10000"
	while len(where) < query_size:
		where += " OR 10000 = 10000"
	query = f"SELECT * FROM HOST WHERE {where}"

	with patch("opsiconfd.backend.mysql.MySQLSession.retry_on_server_has_gone_away", 0), connection.connection():
		threads: list[QueryThread] = []
		for _ in range(30):
			thread = QueryThread(connection, query)
			threads.append(thread)
			thread.start()

		errors: list[Exception] = []
		for thread in threads:
			thread.join()
			if thread.error:
				errors.append(thread.error)

		if errors:
			err_str = "\n".join(str(err)[:100] + "..." for err in errors)
			raise RuntimeError(f"{len(errors)} errors occured:\n{err_str}")


def test_get_columns() -> None:
	allowed_attributes = {"id", "type", "description"}
	client_id = "client1.opsi.org"
	ace = [
		RPCACE(method_re=re.compile(".*"), type="self", id=client_id),
		RPCACE(method_re=re.compile(".*"), type="opsi_client", allowed_attributes=allowed_attributes),
	]
	con = MySQLConnection()
	with con.connection():
		selected_attributes = ["id", "type", "description", "opsiHostKey", "notes", "hardwareAddress", "created"]
		columns = con.get_columns(tables=["HOST"], ace=ace, attributes=selected_attributes)
		for col, info in columns.items():
			if col == "type":
				assert info.select == "`HOST`.`type`"
			elif col in selected_attributes:
				if col in allowed_attributes:
					assert info.select == f"IF(`HOST`.`hostId`='{client_id}',`HOST`.`{info.column}`,`HOST`.`{info.column}`)"
				else:
					assert info.select == f"IF(`HOST`.`hostId`='{client_id}',`HOST`.`{info.column}`,NULL)"
			else:
				assert info.select is None

	denied_attributes = {"opsiHostKey", "notes"}
	ace = [
		RPCACE(method_re=re.compile(".*"), type="self", id=client_id, denied_attributes=denied_attributes),
		RPCACE(method_re=re.compile(".*"), type="opsi_client", allowed_attributes=allowed_attributes),
	]
	with con.connection():
		selected_attributes = [
			"id",
			"type",
			"description",
			"opsiHostKey",
			"notes",
			"hardwareAddress",
			"lastSeen",
		]
		columns = con.get_columns(tables=["HOST"], ace=ace, attributes=selected_attributes)
		for col, info in columns.items():
			if col == "type":
				assert info.select == "`HOST`.`type`"
			elif col in selected_attributes:
				if col in denied_attributes:
					assert info.select is None
				elif col in allowed_attributes:
					assert info.select == f"IF(`HOST`.`hostId`='{client_id}',`HOST`.`{info.column}`,`HOST`.`{info.column}`)"
				else:
					assert info.select == f"IF(`HOST`.`hostId`='{client_id}',`HOST`.`{info.column}`,NULL)"
			else:
				assert info.select is None


@pytest.mark.parametrize("self_only", (True, False))
def test_host_insert_query_respects_self_scope(self_only: bool) -> None:
	"""Self-scoped host writes only update an existing host and preserve its type."""
	con = MySQLConnection.__new__(MySQLConnection)
	con.tables = {"HOST": {"hostId": {}, "type": {}, "description": {}}}
	host = OpsiClient(id="client1.opsi.org", description="Updated description")
	ace = [RPCACE(method_re=re.compile(".*"), type="self", id=host.id)] if self_only else []
	token = contextvar_client_session.set(SimpleNamespace(host_id=host.id))  # ty: ignore[invalid-argument-type]
	try:
		query, params = con.insert_query(table="HOST", obj=host, ace=ace, create=True, set_null=False)
	finally:
		contextvar_client_session.reset(token)

	assert params["id"] == host.id
	assert params["description"] == host.description
	if self_only:
		assert query.startswith("UPDATE `HOST` SET ")
		assert "`description` = :description" in query
		assert query.endswith(" WHERE `hostId` = :id")
		assert "`type`" not in query
	else:
		insert, duplicate_update = query.split(" ON DUPLICATE KEY UPDATE ")
		assert insert.startswith("INSERT INTO `HOST` ")
		assert "`type`" in insert
		assert "`description` = :description" in duplicate_update


@pytest.mark.parametrize("target_id", ("own.opsi.org", "other.opsi.org"))
def test_host_write_attribute_permissions_apply_to_target(target_id: str) -> None:
	"""Only ACEs applicable to the target row grant write access to its attributes."""
	con = MySQLConnection.__new__(MySQLConnection)
	con.tables = {"HOST": {"hostId": {}, "type": {}, "description": {}}}
	method = re.compile(".*")
	ace = [
		RPCACE(method_re=method, type="self", allowed_attributes={"description"}),
		RPCACE(method_re=method, type="opsi_client", allowed_attributes={"id"}),
	]
	host = OpsiClient(id=target_id, description="New description")
	token = contextvar_client_session.set(SimpleNamespace(host_id="own.opsi.org"))  # ty: ignore[invalid-argument-type]
	try:
		if target_id == "own.opsi.org":
			query, _ = con.insert_query(table="HOST", obj=host, ace=ace, set_null=False)
			assert query.startswith("UPDATE `HOST` SET ")
			assert "`description` = :description" in query
			assert "`type`" not in query
		else:
			with pytest.raises(OpsiServicePermissionError, match="No permission for attribute description"):
				con.insert_query(table="HOST", obj=host, ace=ace, create=False, set_null=False)
	finally:
		contextvar_client_session.reset(token)


def test_insert_query_checks_attributes_set_by_defaults() -> None:
	"""An insert must not write ACL-denied fields populated by model defaults."""
	con = MySQLConnection.__new__(MySQLConnection)
	con.tables = {"HOST": {"hostId": {}, "type": {}, "description": {}}}
	ace = [RPCACE(method_re=re.compile(".*"), type="sys_user", denied_attributes={"description"})]
	host = OpsiClient(id="client.opsi.org")
	with pytest.raises(OpsiServicePermissionError, match="No permission for attribute description"):
		con.insert_query(table="HOST", obj=host, ace=ace)


@pytest.mark.parametrize("permitted", (True, False))
def test_insert_query_checks_related_write_attributes(permitted: bool) -> None:
	"""A related table write must be authorized even when the parent query is unchanged."""
	con = MySQLConnection.__new__(MySQLConnection)
	con.tables = {"CONFIG": {"configId": {}}}
	config = UnicodeConfig(id="test.config", possibleValues=["value"])
	related_attrs = ("possibleValues", "defaultValues")
	ace = [RPCACE(method_re=re.compile(".*"), type="sys_user", allowed_attributes=set(related_attrs if permitted else ("defaultValues",)))]
	if not permitted:
		with pytest.raises(OpsiServicePermissionError, match="No permission for attribute possibleValues"):
			con.insert_query(table="CONFIG", obj=config, ace=ace, create=False, set_null=False, related_write_attributes=related_attrs)
		return

	query, params = con.insert_query(
		table="CONFIG", obj=config, ace=ace, create=False, set_null=False, related_write_attributes=related_attrs
	)
	assert query == "UPDATE `CONFIG` SET `configId` = `configId` WHERE `configId` = :id"
	assert params["id"] == "test.config"
	assert params["possibleValues"] == ["value"]


@pytest.mark.parametrize("filter", ({}, {"hostId": "client1.opsi.org"}, {"hostId": ["client1.opsi.org", "client2.opsi.org"]}))
def test_audit_hardware_on_host_get_restricted_to_self(filter: dict[str, Any]) -> None:
	con = MySQLConnection.__new__(MySQLConnection)
	con.tables = {
		"HARDWARE_DEVICE_COMPUTER_SYSTEM": {"hardware_id": {}, "vendor": {}},
		"HARDWARE_CONFIG_COMPUTER_SYSTEM": {"hardware_id": {}, "hostId": {}, "state": {}, "firstseen": {}, "lastseen": {}},
	}
	con._client_id_column = {"HARDWARE_DEVICE_COMPUTER_SYSTEM": "", "HARDWARE_CONFIG_COMPUTER_SYSTEM": "hostId"}
	con._column_to_attribute = {}
	session = MagicMock()
	session.__enter__.return_value = session
	session.execute.return_value.fetchall.return_value = []
	con.session = MagicMock(return_value=session)  # type: ignore[method-assign]
	fake_backend: Any = SimpleNamespace(_mysql=con, _audit_hardware_database_config={"COMPUTER_SYSTEM": {"vendor": {"Scope": "g"}}})

	ace = [RPCACE(method_re=re.compile(".*"), type="self", id="client2.opsi.org")]
	token = contextvar_client_session.set(cast(Any, SimpleNamespace(host_id="client2.opsi.org")))
	try:
		RPCAuditHardwareOnHostMixin._audit_hardware_on_host_get(fake_backend, ace=ace, return_type="dict", filter=dict(filter))
	finally:
		contextvar_client_session.reset(token)

	query, params = session.execute.call_args.args[0], session.execute.call_args.kwargs["params"]
	assert "`HARDWARE_CONFIG_COMPUTER_SYSTEM`.`hostId` IN :" in query
	assert ["client2.opsi.org"] in params.values()


def test_get_objects_orders_by_multiple_attributes_and_limits() -> None:
	class MockResult:
		def fetchall(self) -> list:
			return []

	class MockSession:
		query = ""
		params: dict[str, Any] = {}  # noqa: RUF012

		def execute(self, query: str, params: dict[str, Any] | None = None) -> MockResult:
			self.query = query
			self.params = params or {}
			return MockResult()

	mysql = MySQLConnection()
	mysql.connected = True
	mysql.tables = {
		"HOST": {
			"hostId": {},
			"type": {},
			"description": {},
			"created": {},
		}
	}
	mock_session = MockSession()

	@contextmanager
	def session() -> Generator[MockSession]:
		yield mock_session

	with patch.object(mysql, "session", session):
		objects = mysql.get_objects(
			table="HOST",
			object_type=OpsiClient,
			attributes=["id"],
			order_by={"description": "asc", "created": "desc"},
			limit=25,
		)

	assert objects == []
	assert "ORDER BY `HOST`.`description` ASC, `HOST`.`created` DESC LIMIT :limit" in mock_session.query
	assert mock_session.params == {"limit": 25}


@pytest.mark.parametrize(
	"order_by, limit, error",
	(
		({"invalid": "asc"}, None, "Invalid order by attribute"),
		({"description": "down"}, None, "Invalid order direction"),
		(None, -1, "Invalid limit"),
		(None, True, "Invalid limit"),
	),
)
def test_get_objects_rejects_invalid_order_by_and_limit(order_by: Any, limit: Any, error: str) -> None:
	mysql = MySQLConnection()
	mysql.connected = True
	mysql.tables = {
		"HOST": {
			"hostId": {},
			"type": {},
			"description": {},
		}
	}

	with pytest.raises(ValueError, match=error):
		mysql.get_objects(table="HOST", object_type=OpsiClient, order_by=order_by, limit=limit)


def test_config_unique_hardware_addresses(backend: UnprotectedBackend) -> None:  # noqa: F811
	backend._mysql.unique_hardware_addresses = True

	with pytest.raises(ValueError):
		backend.host_createOpsiClient(id="test-client1.opsi.org", hardwareAddress="AA:FF:EE:00:00:01")
		backend.host_createOpsiClient(id="test-client2.opsi.org", hardwareAddress="AA:FF:EE:00:00:01")

	backend.host_delete(id="test-client1.opsi.org")
	backend.host_delete(id="test-client2.opsi.org")

	backend._mysql.unique_hardware_addresses = False

	backend.host_createOpsiClient(id="test-client1.opsi.org", hardwareAddress="AA:FF:EE:00:00:01")
	backend.host_createOpsiClient(id="test-client2.opsi.org", hardwareAddress="AA:FF:EE:00:00:01")

	backend.host_delete(id="test-client1.opsi.org")
	backend.host_delete(id="test-client2.opsi.org")


def test_config_unique_system_uuids(backend: UnprotectedBackend) -> None:  # noqa: F811
	backend._mysql.unique_system_uuids = True

	with pytest.raises(ValueError):
		backend.host_createOpsiClient(id="test-client1.opsi.org", systemUUID="550e8400-e29b-11d4-a716-446655440000")
		backend.host_createOpsiClient(id="test-client2.opsi.org", systemUUID="550e8400-e29b-11d4-a716-446655440000")

	backend.host_delete(id="test-client1.opsi.org")
	backend.host_delete(id="test-client2.opsi.org")

	backend._mysql.unique_system_uuids = False

	backend.host_createOpsiClient(id="test-client1.opsi.org", systemUUID="550e8400-e29b-11d4-a716-446655440000")
	backend.host_createOpsiClient(id="test-client2.opsi.org", systemUUID="550e8400-e29b-11d4-a716-446655440000")

	backend.host_delete(id="test-client1.opsi.org")
	backend.host_delete(id="test-client2.opsi.org")


def test_timed_queue_pool_measures_checkout() -> None:
	pool = TimedQueuePool(creator=MagicMock, pool_size=1, max_overflow=0, timeout=5)
	contextvar_server_timing.set({})
	holder = pool.connect()

	def release() -> None:
		time.sleep(0.5)
		holder.close()

	thread = Thread(target=release)
	thread.start()
	try:
		# Waits for the only connection of the pool
		with patch("opsiconfd.backend.mysql.CONNECTION_CHECKOUT_WARNING_SECONDS", 0.1), patch("opsiconfd.backend.mysql.logger") as logger:
			connection = pool.connect()
		connection.close()
		assert logger.warning.call_count == 1
	finally:
		thread.join()
	timing = contextvar_server_timing.get()
	assert timing
	# Checkout without waiting is added to the same request
	assert 400 <= timing["database_checkout"] < 2000
	checkout = timing["database_checkout"]
	pool.connect().close()
	assert checkout <= timing["database_checkout"] < checkout + 100


def test_database_checkout_in_server_timing(backend: UnprotectedBackend) -> None:  # noqa: F811
	contextvar_server_timing.set({})
	backend.host_getIdents(type="OpsiConfigserver")
	timing = contextvar_server_timing.get()
	assert timing
	assert "database" in timing
	assert 0 <= timing["database_checkout"] < 1000


def test_server_timing_accumulate() -> None:
	contextvar_server_timing.set({})
	for _ in range(3):
		with server_timing("accumulated", accumulate=True):
			time.sleep(0.05)
		with server_timing("replaced"):
			time.sleep(0.05)
	timing = contextvar_server_timing.get()
	assert timing
	assert 140 <= timing["accumulated"] < 1000
	assert 40 <= timing["replaced"] < 120


def test_database_timing_is_sum_of_statements(backend: UnprotectedBackend) -> None:  # noqa: F811
	contextvar_server_timing.set({})
	backend.host_getIdents(type="OpsiConfigserver")
	timing = contextvar_server_timing.get()
	assert timing
	first = timing["database"]
	backend.host_getIdents(type="OpsiConfigserver")
	backend.host_getIdents(type="OpsiConfigserver")
	assert contextvar_server_timing.get()["database"] > first  # ty: ignore[not-subscriptable]
