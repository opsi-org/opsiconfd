# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
setup tests
"""

from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, call, patch

import pytest
from opsi.opsi.service.model.object import OpsiConfigserver
from sqlalchemy.exc import OperationalError

from opsiconfd.backend.mysql import MySQLConnection, MySQLSession
from opsiconfd.setup.backend import file_mysql_migration, setup_mysql, setup_mysql_connection, setup_mysql_user
from opsiconfd.setup.legacy_file_backend import LegacyFileBackendData
from opsiconfd.utils import get_primary_ip_interface

from .utils import get_config


@pytest.mark.parametrize("stage", ("connection", "connect", "create", "update", "cleanup"))
def test_setup_mysql_retries_connection_failure_with_fresh_connection(stage: str) -> None:
	"""Retry interrupted setup, including a TLS failure during a schema commit."""
	error = OperationalError("COMMIT", None, Exception(2026, "TLS/SSL error: unexpected eof while reading"))
	first_mysql, second_mysql = MagicMock(), MagicMock()
	# Isolate every database setup stage so a retry never accesses a real database.
	with (
		patch("opsiconfd.setup.backend.setup_mysql_connection") as connection,
		patch("opsiconfd.setup.backend.MySQLConnection", side_effect=[first_mysql, second_mysql]) as mysql_class,
		patch("opsiconfd.setup.backend.create_database") as create,
		patch("opsiconfd.setup.backend.update_database") as update,
		patch("opsiconfd.setup.backend.cleanup_database") as cleanup,
		patch("opsiconfd.setup.backend.time.sleep") as sleep,
	):
		failing_stage = {
			"connection": connection,
			"connect": first_mysql.connect,
			"create": create,
			"update": update,
			"cleanup": cleanup,
		}[stage]
		failing_stage.side_effect = [error, None]

		setup_mysql(explicit=True)

		sleep.assert_called_once_with(5)
		assert connection.call_count == 2
		assert mysql_class.call_count == (1 if stage == "connection" else 2)
		last_mysql = first_mysql if stage == "connection" else second_mysql
		update.assert_called_with(last_mysql, force=True)
		cleanup.assert_called_with(last_mysql)
		first_mysql.disconnect.assert_called_once_with()
		if stage != "connection":
			second_mysql.disconnect.assert_called_once_with()


@pytest.mark.parametrize("error_code", (1053, 2002, 2003, 2006, 2013, 2055, 2026))
def test_setup_mysql_connection_transient_failure_does_not_reconfigure_user(error_code: int) -> None:
	"""Let the setup retry handle an unavailable database without changing credentials."""
	error = OperationalError(None, None, Exception(error_code, "TLS/SSL error: unexpected eof while reading"))
	with (
		patch("opsiconfd.setup.backend.MySQLConnection") as mysql_class,
		patch("opsiconfd.setup.backend.setup_mysql_user") as setup_user,
	):
		mysql = mysql_class.return_value
		mysql.connect.side_effect = error

		with pytest.raises(OperationalError) as raised:
			setup_mysql_connection()

		assert raised.value is error
		mysql_class.assert_called_once_with()
		mysql.disconnect.assert_called_once_with()
		setup_user.assert_not_called()


def test_setup_mysql_stops_retrying_after_thirty_seconds() -> None:
	"""A persistent outage exhausts the retry window and raises the connection error."""
	error = OperationalError(None, None, Exception(2003, "Connection refused"))
	clock = 0.0

	def advance_clock(seconds: float) -> None:
		"""Advance the simulated clock instead of waiting."""
		nonlocal clock
		clock += seconds

	with (
		patch("opsiconfd.setup.backend.setup_mysql_connection", side_effect=error) as connection,
		patch("opsiconfd.setup.backend.time.monotonic", side_effect=lambda: clock),
		patch("opsiconfd.setup.backend.time.sleep", side_effect=advance_clock) as sleep,
	):
		with pytest.raises(OperationalError) as raised:
			setup_mysql()

		assert raised.value is error
		assert clock == 30
		assert connection.call_count == 7
		assert sleep.call_args_list == [call(5)] * 6


def test_setup_mysql_caps_retry_delay_at_remaining_time() -> None:
	"""Time spent in setup reduces the remaining retry delay."""
	error = OperationalError(None, None, Exception(2003, "Connection refused"))
	with (
		patch("opsiconfd.setup.backend.setup_mysql_connection", side_effect=error) as connection,
		patch("opsiconfd.setup.backend.time.monotonic", side_effect=[0, 28, 30]),
		patch("opsiconfd.setup.backend.time.sleep") as sleep,
	):
		with pytest.raises(OperationalError) as raised:
			setup_mysql()

		assert raised.value is error
		assert connection.call_count == 2
		sleep.assert_called_once_with(2)


@pytest.mark.parametrize(
	"error, interactive, force",
	(
		(OperationalError(None, None, Exception(1045, "Access denied")), False, False),
		(OperationalError(None, None, Exception(1064, "SQL syntax error")), False, False),
		(OperationalError(None, None, Exception(2026, "TLS/SSL error: certificate verify failed")), False, False),
		(RuntimeError("Invalid database configuration"), False, False),
		(OperationalError(None, None, Exception(2003, "Connection refused")), True, False),
		(OperationalError(None, None, Exception(2003, "Connection refused")), False, True),
	),
)
def test_setup_mysql_does_not_retry_permanent_errors_or_manual_configuration(error: Exception, interactive: bool, force: bool) -> None:
	"""Keep permanent failures and manual configuration outside the retry loop."""
	with (
		patch("opsiconfd.setup.backend.setup_mysql_connection", side_effect=error) as connection,
		patch("opsiconfd.setup.backend.time.sleep") as sleep,
	):
		with pytest.raises(type(error)) as raised:
			setup_mysql(interactive=interactive, force=force)

		assert raised.value is error
		connection.assert_called_once_with(interactive=interactive, force=force)
		sleep.assert_not_called()


@pytest.mark.parametrize(
	"mysql_address",
	("localhost", "/var/run/mysqld/mysqld.sock", "127.0.0.1", "::1", "10.10.1.2"),
)
def test_setup_mysql_user(mysql_address: str) -> None:
	root_mysql = MySQLConnection()
	root_mysql.connect()
	mysql = MySQLConnection()
	mysql.username = "test_user"
	statements = []

	def execute(self: MySQLSession, statement: str, params: Any | None = None) -> None:
		nonlocal statements
		statements.append(statement)
		if "ALTER USER" in statement:
			raise Exception("mock error")

	root_mysql.address = mysql_address
	with patch("opsiconfd.backend.mysql.MySQLSession.execute", execute):
		setup_mysql_user(root_mysql=root_mysql, mysql=mysql)
		expected_address = "localhost" if mysql_address != "10.10.1.2" else get_primary_ip_interface().ip.exploded
		assert statements == [
			f"CREATE USER IF NOT EXISTS 'test_user'@'{expected_address}'",
			f"ALTER USER 'test_user'@'{expected_address}' IDENTIFIED WITH mysql_native_password BY 'opsi'",
			f"ALTER USER 'test_user'@'{expected_address}' IDENTIFIED BY 'opsi'",
			f"SET PASSWORD FOR 'test_user'@'{expected_address}' = PASSWORD('opsi')",
			f"GRANT ALL ON opsi.* TO 'test_user'@'{expected_address}'",
			"FLUSH PRIVILEGES",
		]


def empty_legacy_data() -> LegacyFileBackendData:
	"""Return a migration snapshot containing only a configserver."""
	return LegacyFileBackendData(
		hosts=[OpsiConfigserver(id="server.test.invalid")],
		products=[],
		configs=[],
		groups=[],
		product_dependencies=[],
		product_properties=[],
		product_on_depots=[],
		product_on_clients=[],
		product_property_states=[],
		config_states=[],
		objects_to_groups=[],
	)


def test_file_mysql_migration_parses_before_database_drop(tmp_path: Path) -> None:
	"""A source parsing failure leaves the database and dispatch file untouched."""
	dispatch_conf = tmp_path / "dispatch.conf"
	dispatch_conf.write_text(".* : file\n", encoding="utf-8")
	with (
		get_config({"dispatch_config_file": str(dispatch_conf)}),
		patch("opsiconfd.setup.backend.LegacyFileBackendReader.read", side_effect=ValueError("invalid source")),
		patch("opsiconfd.setup.backend.drop_database") as drop_database_mock,
		pytest.raises(ValueError, match="invalid source"),
	):
		file_mysql_migration()

	assert dispatch_conf.exists()
	assert not dispatch_conf.with_suffix(".conf.old").exists()
	drop_database_mock.assert_not_called()


def test_file_mysql_migration_renames_dispatch_after_success(tmp_path: Path) -> None:
	"""A successful import archives the legacy dispatch configuration."""
	dispatch_conf = tmp_path / "dispatch.conf"
	dispatch_conf.write_text(".* : file, mysql\n", encoding="utf-8")
	mysql = MagicMock()
	mysql.disable_unique_hardware_addresses.return_value = nullcontext()
	mysql.disable_unique_systemUUIDs.return_value = nullcontext()
	backend = MagicMock()
	backend.events_disabled.return_value = nullcontext()
	legacy_data = empty_legacy_data()
	with (
		get_config({"dispatch_config_file": str(dispatch_conf)}),
		patch("opsiconfd.setup.backend.opsi_config.get", return_value="server.test.invalid"),
		patch("opsiconfd.setup.backend.LegacyFileBackendReader.read", return_value=legacy_data),
		patch("opsiconfd.setup.backend.get_mysql", return_value=mysql),
		patch("opsiconfd.backend.get_unprotected_backend", return_value=backend),
		patch("opsiconfd.setup.backend.drop_database"),
		patch("opsiconfd.setup.backend.create_database"),
		patch("opsiconfd.setup.backend.update_database"),
		patch("opsiconfd.setup.backend.import_legacy_file_backend") as import_mock,
	):
		file_mysql_migration()

	import_mock.assert_called_once_with(legacy_data, backend)
	assert not dispatch_conf.exists()
	assert dispatch_conf.with_suffix(".conf.old").read_text(encoding="utf-8") == ".* : file, mysql\n"
