# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
config tests
"""

from __future__ import annotations

import os
from argparse import ArgumentTypeError
from pathlib import Path
from threading import Thread
from typing import Any
from unittest.mock import patch

import pytest
from opsi.opsi.service.model.object import AuditLogEventType
from rich.text import Text

from opsiconfd.audit_log import audit_log_event_enabled
from opsiconfd.config import audit_log_event_actor, ip_address, mask_secrets, network_address, str2bool
from opsiconfd.config import config as opsiconfd_config

from .utils import (  # noqa: F401
	OpsiconfdTestClient,
	get_config,
	test_client,
)


@pytest.mark.parametrize(
	"value, expected_value, exception",
	[
		("10.10.0.0/16", "10.10.0.0/16", None),
		("10.10.0.0/255.255.255.0", "10.10.0.0/24", None),
		("10.10.10.10/16", None, ArgumentTypeError),
		("10.10.10.10", "10.10.10.10/32", None),
		("fe80:0000::/10", "fe80::/10", None),
		("2001:0db8:1234:0000:0000:0000:0000:0000/48", "2001:db8:1234::/48", None),
	],
)
def test_network_address(value: Any, expected_value: Any, exception: type[Exception] | None) -> None:
	if exception:
		with pytest.raises(exception):
			network_address(value)
	else:
		assert network_address(value) == expected_value


@pytest.mark.parametrize(
	"value, expected_value, exception",
	[
		("10.10.0.1", "10.10.0.1", None),
		("10.10.0.1/32", None, ArgumentTypeError),
		("2001:0db8:1234:0000:0000:0000:0000:0001", "2001:db8:1234::1", None),
		("::1", "::1", None),
		("127.0.0.1", "127.0.0.1", None),
	],
)
def test_ip_address(value: Any, expected_value: Any, exception: type[Exception] | None) -> None:
	if exception:
		with pytest.raises(exception):
			ip_address(value)
	else:
		assert ip_address(value) == expected_value


@pytest.mark.parametrize(
	"value, expected_value",
	[("yes", True), ("y", True), ("true", True), ("1", True), (True, True), ("0", False), ("no", False), ("false", False), (False, False)],
)
def test_str2bool(value: Any, expected_value: bool) -> None:
	assert str2bool(value) is expected_value


@pytest.mark.parametrize(
	"arguments, config_name, expected_value",
	[
		(["--backend-config-dir", "/test"], "backend_config_dir", "/test"),
		(["--dispatch-config-file", "/filename"], "dispatch_config_file", "/filename"),
		(["--extension-config-dir", "/test"], "extension_config_dir", "/test"),
		(["--run-as-user", "root"], "run_as_user", "root"),
		(["--networks", "10.10.10.0/24", "10.10.20.0/24"], "networks", ["10.10.10.0/24", "10.10.20.0/24", "127.0.0.1/32"]),
		(["--admin-networks", "10.10.10.0/24", "10.10.20.0/24"], "admin_networks", ["10.10.10.0/24", "10.10.20.0/24", "127.0.0.1/32"]),
		(["--audit-log-enabled"], "audit_log_enabled", True),
		(["--audit-log-retention-days", "90"], "audit_log_retention_days", 90),
		(
			["--max-sessions-excludes", "10.10.10.0/24", "example.org", "127.0.0.1"],
			"max_sessions_excludes",
			["10.10.10.0/24", "example.org", "127.0.0.1/32"],
		),
		(["--symlink-logs"], "symlink_logs", True),
		([], "ssl_verify_x509_strict", True),
		(["--ssl-verify-x509-strict", "false"], "ssl_verify_x509_strict", False),
	],
)
def test_cmdline(arguments: list[str], config_name: str, expected_value: Any) -> None:
	with get_config(arguments) as conf:
		assert getattr(conf, config_name) == expected_value


def test_audit_log_exclude_actors() -> None:
	arguments = ["--audit-log-exclude-actors", "authentication.login.succeeded:client", "authentication.logout:client"]
	with get_config(arguments) as conf:
		assert conf.audit_log_exclude_actors == ["authentication.login.succeeded:client", "authentication.logout:client"]
	with get_config([]) as conf:
		assert conf.audit_log_exclude_actors == []


@pytest.mark.parametrize("value", ["authentication.login.succeeded", "unknown.event:client", "authentication.logout:robot", ":client"])
def test_audit_log_event_actor_invalid(value: str) -> None:
	with pytest.raises(ArgumentTypeError):
		audit_log_event_actor(value)


def test_audit_log_event_enabled_exclude_actors() -> None:
	event = AuditLogEventType.AUTHENTICATION_LOGIN_SUCCEEDED
	other_event = AuditLogEventType.AUTHENTICATION_LOGOUT
	conf = {"audit_log_enabled": True, "audit_log_exclude_actors": [f"{event.value}:client"]}
	with patch("opsiconfd.audit_log.module_available", return_value=True), get_config(conf):
		assert audit_log_event_enabled(event) is True
		assert audit_log_event_enabled(event, "user") is True
		assert audit_log_event_enabled(event, "client") is False
		assert audit_log_event_enabled(other_event, "client") is True


def test_restore_cmdline_keep_users() -> None:
	parser = opsiconfd_config._parser
	sub_command = opsiconfd_config._sub_command
	pytest_mode = opsiconfd_config._pytest
	try:
		opsiconfd_config._parser = None
		opsiconfd_config._sub_command = "restore"
		opsiconfd_config._pytest = False
		conf = opsiconfd_config.get_parser().parse_args(["--keep-users", "/tmp/backup.msgpack.lz4"], config_file_contents="")
		assert conf.keep_users is True
	finally:
		opsiconfd_config._parser = parser
		opsiconfd_config._sub_command = sub_command
		opsiconfd_config._pytest = pytest_mode


@pytest.mark.parametrize(
	"varname, value, config_name, expected_value",
	[
		("OPSICONFD_BACKEND_CONFIG_DIR", "/test", "backend_config_dir", "/test"),
		("OPSICONFD_DISPATCH_CONFIG_FILE", "/filename", "dispatch_config_file", "/filename"),
		("OPSICONFD_EXTENSION_CONFIG_DIR", "/test", "extension_config_dir", "/test"),
		("OPSICONFD_RUN_AS_USER", "root", "run_as_user", "root"),
		("OPSICONFD_ADMIN_NETWORKS", "[10.10.10.0/24,10.10.20.0/24]", "admin_networks", ["10.10.10.0/24", "10.10.20.0/24", "127.0.0.1/32"]),
		(
			"OPSICONFD_MAX_SESSIONS_EXCLUDES",
			"[10.10.10.0/24,example.org]",
			"max_sessions_excludes",
			["10.10.10.0/24", "example.org", "127.0.0.1/32"],
		),
		("OPSICONFD_AUDIT_LOG_ENABLED", "yes", "audit_log_enabled", True),
		("OPSICONFD_AUDIT_LOG_RETENTION_DAYS", "90", "audit_log_retention_days", 90),
		("OPSICONFD_SYMLINK_LOGS", "yes", "symlink_logs", True),
		("OPSICONFD_SSL_VERIFY_X509_STRICT", "false", "ssl_verify_x509_strict", False),
		("OPSICONFD_SSL_CA_KEY_PASSPHRASE", "", "ssl_ca_key_passphrase", None),
		("OPSICONFD_SSL_SERVER_KEY_PASSPHRASE", "", "ssl_server_key_passphrase", None),
	],
)
def test_environment_vars(varname: str, value: str, config_name: str, expected_value: Any) -> None:
	os.environ[varname] = value
	with get_config([], with_env=True) as conf:
		try:
			assert getattr(conf, config_name) == expected_value
		finally:
			del os.environ[varname]


@pytest.mark.parametrize(
	"env_vars, config_name, expected_value",
	[
		(
			{"REDIS_HOST": "redis.example.test", "REDIS_PORT": "6380", "REDIS_PROTOCOL": "rediss"},
			"redis_internal_url",
			"rediss://redis.example.test:6380",
		),
		(
			{
				"REDIS_HOST": "redis.example.test",
				"REDIS_PORT": "6380",
				"REDIS_USER": "redis-admin",
				"REDIS_PASSWORD": "secret@redis",
				"REDIS_DATABASE": "3",
			},
			"redis_internal_url",
			"redis://redis-admin:secret%40redis@redis.example.test:6380?db=3",
		),
		(
			{"REDIS_HOST": "/var/run/redis/redis.sock", "REDIS_DATABASE": "1"},
			"redis_internal_url",
			"unix:///var/run/redis/redis.sock?db=1",
		),
		({"GRAFANA_HOST": "grafana.example.test"}, "grafana_internal_url", "http://grafana.example.test:3000"),
		(
			{
				"GRAFANA_HOST": "grafana.example.test",
				"GRAFANA_PORT": "3001",
				"GRAFANA_PROTOCOL": "https",
				"GF_SECURITY_ADMIN_USER": "grafana-admin",
				"GF_SECURITY_ADMIN_PASSWORD": "grafana:secret",
			},
			"grafana_internal_url",
			"https://grafana-admin:grafana%3Asecret@grafana.example.test:3001",
		),
		(
			{
				"MYSQL_USER": "opsi",
				"MYSQL_PASSWORD": "mysql:secret",
				"MYSQL_HOST": "mysql.example.test",
				"MYSQL_PORT": "3307",
				"MYSQL_DATABASE": "opsi_db",
			},
			"mysql_internal_url",
			"mysql://opsi:mysql%3Asecret@mysql.example.test:3307/opsi_db",
		),
		(
			{
				"MYSQL_PROTOCOL": "mariadb",
				"MYSQL_USER": "opsi",
				"MYSQL_PASSWORD": "mysql_secret",
				"MYSQL_HOST": "mysql.example.test",
				"MYSQL_PORT": "3307",
				"MYSQL_DATABASE": "opsi_db",
				"MYSQL_PROPERTIES": "ssl=true&charset=utf8mb4",
			},
			"mysql_internal_url",
			"mariadb://opsi:mysql_secret@mysql.example.test:3307/opsi_db?ssl=true&charset=utf8mb4",
		),
		(
			{
				"MYSQL_PASSWORD": "mysql_secret",
				"MYSQL_HOST": "/var/run/mysql/mysql.sock",
				"MYSQL_PORT": "3307",
				"MYSQL_DATABASE": "opsi_db",
				"MYSQL_PROPERTIES": "ssl=true&charset=utf8mb4",
			},
			"mysql_internal_url",
			"mysql://:mysql_secret@localhost/opsi_db?unix_socket=%2Fvar%2Frun%2Fmysql%2Fmysql.sock&ssl=true&charset=utf8mb4",
		),
	],
)
def test_internal_url_environment_vars(env_vars: dict[str, str], config_name: str, expected_value: str) -> None:
	with patch.dict(os.environ, env_vars, clear=True), get_config([], with_env=True) as conf:
		assert getattr(conf, config_name) == expected_value


@pytest.mark.parametrize(
	"env_vars, config_name, expected_value",
	[
		(
			{"OPSICONFD_REDIS_INTERNAL_URL": "redis://configured", "REDIS_HOST": "redis.example.test"},
			"redis_internal_url",
			"redis://configured",
		),
		(
			{"OPSICONFD_GRAFANA_INTERNAL_URL": "http://configured:3000", "GRAFANA_HOST": "grafana.example.test"},
			"grafana_internal_url",
			"http://configured:3000",
		),
		(
			{
				"OPSICONFD_MYSQL_INTERNAL_URL": "mysql://configured/opsi",
				"MYSQL_USER": "opsi",
				"MYSQL_PASSWORD": "secret",
				"MYSQL_HOST": "mysql.example.test",
				"MYSQL_PORT": "3306",
				"MYSQL_DATABASE": "opsi",
			},
			"mysql_internal_url",
			"mysql://configured/opsi",
		),
	],
)
def test_internal_url_environment_vars_do_not_override_opsiconfd_env_vars(
	env_vars: dict[str, str], config_name: str, expected_value: str
) -> None:
	with patch.dict(os.environ, env_vars, clear=True), get_config([], with_env=True) as conf:
		assert getattr(conf, config_name) == expected_value


@pytest.mark.parametrize(
	"varname, value, config_name, expected_value",
	[
		("backend-config-dir", "/test", "backend_config_dir", "/test"),
		("dispatch-config-file", "/filename", "dispatch_config_file", "/filename"),
		("extension-config-dir", "/test", "extension_config_dir", "/test"),
		("admin-networks", "[10.10.10.0/24,10.10.20.0/24]", "admin_networks", ["10.10.10.0/24", "10.10.20.0/24", "127.0.0.1/32"]),
		("audit-log-enabled", "true", "audit_log_enabled", True),
		("audit-log-retention-days", "90", "audit_log_retention_days", 90),
		("max-sessions-excludes", "[10.10.10.0/24,example.org]", "max_sessions_excludes", ["10.10.10.0/24", "example.org", "127.0.0.1/32"]),
		("symlink-logs", "1", "symlink_logs", True),
		("symlink-logs", "false", "symlink_logs", False),
		("symlink-logs", "no", "symlink_logs", False),
		("ssl-verify-x509-strict", "false", "ssl_verify_x509_strict", False),
	],
)
def test_config_file(tmp_path: Path, varname: str, value: str, config_name: str, expected_value: Any) -> None:
	conf_file = tmp_path / "opsiconfd.conf"
	conf_file.write_text(f"{varname} = {value}")
	with get_config(["--config-file", str(conf_file)]) as conf:
		assert getattr(conf, config_name) == expected_value


def test_config_file_run_as_user_rejected(tmp_path: Path) -> None:
	conf_file = tmp_path / "opsiconfd.conf"
	conf_file.write_text("run-as-user = root", encoding="utf-8")

	with pytest.raises(ValueError, match="run-as-user.*configuration file.*--run-as-user root.*OPSICONFD_RUN_AS_USER"):
		with get_config(["--config-file", str(conf_file)]):
			pass


@pytest.mark.parametrize("force_color", ["0", "1"])
def test_help(monkeypatch: pytest.MonkeyPatch, force_color: str) -> None:
	monkeypatch.delenv("NO_COLOR", raising=False)
	monkeypatch.setenv("FORCE_COLOR", force_color)
	text = ""

	def print_message(self: Any, message: str, file: Any = None) -> None:
		nonlocal text
		text = Text.from_ansi(message).plain

	with patch("argparse.ArgumentParser._print_message", print_message), patch("sys.stdout.isatty", lambda: True):
		with pytest.raises(SystemExit), get_config(["--help"]):
			pass

		# Assert that extended help options does not appear in normal help
		assert "Set maximum log message length" not in text
		# Assert that choices are shown in help
		assert "{inactive,totp_optional,totp_mandatory}" in text
		# Assert thate env vars are shown in help
		assert "[env var: OPSICONFD_ADMIN_NETWORKS]" in text
		# Assert that default values are shown in help
		assert "(default: ['127.0.0.1/32', '::1/128'])" in text

		text = ""
		with pytest.raises(SystemExit), get_config(["--ex-help"]):
			pass
		# Assert that extended help options appear in extended help
		assert "Set maximum log message length" in text


def test_update_config_files(tmp_path: Path) -> None:
	config_file = tmp_path / "opsiconfd.conf"
	config_file.write_text(("# comment\nlog-level = 1\nrun-as-user = opsiconfd\n\n"), encoding="utf-8")

	with get_config(["--config-file", str(config_file)]) as conf:
		conf._update_config_file()

	data = config_file.read_text(encoding="utf-8")
	assert data == ("# comment\nlog-level = 1\n\n")


def test_set_config_in_config_file_rejects_run_as_user(tmp_path: Path) -> None:
	config_file = tmp_path / "opsiconfd.conf"
	config_file.write_text("log-level = 1\n", encoding="utf-8")

	with get_config(["--config-file", str(config_file)]) as conf:
		with pytest.raises(ValueError, match="run-as-user.*configuration file.*--run-as-user root.*OPSICONFD_RUN_AS_USER"):
			conf.set_config_in_config_file("run-as-user", "root")

		data = conf.set_config_in_config_file("run-as-user", "opsiconfd")

	assert data == "log-level = 1\n"
	assert config_file.read_text(encoding="utf-8") == "log-level = 1\n"


@pytest.mark.parametrize(
	"old_lines, configs1, new_lines1, configs2, new_lines2",
	(
		(
			("# comment\n", "  other-value = [1, 2, 3] \n\n", "  # other comment\n", "log-level = 1\n", "\n"),
			{"grafana-internal-url": "redis://username:password@hostname:123/path"},
			(
				"# comment\n",
				"  other-value = [1, 2, 3] \n\n",
				"  # other comment\n",
				"log-level = 1\n",
				"\n",
				"grafana-internal-url = redis://username:password@hostname:123/path\n",
			),
			{"grafana-internal-url": "redis://username:password@hostname:123/new-path"},
			(
				"# comment\n",
				"  other-value = [1, 2, 3] \n\n",
				"  # other comment\n",
				"log-level = 1\n",
				"\n",
				"grafana-internal-url = redis://username:password@hostname:123/new-path\n",
			),
		),
		(
			("log-level = 1",),
			{"grafana-internal-url": "redis://username:password@hostname:123/path"},
			(
				"log-level = 1\n",
				"grafana-internal-url = redis://username:password@hostname:123/path\n",
			),
			{"grafana-internal-url": "redis://username:password@hostname:123/new-path"},
			(
				"log-level = 1\n",
				"grafana-internal-url = redis://username:password@hostname:123/new-path\n",
			),
		),
		(
			("",),
			{"grafana-internal-url": "redis://username:password@hostname:123/path"},
			("grafana-internal-url = redis://username:password@hostname:123/path\n",),
			{"grafana-internal-url": "redis://username:password@hostname:123/new-path"},
			("grafana-internal-url = redis://username:password@hostname:123/new-path\n",),
		),
	),
)
def test_set_config_in_config_file(
	tmp_path: Path,
	old_lines: tuple[str],
	configs1: dict[str, str],
	new_lines1: tuple[str],
	configs2: dict[str, str],
	new_lines2: tuple[str],
) -> None:
	config_file = tmp_path / "opsiconfd.conf"
	config_file.write_text("".join(old_lines), encoding="utf-8")

	class SetConfigThread(Thread):
		def __init__(self, func: str) -> None:
			super().__init__(daemon=True)
			self.func = func
			self.err: Exception | None = None

		def run(self) -> None:
			try:
				getattr(self, self.func)()
			except Exception as err:
				self.err = err

		def set_configs1(self) -> None:
			for key, val in configs1.items():
				data = conf.set_config_in_config_file(key, val)
				assert data == "".join(new_lines1)

		def set_configs2(self) -> None:
			for key, val in configs2.items():
				data = conf.set_config_in_config_file(key, val)
				assert data == "".join(new_lines2)

	with get_config(["--config-file", str(config_file)]) as conf:
		for func in ("set_configs1", "set_configs2"):
			print("---------------------------------------------------------")
			print("Running", func)
			threads: list[SetConfigThread] = []
			for _ in range(20):
				threads.append(SetConfigThread(func=func))
			for thread in threads:
				thread.start()
			for thread in threads:
				thread.join()
				if thread.err:
					print(f"Error in thread ({func})")
					raise thread.err


def test_disabled_features(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	res = test_client.get("/status")
	assert res.status_code == 200
	with get_config({"disabled_features": ["status-page"]}):
		res = test_client.get("/status")
		assert res.status_code == 404


@pytest.mark.parametrize(
	"args, expected",
	[
		([], None),
		(["--set-depot-user-password"], True),
		(["--set-depot-user-password", "secret123"], "secret123"),
		(["--set-depot-user-password", ""], ""),
	],
)
def test_set_depot_user_password_arg(args: list[str], expected: bool | str | None) -> None:
	"""Parse the optional depot password with the production setup parser."""
	with patch.multiple(opsiconfd_config, _parser=None, _sub_command="setup", _pytest=False):
		conf = opsiconfd_config.get_parser().parse_args(args, config_file_contents="", env_vars={})
		assert conf.set_depot_user_password == expected


def test_mask_secrets() -> None:
	conf = {
		"ssl_server_key_passphrase": "my_passphrase",
		"ssl_ca_key_passphrase": "my_ca_passphrase",
		"saml_sp_private_key": "my_private_key",
		"grafana_internal_url": "http://user:password@hostname:123/path",
		"other_config": "other_value",
		"some_password": "my_password",
		"other-passphrase-for-test": "my_other_passphrase",
		"database-encryption-keys": ["0=7be4a050e419cafe9945dcfa15856503c43f3622e521ad7288133cf556458d3a"],
	}
	masked_conf = mask_secrets(conf)
	assert masked_conf["ssl_server_key_passphrase"] == "********"
	assert masked_conf["ssl_ca_key_passphrase"] == "********"
	assert masked_conf["saml_sp_private_key"] == "********"
	assert masked_conf["grafana_internal_url"] == "http://********@hostname:123/path"
	assert masked_conf["other_config"] == "other_value"
	assert masked_conf["some_password"] == "********"
	assert masked_conf["other-passphrase-for-test"] == "********"
	assert masked_conf["database-encryption-keys"] == ["********"]
