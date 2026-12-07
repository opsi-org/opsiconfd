# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
setup tests
"""

import os
import resource
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from opsi.opsi.service.model import object

from opsiconfd.application.jsonrpc import store_deprecated_call
from opsiconfd.auth.saml import setup_saml
from opsiconfd.backend import get_unprotected_backend
from opsiconfd.backend.auth import RPCACE, read_acl_file
from opsiconfd.config import DEPRECATED_RPC_CALL_EXPIRE_SECONDS, SKIP_SETUP_ACTIONS, config
from opsiconfd.setup import cleanup_log_files, setup_file_permissions, setup_limits, setup_redis, setup_systemd
from opsiconfd.setup import setup as opsiconfd_setup
from opsiconfd.setup.files import (
	AGENT_ACL_BOOT_GETCONFIG_LINE,
	AGENT_ACL_USER_DELETE_SELF_LINE,
	migrate_acl_conf_add_agent,
	migrate_acl_conf_if_default,
)

from .utils import ACL_CONF_41, MockProcess, async_redis_client, clean_redis, get_config  # noqa: F401


def test_setup_limits() -> None:
	(soft_limit, hard_limit) = resource.getrlimit(resource.RLIMIT_NOFILE)
	soft_limit = 1000
	resource.setrlimit(resource.RLIMIT_NOFILE, (soft_limit, max(hard_limit, soft_limit)))
	setup_limits()
	(soft_limit, hard_limit) = resource.getrlimit(resource.RLIMIT_NOFILE)
	assert soft_limit == 20000


def test_setup_file_permissions() -> None:
	with (
		patch("opsi.opsi.service.server._permission.FilePermission.chmod") as mock_file_chmod,
		patch("opsi.opsi.service.server._permission.FilePermission.chown") as mock_file_chown,
		patch("opsi.opsi.service.server._permission.DirPermission.chmod"),
		patch("opsi.opsi.service.server._permission.DirPermission.chown"),
	):
		setup_file_permissions()
		mock_file_chmod.assert_called()
		mock_file_chown.assert_called()


def test_setup_systemd() -> None:
	with (
		patch("opsiconfd.setup.system.systemd_running", return_value=True),
		patch("opsiconfd.setup.system.run_command", return_value=MockProcess()) as mock_run,
	):
		setup_systemd()
		assert mock_run.call_count == 2
		assert mock_run.call_args_list[0][0][0] == ["systemctl", "daemon-reload"]
		assert mock_run.call_args_list[1][0][0] == ["systemctl", "enable", "opsiconfd.service"]


def test_cleanup_log_files(tmp_path: Path) -> None:
	invalid_link = tmp_path / "invalid_link.log"
	log_file = tmp_path / "opsiconfd.log"
	log_file_old = tmp_path / "opsiconfd.1.log"
	os.symlink(str(tmp_path / "notexisting"), str(invalid_link))
	log_file.write_text("")
	log_file_old.write_text("")
	os.utime(str(log_file_old), (0, 0))
	files = os.listdir(str(tmp_path))
	with get_config({"log_file": str(log_file)}):
		cleanup_log_files()
	files = os.listdir(str(tmp_path))
	assert files == [log_file.name]


@contextmanager
def mock_all() -> Generator[dict]:
	with (
		patch("opsiconfd.setup.setup_limits") as mock_setup_limits,
		patch("opsiconfd.setup.setup_backend") as mock_setup_backend,
		patch("opsiconfd.setup.setup_kiosk_icons") as mock_setup_kiosk_icons,
		patch("opsiconfd.setup.setup_users_and_groups") as mock_setup_users_and_groups,
		patch("opsiconfd.setup.setup_files") as mock_setup_files,
		patch("opsiconfd.setup.setup_systemd") as mock_setup_systemd,
		patch("opsiconfd.setup.setup_file_permissions") as mock_setup_file_permissions,
		patch("opsiconfd.setup.cleanup_log_files") as mock_cleanup_log_files,
		patch("opsiconfd.setup.setup_grafana") as mock_setup_grafana,
		patch("opsiconfd.setup.setup_metric_downsampling") as mock_setup_metric_downsampling,
		patch("opsiconfd.setup.setup_ssl") as mock_setup_ssl,
		patch("opsiconfd.setup.setup_samba") as mock_setup_samba,
		patch("opsiconfd.setup.setup_dhcpd") as mock_setup_dhcpd,
		patch("opsiconfd.setup.setup_sudoers") as mock_setup_sudoers,
		patch("opsiconfd.setup.setup_saml") as mock_setup_saml,
	):
		yield {
			"setup_limits": mock_setup_limits,
			"setup_backend": mock_setup_backend,
			"setup_kiosk_icons": mock_setup_kiosk_icons,
			"setup_users_and_groups": mock_setup_users_and_groups,
			"setup_files": mock_setup_files,
			"setup_systemd": mock_setup_systemd,
			"setup_file_permissions": mock_setup_file_permissions,
			"cleanup_log_files": mock_cleanup_log_files,
			"setup_grafana": mock_setup_grafana,
			"setup_metric_downsampling": mock_setup_metric_downsampling,
			"setup_ssl": mock_setup_ssl,
			"setup_samba": mock_setup_samba,
			"setup_dhcpd": mock_setup_dhcpd,
			"setup_sudoers": mock_setup_sudoers,
			"setup_saml": mock_setup_saml,
		}


def test_setup_skip_all() -> None:
	with mock_all() as funcs, get_config({"skip_setup": ["all"]}) as config:
		opsiconfd_setup()
		assert config.skip_setup == SKIP_SETUP_ACTIONS
		for mock in funcs.values():
			mock.assert_not_called()


def test_setup_skip_ssl() -> None:
	with get_config({"skip_setup": ["ssl", "log_files"]}) as config:
		assert config.skip_setup == ["ssl", "log_files", "opsi_ca", "server_cert"]


def test_setup_skip_users_and_files() -> None:
	with mock_all() as funcs, get_config({"skip_setup": ["users", "files"]}):
		opsiconfd_setup(explicit=True)
		funcs["setup_users_and_groups"].assert_not_called()
		funcs["setup_files"].assert_not_called()
		funcs["setup_ssl"].assert_called()


def test_setup_explicit() -> None:
	with mock_all() as funcs:
		opsiconfd_setup(explicit=False)
		funcs["setup_systemd"].assert_not_called()
	with mock_all() as funcs:
		opsiconfd_setup(explicit=True)
		funcs["setup_systemd"].assert_called()


def test_migrate_acl_conf_if_default(tmp_path: Path) -> None:
	acl_file = tmp_path / "acl.conf"
	acl_file.write_text(ACL_CONF_41, encoding="utf-8")
	acl_conf_43 = Path("opsiconfd_data/etc/backendManager/acl.conf").read_text(encoding="utf-8")
	with get_config({"acl_file": str(acl_file)}):
		migrate_acl_conf_if_default()
	assert acl_file.read_text(encoding="utf-8") == acl_conf_43


def test_migrate_acl_conf_add_agent(tmp_path: Path) -> None:
	default_lines = Path("opsiconfd_data/etc/backendManager/acl.conf").read_text(encoding="utf-8").split("\n")
	# Default acl.conf of a version without agent support
	old_lines = [line for line in default_lines if not line.startswith(("boot_getConfig", "user_deleteSelf"))]
	assert not any("opsi_agent" in line for line in old_lines if not line.startswith("#"))
	old_acl_conf = "\n".join(old_lines)
	acl_file = tmp_path / "acl.conf"
	acl_file.write_text(old_acl_conf, encoding="utf-8")

	with get_config({"acl_file": str(acl_file)}):
		migrate_acl_conf_add_agent()
		migrated = acl_file.read_text(encoding="utf-8")
		migrated_lines = migrated.split("\n")
		agent_lines = (AGENT_ACL_BOOT_GETCONFIG_LINE, AGENT_ACL_USER_DELETE_SELF_LINE)
		for agent_line in agent_lines:
			assert migrated_lines.count(agent_line) == 1
		# Only inserted before the first entry matching the method
		assert migrated_lines.index(AGENT_ACL_BOOT_GETCONFIG_LINE) < next(
			idx for idx, line in enumerate(migrated_lines) if line.startswith(".*_get.*")
		)
		assert migrated_lines.index(AGENT_ACL_USER_DELETE_SELF_LINE) < next(
			idx for idx, line in enumerate(migrated_lines) if line.startswith("user_.*")
		)
		assert [line for line in migrated_lines if line not in agent_lines] == old_lines
		assert (tmp_path / "acl.conf.pre-agent").read_text(encoding="utf-8") == old_acl_conf

		# Second run changes nothing
		(tmp_path / "acl.conf.pre-agent").unlink()
		migrate_acl_conf_add_agent()
		assert acl_file.read_text(encoding="utf-8") == migrated
		assert not (tmp_path / "acl.conf.pre-agent").exists()

		# The migrated file results in the same ACEs for agents as the default
		migrated_acl = read_acl_file(acl_file)
		default_file = tmp_path / "default.conf"
		default_file.write_text("\n".join(default_lines), encoding="utf-8")
		default_acl = read_acl_file(default_file)

		def agent_aces(acl: list[RPCACE], method: str) -> list[tuple[str, str | None, set[str], set[str]]]:
			return sorted(
				(ace.type, ace.id, ace.allowed_attributes, ace.denied_attributes)
				for ace in acl
				if ace.method_re.pattern == method and ace.type == "opsi_agent"
			)

		assert agent_aces(migrated_acl, "boot_getConfig") == agent_aces(default_acl, "boot_getConfig")
		assert agent_aces(migrated_acl, "boot_getConfig")
		assert agent_aces(migrated_acl, "user_deleteSelf") == agent_aces(default_acl, "user_deleteSelf")
		assert agent_aces(migrated_acl, "user_deleteSelf")
		assert not agent_aces(migrated_acl, "host_get.*")
		assert not agent_aces(migrated_acl, "user_.*")


def test_migrate_acl_conf_add_agent_user_delete_self_only(tmp_path: Path) -> None:
	user_line = "user_.* : sys_group({admingroup}); opsi_depotserver"
	host_get_line = "host_get.* : sys_group({admingroup}); opsi_client"
	old_lines = [AGENT_ACL_BOOT_GETCONFIG_LINE, host_get_line, user_line, ""]
	acl_file = tmp_path / "acl.conf"
	acl_file.write_text("\n".join(old_lines), encoding="utf-8")
	with get_config({"acl_file": str(acl_file)}):
		migrate_acl_conf_add_agent()
		migrated = acl_file.read_text(encoding="utf-8")
		assert migrated.split("\n") == [
			AGENT_ACL_BOOT_GETCONFIG_LINE,
			host_get_line,
			AGENT_ACL_USER_DELETE_SELF_LINE,
			user_line,
			"",
		]

		# Second run changes nothing
		(tmp_path / "acl.conf.pre-agent").unlink()
		migrate_acl_conf_add_agent()
		assert acl_file.read_text(encoding="utf-8") == migrated
		assert not (tmp_path / "acl.conf.pre-agent").exists()


def test_migrate_acl_conf_add_agent_existing_user_delete_self_entry(tmp_path: Path) -> None:
	acl_conf = "user_deleteSelf : sys_group({admingroup})\nuser_.* : sys_group({admingroup})\n"
	acl_file = tmp_path / "acl.conf"
	acl_file.write_text(acl_conf, encoding="utf-8")
	with get_config({"acl_file": str(acl_file)}):
		migrate_acl_conf_add_agent()
	# Only the missing boot_getConfig entry is added
	assert acl_file.read_text(encoding="utf-8").split("\n") == [
		"user_deleteSelf : sys_group({admingroup})",
		"user_.* : sys_group({admingroup})",
		AGENT_ACL_BOOT_GETCONFIG_LINE,
		"",
	]


def test_migrate_acl_conf_add_agent_existing_entry(tmp_path: Path) -> None:
	acl_conf = (
		"boot_getConfig : sys_group({admingroup})\nuser_deleteSelf : sys_group({admingroup})\n"
		"host_get.* : sys_group({admingroup})\n.* : sys_group({admingroup})\n"
	)
	acl_file = tmp_path / "acl.conf"
	acl_file.write_text(acl_conf, encoding="utf-8")
	with get_config({"acl_file": str(acl_file)}):
		migrate_acl_conf_add_agent()
	assert acl_file.read_text(encoding="utf-8") == acl_conf
	assert not (tmp_path / "acl.conf.pre-agent").exists()


def test_migrate_acl_conf_add_agent_keeps_host_get_entry(tmp_path: Path) -> None:
	host_get_line = "host_get.* : sys_group({admingroup}); opsi_client"
	acl_file = tmp_path / "acl.conf"
	acl_file.write_text(f"{host_get_line}\nlog_.* : sys_group({{admingroup}})\n", encoding="utf-8")
	with get_config({"acl_file": str(acl_file)}):
		migrate_acl_conf_add_agent()
	assert acl_file.read_text(encoding="utf-8").split("\n") == [
		host_get_line,
		"log_.* : sys_group({admingroup})",
		AGENT_ACL_BOOT_GETCONFIG_LINE,
		AGENT_ACL_USER_DELETE_SELF_LINE,
		"",
	]


def test_migrate_acl_conf_add_agent_missing_file(tmp_path: Path) -> None:
	acl_file = tmp_path / "acl.conf"
	with get_config({"acl_file": str(acl_file)}):
		migrate_acl_conf_add_agent()
	assert not acl_file.exists()


def test_rename_server() -> None:
	backend = get_unprotected_backend()

	with get_config({"rename_server": "new-server-id"}), pytest.raises(ValueError):
		opsiconfd_setup(explicit=True)

	old_server_id = backend.host_getIdents(type="OpsiConfigserver")[0]

	config1 = object.UnicodeConfig(id="test1")
	config_state1 = object.ConfigState(configId="test1", objectId=old_server_id, values=["configserver-value"])
	backend.config_createObjects([config1])
	backend.configState_createObjects([config_state1])

	with patch("opsiconfd.setup.restart_opsiconfd_if_running") as mock, get_config({"rename_server": "new-server-id.opsi.test"}):
		opsiconfd_setup(explicit=True)
		new_server_id = backend.host_getIdents(type="OpsiConfigserver")[0]
		assert new_server_id == "new-server-id.opsi.test"
		config_states = backend.configState_getObjects(objectId=new_server_id, configId="test1")
		assert len(config_states) == 1
		assert config_states[0].objectId == new_server_id
		assert config_states[0].values == ["configserver-value"]
		assert mock.called

	with get_config({"rename_server": old_server_id}):
		opsiconfd_setup(explicit=True)
		assert backend.host_getIdents(type="OpsiConfigserver")[0] == old_server_id


def test_setup_saml(tmp_path: Path) -> None:
	config_file = tmp_path / "opsiconfd.conf"

	conf_data = "saml-sp-client-signature = false\n"
	config_file.write_text(conf_data, encoding="utf-8")
	with get_config(["--config-file", str(config_file)]):
		setup_saml()
	assert config_file.read_text(encoding="utf-8") == conf_data

	conf_data = "saml-sp-client-signature = true\n"
	config_file.write_text(conf_data, encoding="utf-8")
	with get_config(["--config-file", str(config_file)]):
		setup_saml()

	conf: dict[str, str] = {}
	for line in config_file.read_text(encoding="utf-8").split("\n"):
		line = line.strip()
		if line:
			key_val = line.split("=", 1)
			conf[key_val[0].strip()] = key_val[1].strip()
	assert len(conf) == 3
	assert conf["saml-sp-client-signature"] == "true"
	assert conf["saml-sp-private-key"]
	assert conf["saml-sp-x509-cert"]
	cert = x509.load_pem_x509_certificate(
		("-----BEGIN CERTIFICATE-----\n" + conf["saml-sp-x509-cert"] + "\n-----END CERTIFICATE-----\n").encode("utf-8")
	)
	key = serialization.load_pem_private_key(
		("-----BEGIN PRIVATE KEY-----\n" + conf["saml-sp-private-key"] + "\n-----END PRIVATE KEY-----\n").encode("utf-8"), password=None
	)
	assert cert.public_key() == key.public_key()


async def test_setup_redis() -> None:
	redis = await async_redis_client()
	obsolete_keys = [
		"status",
		f"{config.redis_key('stats')}:client:failed_auth",
		f"{config.redis_key('stats')}:client:num_http_request",
		f"{config.redis_key('stats')}:client:sum_http_request",
		f"{config.redis_key('stats')}:client:sum_http_request_number",
	]
	for key in obsolete_keys:
		await redis.set(key, "test")

	dep_prefix = f"{config.redis_key('stats')}:rpcs:deprecated"

	await store_deprecated_call("getClientIds_list", "10.10.10.10/user-agent-1")
	await store_deprecated_call("getPossibleMethods_listOfHashes", "10.10.10.11/user-agent-2")
	await redis.set(
		f"{dep_prefix}:getPossibleMethods_listOfHashes:last_call",
		(datetime.now(tz=UTC) - timedelta(seconds=DEPRECATED_RPC_CALL_EXPIRE_SECONDS + 1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
	)
	await store_deprecated_call("readLog", "10.10.10.11/user-agent-3")
	await redis.delete(f"{dep_prefix}:readLog:last_call")

	setup_redis()

	for key in obsolete_keys:
		assert await redis.get(key) is None

	assert await redis.smembers(f"{dep_prefix}:methods") == {b"getClientIds_list"}
	assert await redis.get(f"{dep_prefix}:getClientIds_list:count") == b"1"
	assert await redis.smembers(f"{dep_prefix}:getClientIds_list:clients") == {b"user-agent-1"}

	for method in ["getPossibleMethods_listOfHashes", "readLog"]:
		assert not await redis.get(f"{dep_prefix}:{method}:last_call")
		assert not await redis.get(f"{dep_prefix}:{method}:count")
		assert not await redis.smembers(f"{dep_prefix}:{method}:clients")
