# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test opsiconfd.backend.rpc.general
"""

import os
import pwd
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import UUID

import pytest
from opsi.exception import BackendPermissionDeniedError
from opsi.opsi.licensing import OpsiLicense, OpsiLicensePool, generate_key_pair, get_default_opsi_license_pool
from opsi.opsi.licensing._licensing import OPSI_CLIENT_INACTIVE_AFTER
from opsi.opsi.service.model.object import LocalbootProduct, OpsiClient, ProductOnClient, User

from opsiconfd.backend.rpc import FAST_PATH_MISS
from opsiconfd.backend.rpc.general import licensing_info_cache
from opsiconfd.utils.cryptography import decrypt
from tests.utils import (  # noqa: F401
	ADMIN_PASS,
	ADMIN_USER,
	Config,
	OpsiconfdTestClient,
	UnprotectedBackend,
	backend,
	clean_mysql,
	get_config,
	test_client,
)


@pytest.mark.parametrize(
	"last_seen_days, macos, linux, windows",
	[
		(OPSI_CLIENT_INACTIVE_AFTER - 1000, 1, 2, 6),
		(OPSI_CLIENT_INACTIVE_AFTER - 1, 1, 2, 6),
		(OPSI_CLIENT_INACTIVE_AFTER, 1, 1, 4),
		(OPSI_CLIENT_INACTIVE_AFTER + 1, 1, 1, 4),
		(OPSI_CLIENT_INACTIVE_AFTER + 1000, 1, 1, 4),
	],
)
def test_get_client_info(
	backend: UnprotectedBackend,  # noqa: F811
	last_seen_days: int,
	macos: int,
	linux: int,
	windows: int,
) -> None:
	hosts = backend.host_getIdents(type="OpsiClient")
	assert len(hosts) == 0

	now = datetime.now(tz=UTC)
	now_str = now.strftime("%Y-%m-%d %H:%M:%S")
	last_seen = now - timedelta(days=last_seen_days)
	last_seen_str = last_seen.strftime("%Y-%m-%d %H:%M:%S")

	client1 = OpsiClient(id="test-backend-rpc-general-1.opsi.org", lastSeen=now_str)
	client2 = OpsiClient(id="test-backend-rpc-general-2.opsi.org", lastSeen=now_str)
	client3 = OpsiClient(id="test-backend-rpc-general-3.opsi.org", lastSeen=last_seen_str)
	client4 = OpsiClient(id="test-backend-rpc-general-4.opsi.org", lastSeen=now_str)
	client5 = OpsiClient(id="test-backend-rpc-general-5.opsi.org", lastSeen=now_str)
	client6 = OpsiClient(id="test-backend-rpc-general-6.opsi.org", lastSeen=last_seen_str)
	client7 = OpsiClient(id="test-backend-rpc-general-7.opsi.org", lastSeen=now_str)
	client8 = OpsiClient(id="test-backend-rpc-general-8.opsi.org", lastSeen=now_str)
	client9 = OpsiClient(id="test-backend-rpc-general-9.opsi.org", lastSeen=last_seen_str)

	oca = LocalbootProduct(id="opsi-client-agent", productVersion="4.3.0.0", packageVersion="1")
	olca = LocalbootProduct(id="opsi-linux-client-agent", productVersion="4.3.0.0", packageVersion="1")
	omca = LocalbootProduct(id="opsi-mac-client-agent", productVersion="4.3.0.0", packageVersion="1")

	pocs = [
		ProductOnClient(
			productId=oca.id,
			productType=oca.getType(),
			clientId=client1.id,
			productVersion=oca.productVersion,
			packageVersion=oca.packageVersion,
			installationStatus="installed",
		),
		ProductOnClient(
			productId=oca.id,
			productType=oca.getType(),
			clientId=client2.id,
			productVersion=oca.productVersion,
			packageVersion=oca.packageVersion,
			installationStatus="not_installed",
		),
		ProductOnClient(
			productId=oca.id,
			productType=oca.getType(),
			clientId=client3.id,
			productVersion=oca.productVersion,
			packageVersion=oca.packageVersion,
			installationStatus="installed",
		),
		ProductOnClient(
			productId=olca.id,
			productType=olca.getType(),
			clientId=client4.id,
			productVersion=olca.productVersion,
			packageVersion=olca.packageVersion,
			installationStatus="installed",
		),
		ProductOnClient(
			productId=olca.id,
			productType=olca.getType(),
			clientId=client5.id,
			productVersion=olca.productVersion,
			packageVersion=olca.packageVersion,
			installationStatus="not_installed",
		),
		ProductOnClient(
			productId=olca.id,
			productType=olca.getType(),
			clientId=client6.id,
			productVersion=olca.productVersion,
			packageVersion=olca.packageVersion,
			installationStatus="installed",
		),
		ProductOnClient(
			productId=omca.id,
			productType=omca.getType(),
			clientId=client1.id,
			productVersion=omca.productVersion,
			packageVersion=omca.packageVersion,
			installationStatus="installed",
		),
	]

	backend.host_createObjects([client1, client2, client3, client4, client5, client6, client7, client8, client9])
	backend.product_createObjects([oca, olca, omca])
	backend.productOnClient_createObjects(pocs)

	info = backend._get_client_info()  # ty: ignore[invalid-argument-type]
	print(info)
	assert info["macos"] == macos
	assert info["linux"] == linux
	assert info["windows"] == windows


def test_user_setCredentials(backend: UnprotectedBackend, tmp_path: Path) -> None:  # noqa: F811
	class Process:
		test_input: dict[str, dict[str, Any]] = {}  # noqa: RUF012
		test_output: dict[str, str | Exception] = {}  # noqa: RUF012
		stdout: str = ""

		def get_stdout_text(self) -> str:
			return self.stdout

		def get_stdout_lines(self) -> list[str]:
			return self.stdout.splitlines()

	proc = Process()

	def run_command(cmd: list[str], **kwargs: Any) -> Process:
		cmd_str = " ".join(cmd)
		proc.test_input[cmd_str] = kwargs
		out = proc.test_output.get(cmd_str, "")
		proc.stdout = str(out)
		if isinstance(out, Exception):
			raise out
		return proc

	with (
		patch("opsiconfd.utils.is_local_user", lambda x: True),
		patch("opsiconfd.utils.run_command", run_command),
		patch("opsiconfd.utils.pwd.getpwnam", lambda x: pwd.getpwuid(os.getuid())),
	):
		backend.user_setCredentials("pcpatch", "password")
		user: User = backend.user_getObjects(id="pcpatch")[0]
		assert user.encryptedPassword and decrypt(user.encryptedPassword) == "password"
		assert not user.passwordHash
		cmds = list(proc.test_input)
		assert cmds == ["smbldap-passwd pcpatch"]
		assert backend.user_getCredentials("pcpatch") == {"password": "password", "rsaPrivateKey": ""}

		proc.test_input = {}
		proc.test_output["smbldap-passwd pcpatch"] = FileNotFoundError()
		backend.user_setCredentials("pcpatch", "password2")
		user = backend.user_getObjects(id="pcpatch")[0]
		assert user.encryptedPassword and decrypt(user.encryptedPassword) == "password2"
		assert not user.passwordHash
		cmds = list(proc.test_input)
		assert cmds == ["smbldap-passwd pcpatch", "chpasswd", "smbpasswd -a -s pcpatch"]
		assert backend.user_getCredentials("pcpatch") == {"password": "password2", "rsaPrivateKey": ""}

		proc.test_input = {}
		with patch("opsiconfd.utils.is_ucs", lambda: True):
			with patch("opsiconfd.utils.get_ucs_server_role", lambda: "domaincontroller_prim"):
				proc.test_output["univention-admin users/user list --filter (uid=pcpatch)"] = "DN: cn=pcpatch,dc=x,dc=y"
				backend.user_setCredentials("pcpatch", "password")
				cmds = list(proc.test_input)
				assert cmds == [
					"univention-admin users/user list --filter (uid=pcpatch)",
					(
						"univention-admin users/user modify --dn cn=pcpatch,dc=x,dc=y"
						" --set password=password --set overridePWLength=1 --set overridePWHistory=1"
					),
				]

		proc.test_input = {}
		with pytest.raises(ValueError, match="Invalid user:"):
			backend.user_setCredentials("other-user", "password")
		assert not proc.test_input


@pytest.mark.parametrize("log_type", ("instlog", "bootimage"))
def test_log_write(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
	log_type: str,
) -> None:
	data = "line1\nline2\nüöß\n"
	with patch("opsiconfd.backend.rpc.general.LOG_DIR", str(tmp_path)), get_config({"keep_rotated_logs": 2}):
		client = OpsiClient(id="test-backend-rpc-general.opsi.org")
		backend.host_createObjects([client])

		log_file = tmp_path / f"{log_type}/{client.id}.log"

		backend.log_write(logType=log_type, data=data, objectId=client.id, append=False)
		assert log_file.read_text(encoding="utf-8") == data
		assert len(list(log_file.parent.iterdir())) == 1

		log_file.with_name(f"{client.id}.log.9").write_bytes(b"old, should be removed")
		backend.log_write(logType=log_type, data=data, objectId=client.id, append=False)
		assert log_file.read_text(encoding="utf-8") == data
		assert log_file.with_name(f"{client.id}.log.1").exists()
		assert not log_file.with_name(f"{client.id}.log.9").exists()
		assert len(list(log_file.parent.iterdir())) == 2

		backend.log_write(logType=log_type, data=data, objectId=client.id, append=False)
		assert log_file.read_text(encoding="utf-8") == data
		assert log_file.with_name(f"{client.id}.log.1").exists()
		assert log_file.with_name(f"{client.id}.log.2").exists()
		assert len(list(log_file.parent.iterdir())) == 3

		# keep_rotated_logs = 2
		backend.log_write(logType=log_type, data=data, objectId=client.id, append=False)
		assert log_file.read_text(encoding="utf-8") == data
		assert log_file.with_name(f"{client.id}.log.1").exists()
		assert log_file.with_name(f"{client.id}.log.2").exists()
		assert len(list(log_file.parent.iterdir())) == 3

		backend.log_write(logType=log_type, data=data, objectId=client.id, append=True)
		assert log_file.read_text(encoding="utf-8") == data + data

		with patch("opsiconfd.backend.rpc.general.LOG_SIZE_HARD_LIMIT", 3):
			backend.log_write(logType=log_type, data=data, objectId=client.id, append=False)
			assert log_file.read_text(encoding="utf-8") == "lin"

		with patch("opsiconfd.backend.rpc.general.LOG_SIZE_HARD_LIMIT", 10):
			backend.log_write(logType=log_type, data=data, objectId=client.id, append=False)
			assert log_file.read_text(encoding="utf-8") == "line1\n"

		with patch("opsiconfd.backend.rpc.general.LOG_SIZE_HARD_LIMIT", 1_000_000):
			log_line = "log_line_" * 100
			log_data = ""
			expected_size = 0
			while len(log_data) < 1_000_000 + len(log_line) * 10:
				if len(log_data) < 1_000_000:
					expected_size = len(log_data)
				log_data += log_line + "\n"

			backend.log_write(logType=log_type, data=log_data, objectId=client.id, append=False)
			assert len(log_file.read_text(encoding="utf-8")) == expected_size

		shutil.rmtree(log_file.parent)

		backend.log_write(logType=log_type, data=data, objectId=client.id, append=True)
		assert log_file.read_text(encoding="utf-8") == data
		assert len(list(log_file.parent.iterdir())) == 1

		# Rotate, because max_log_size (in MB) is exceeded
		with get_config({"max_log_size": 1 / 1_000_000}):
			backend.log_write(logType=log_type, data=data, objectId=client.id, append=True)
			assert log_file.read_text(encoding="utf-8") == data
			assert log_file.with_name(f"{client.id}.log.1").exists()
			assert len(list(log_file.parent.iterdir())) == 2


@pytest.mark.parametrize("log_type", ("instlog", "bootimage"))
def test_log_read(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
	log_type: str,
) -> None:
	data = "line1\nline2\nüöß\n"
	with patch("opsiconfd.backend.rpc.general.LOG_DIR", str(tmp_path)):
		client = OpsiClient(id="test-backend-rpc-general.opsi.org")
		backend.host_createObjects([client])

		backend.log_write(logType=log_type, data=data, objectId=client.id, append=False)
		assert backend.log_read(logType=log_type, objectId=client.id) == data
		assert backend.log_read(logType=log_type, objectId=client.id, maxSize=3) == "lin"
		assert backend.log_read(logType=log_type, objectId=client.id, maxSize=9) == "line1\n"


def test_license_bundle(backend: UnprotectedBackend) -> None:  # noqa: F811
	private_key, public_key = generate_key_pair(return_pem=False)
	pool = OpsiLicensePool()

	def mock_get_default_opsi_license_pool(*args: Any, **kwargs: Any) -> OpsiLicensePool:
		return pool

	with (
		patch("opsiconfd.backend.rpc.general.get_default_opsi_license_pool", mock_get_default_opsi_license_pool),
		patch("opsi.opsi.licensing._licensing.get_signature_public_key_schema_version_2", lambda: public_key),
	):
		today = date.today()
		lic1 = OpsiLicense(
			id="0ca84826-8f54-4bda-a476-0ee66a6f6dec",
			type="standard",
			schema_version=2,
			opsi_version="4.2",
			customer_id="C123",
			customer_name="Test Holding",
			customer_address="Test Street 1",
			module_id="professional",
			client_number=1000,
			issued_at=today,
			valid_from=today,
			valid_until=today,
		)
		lic1.sign(private_key)
		lic2 = OpsiLicense(
			id="25bf7156-98b0-4b00-9042-781a6c799c17",
			type="standard",
			schema_version=2,
			opsi_version="4.2",
			customer_id="C123",
			customer_name="Test Holding",
			customer_address="Test Street 1",
			module_id="2fa",
			client_number=500,
			issued_at=today,
			valid_from=today,
			valid_until=today,
		)
		lic2.sign(private_key)
		lic3 = OpsiLicense(
			id="8fc14d30-374c-498f-958e-ff3750ca11c7",
			type="standard",
			schema_version=2,
			opsi_version="4.2",
			customer_id="C123",
			customer_name="Test Holding",
			customer_address="Test Street 1",
			module_id="linux_agent",
			client_number=1500,
			issued_at=today,
			valid_from=today,
			valid_until=today,
		)
		lic3.sign(private_key)
		lic4 = OpsiLicense(
			id="512d2fb0-d3cd-4934-a21a-7af785170e98",
			type="standard",
			schema_version=2,
			opsi_version="4.2",
			customer_id="C123",
			customer_name="Test Holding",
			customer_address="Test Street 1",
			module_id="sso",
			client_number=100,
			issued_at=today,
			valid_from=today,
			valid_until=today,
		)
		lic4.sign(private_key)

		pool.add_license(lic1, lic2, lic3, lic4)
		lic_info = backend.backend_getLicensingInfo(allow_cache=False)

		expected_modules = {
			"2fa": 1500,
			"directory-connector": 1000,
			"dynamic_depot": 999999999,
			"install_by_shutdown": 999999999,
			"license_management": 1000,
			"linux_agent": 2500,
			"local_imaging": 1000,
			"monitoring": 1000,
			"mysql_backend": 999999999,
			"opsi_auth": 1000,
			"professional": 1000,
			"roaming_profiles": 999999999,
			"scalability_light": 1000,
			"sso": 100,
			"swondemand": 999999999,
			"treeview": 999999999,
			"uefi": 999999999,
			"userroles": 1000,
			"vista": 999999999,
			"vpn": 1000,
			"wim-capture": 1000,
		}

		assert sorted(lic_info["available_modules"]) == list(expected_modules)
		for module, info in lic_info["modules"].items():
			client_number = expected_modules.get(module, 0)
			print(module, info, client_number)
			assert info["client_number"] == client_number
			if client_number > 0:
				assert info["available"] is True


def test_backend_getLicensingInfo(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
) -> None:
	modules_file = tmp_path / "modules"
	pool = get_default_opsi_license_pool()

	lic_info = backend.backend_getLicensingInfo(licenses=True, legacy_modules=True, dates=True, allow_cache=False)
	assert lic_info["client_numbers"]
	assert lic_info["known_modules"]
	assert lic_info["obsolete_modules"]
	assert lic_info["available_modules"]

	pool.modules_file_path = str(modules_file)

	backend.backend_getLicensingInfo(allow_cache=False)

	modules_file.touch()
	backend.backend_getLicensingInfo(allow_cache=False)

	modules_file.unlink()
	modules_file.mkdir()
	backend.backend_getLicensingInfo(allow_cache=False)


def test_backend_getLicensingInfo_cache(backend: UnprotectedBackend) -> None:  # noqa: F811
	licensing_info_cache.clear()
	pool = get_default_opsi_license_pool()
	with (
		patch.object(backend, "_get_licensing_info", MagicMock(wraps=backend._get_licensing_info)) as get_info,
		patch.object(pool, "modified", MagicMock(wraps=pool.modified)) as modified,
	):
		info = backend.backend_getLicensingInfo()
		assert backend.backend_getLicensingInfo() is info
		assert backend.backend_getLicensingInfo(licenses=True) is not info
		assert get_info.call_count == 2
		# The files are not checked for every request
		assert modified.call_count == 1

		# allow_cache=False recalculates
		assert backend.backend_getLicensingInfo(allow_cache=False) is not info
		assert get_info.call_count == 3
		assert modified.call_count == 2

		# A changed file invalidates the cache after the check interval
		info = backend.backend_getLicensingInfo()
		modified.side_effect = [True]
		with patch.object(pool, "load") as load:
			licensing_info_cache._files_checked_until = 0
			assert backend.backend_getLicensingInfo() is not info
			load.assert_called_once()
		assert get_info.call_count == 4


def test_backend_getLicensingInfo_single_flight(backend: UnprotectedBackend) -> None:  # noqa: F811
	licensing_info_cache.clear()
	get_licensing_info = backend._get_licensing_info
	calls = []

	def slow_get_licensing_info(*args: Any, **kwargs: Any) -> dict[str, Any]:
		calls.append(1)
		time.sleep(0.5)
		return get_licensing_info(*args, **kwargs)  # ty: ignore[invalid-argument-type]

	with patch.object(backend, "_get_licensing_info", slow_get_licensing_info):
		with ThreadPoolExecutor(max_workers=10) as executor:
			results = list(executor.map(lambda _: backend.backend_getLicensingInfo(), range(10)))
	assert len(calls) == 1
	assert all(result is results[0] for result in results)


def test_backend_getLicensingInfo_fast_path(
	test_client: OpsiconfdTestClient,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
) -> None:
	licensing_info_cache.clear()
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	# Needs the thread pool as long as there is no cached result
	main_thread = threading.current_thread()
	execute_threads = []

	def execute_sync_method(method: Any, params: Any, method_interface: Any) -> Any:
		execute_threads.append(threading.current_thread())
		return orig_execute_sync_method(method, params, method_interface)

	from opsiconfd.application import jsonrpc

	orig_execute_sync_method = jsonrpc.execute_sync_method
	with patch.object(jsonrpc, "execute_sync_method", execute_sync_method):
		first = test_client.jsonrpc20("backend_getLicensingInfo", [False, False, False])
		assert len(execute_threads) == 1
		assert execute_threads[0] is not main_thread

		# The cached result is returned without the thread pool
		for params in ([], [False, False, False, True], {"licenses": False}):
			assert test_client.jsonrpc20("backend_getLicensingInfo", params)["result"] == first["result"]
		assert len(execute_threads) == 1

		# Other parameters and allow_cache=False are not covered by the fast path
		test_client.jsonrpc20("backend_getLicensingInfo", [True])
		test_client.jsonrpc20("backend_getLicensingInfo", [False, False, False, False])
		assert len(execute_threads) == 3


def test_backend_getLicensingInfo_fast_path_miss(backend: UnprotectedBackend) -> None:  # noqa: F811
	licensing_info_cache.clear()
	fast_path = backend.backend_getLicensingInfo.rpc_fast_path
	assert fast_path(backend) is FAST_PATH_MISS
	info = backend.backend_getLicensingInfo()
	assert fast_path(backend) is info
	assert fast_path(backend, allow_cache=False) is FAST_PATH_MISS
	assert fast_path(backend, licenses=True) is FAST_PATH_MISS
	# Expired file check
	licensing_info_cache._files_checked_until = 0
	assert fast_path(backend) is FAST_PATH_MISS


@pytest.mark.parametrize(
	"set_configs, expected_conf, expected_conf_str, expected_exc, expected_exc_match, on_change",
	[
		(
			{"websocket_open_timeout": "invalid"},
			{},
			[],
			ValueError,
			r"Option 'websocket_open_timeout': invalid literal for int\(\) with base 10: 'invalid'",
			None,
		),
		(
			{"invalid-option": 1},
			{},
			[],
			ValueError,
			"Invalid option 'invalid_option'",
			None,
		),
		(
			{"websocket_open_timeout": 10, "admin-networks": "10.10.99.0/24"},
			{"websocket_open_timeout": 10, "admin_networks": ["10.10.99.0/24", "127.0.0.1/32"]},
			["websocket-open-timeout = 10", "admin-networks = [10.10.99.0/24, 127.0.0.1/32]"],
			None,
			None,
			"reload",
		),
		(
			{"networks": ["10.10.88.0/24", "10.10.99.0/24"], "zeroconf": False, "run_as_user": "other-user"},
			{"networks": ["10.10.88.0/24", "10.10.99.0/24", "127.0.0.1/32"], "zeroconf": False},
			["networks = [10.10.88.0/24, 10.10.99.0/24, 127.0.0.1/32]", "zeroconf = false"],
			None,
			None,
			"restart",
		),
	],
)
def test_service_getConfig_updateConfig(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
	set_configs: dict[str, Any],
	expected_conf: dict[str, Any],
	expected_conf_str: list[str],
	expected_exc: type[Exception] | None,
	expected_exc_match: str | None,
	on_change: str | None,
) -> None:
	conf_file = tmp_path / "opsiconfd.conf"
	restart_opsiconfd_if_running_called = False
	reload_opsiconfd_if_running_called = False

	def restart_opsiconfd_if_running() -> None:
		nonlocal restart_opsiconfd_if_running_called
		restart_opsiconfd_if_running_called = True

	def reload_opsiconfd_if_running() -> None:
		nonlocal reload_opsiconfd_if_running_called
		reload_opsiconfd_if_running_called = True

	with (
		patch("opsiconfd.config.restart_opsiconfd_if_running", restart_opsiconfd_if_running),
		patch("opsiconfd.config.reload_opsiconfd_if_running", reload_opsiconfd_if_running),
		get_config({"config-file": str(conf_file), "allow-update-config-via-api": True}),
	):
		if expected_exc:
			with pytest.raises(expected_exc, match=expected_exc_match or ""):
				backend.service_updateConfig(set_configs, on_change)
			return

		conf_old = backend.service_getConfig()
		for option, value in expected_conf.items():
			assert conf_old.get(option) != value

		backend.service_updateConfig(set_configs, on_change)

		conf_new = backend.service_getConfig()
		for option, value in expected_conf.items():
			assert conf_new.get(option) == value

		if expected_conf_str:
			lines = conf_file.read_text().split("\n")
			for line in expected_conf_str:
				assert line in lines

		if on_change == "restart":
			assert restart_opsiconfd_if_running_called is True
		elif on_change == "reload":
			assert reload_opsiconfd_if_running_called is True


def test_service_disallowed_updateConfig(
	backend: UnprotectedBackend,  # noqa: F811
) -> None:

	with get_config({"allow-update-config-via-api": False}):
		with pytest.raises(BackendPermissionDeniedError, match="Updating config via API is not allowed"):
			backend.service_updateConfig({"websocket_open_timeout": 10}, "reload")


def test_service_healthCheck(backend: UnprotectedBackend) -> None:  # noqa: F811
	health_check = backend.service_healthCheck()
	for check in health_check:
		if check.check == "mysql":
			assert check.check_status == "ok"


def test_service_getHostsWithActiveHealthCheck(backend: UnprotectedBackend) -> None:  # noqa: F811
	backend.host_createOpsiClient("test-backend-rpc-general-1.opsi.org")
	hosts = backend.service_getHostsWithActiveHealthCheck()
	all_hosts = backend.host_getIdents()
	assert len(hosts) == len(all_hosts)

	backend.configState_create(objectId="test-backend-rpc-general-1.opsi.org", configId="opsi.check.enabled", values=[False])
	hosts = backend.service_getHostsWithActiveHealthCheck()
	assert len(hosts) == len(all_hosts) - 1

	backend.configState_delete(objectId="test-backend-rpc-general-1.opsi.org", configId="opsi.check.enabled")
	backend.host_delete("test-backend-rpc-general-1.opsi.org")


@pytest.mark.parametrize(
	"password, return_type",
	(
		("secret", "backup_dir"),
		(None, "data"),
		(None, "file_id"),
	),
)
def test_service_createBackup(test_client: OpsiconfdTestClient, tmp_path: Path, password: str | None, return_type: str) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	with (
		patch("opsiconfd.backend.rpc.general.BACKUP_DIR", str(tmp_path)),
		patch("opsiconfd.application.filetransfer.FILE_TRANSFER_STORAGE_DIR", str(tmp_path)),
	):
		response = test_client.jsonrpc20(
			"service_createBackup",
			params={
				"config_files": False,
				"redis_data": False,
				"maintenance_mode": False,
				"password": password,
				"return_type": return_type,
			},
		)
		assert "error" not in response
		if return_type == "backup_dir":
			dirname, filename = response["result"].rsplit("/", 1)
			assert dirname == str(tmp_path)
			assert (tmp_path / filename).exists()
			parts = filename.split(".")
			assert parts[0].startswith("opsiconfd-backup")
			assert parts[1] == "msgpack"
			assert parts[2] == "lz4"
			if password:
				assert parts[3] == "aes"
		elif return_type == "file_id":
			file_id = UUID(response["result"])
			assert (tmp_path / str(file_id)).exists()
		elif return_type == "data":
			assert response["result"]["meta"]["type"] == "opsiconfd_backup"


def test_backend_getInterface(backend: UnprotectedBackend) -> None:  # noqa: F811
	interface = backend.backend_getInterface()
	deprecated_methods = []
	for method in interface:
		assert "name" in method
		assert "params" in method
		assert "args" in method
		assert "varargs" in method
		assert "keywords" in method
		assert "defaults" in method
		assert "deprecated" in method
		assert "drop_version" in method
		assert "alternative_method" in method
		assert "doc" in method
		assert "annotations" in method

		assert isinstance(method["name"], str)
		assert isinstance(method["params"], list)
		assert isinstance(method["args"], list)
		assert all(isinstance(a, str) for a in method["args"])
		assert method["varargs"] is None or isinstance(method["varargs"], str)
		assert method["keywords"] is None or isinstance(method["keywords"], str)
		assert method["defaults"] is None or isinstance(method["defaults"], tuple)
		assert isinstance(method["deprecated"], bool)
		assert method["drop_version"] is None or isinstance(method["drop_version"], str)
		assert method["alternative_method"] is None or isinstance(method["alternative_method"], str)
		assert method["doc"] is None or isinstance(method["doc"], str)
		assert isinstance(method["annotations"], dict)
		assert all(isinstance(k, str) and isinstance(v, str) for k, v in method["annotations"].items())

		if method["deprecated"]:
			deprecated_methods.append(method["name"])

	assert deprecated_methods
	assert "getOpsiInformation_hash" in deprecated_methods
