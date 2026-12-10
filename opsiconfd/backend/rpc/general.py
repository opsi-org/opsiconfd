# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.backend.rpc.extender
"""

from __future__ import annotations

import os
import random
import shutil
import socket
import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol
from uuid import UUID

from opsi.exception import (
	BackendAuthenticationError,
	BackendBadValueError,
	BackendPermissionDeniedError,
)
from opsi.opsi.licensing import (
	OPSI_CLIENT_INACTIVE_AFTER,
	OPSI_LICENSE_CLIENT_NUMBER_UNLIMITED,
	OPSI_LICENSE_DATE_UNLIMITED,
	OPSI_LICENSE_STATE_VALID,
	OPSI_MODULE_IDS,
	OPSI_OBSOLETE_MODULE_IDS,
	OpsiLicensePool,
	OpsiModulesFile,
	get_default_opsi_license_pool,
)
from opsi.opsi.service.model.type import to_bool, to_object_id

from opsiconfd import __version__, contextvar_client_address, contextvar_client_session
from opsiconfd.application import AppState
from opsiconfd.application.filetransfer import delete_file, prepare_file
from opsiconfd.backup import create_backup, restore_backup
from opsiconfd.check.main import CheckResult, health_check
from opsiconfd.check.utils import get_enabled_hosts
from opsiconfd.config import (
	BACKUP_DIR,
	FILE_TRANSFER_STORAGE_DIR,
	FQDN,
	LOG_DIR,
	LOG_SIZE_HARD_LIMIT,
	OPSI_LICENSE_DIR,
	OPSI_MODULES_FILE,
	config,
	opsi_config,
)
from opsiconfd.diagnostic import get_diagnostic_data
from opsiconfd.logging import logger
from opsiconfd.ssl import get_ca_certs_as_pem, get_opsi_ca_cert_as_pem

from . import FAST_PATH_MISS, rpc_method

if TYPE_CHECKING:
	from .protocol import BackendProtocol

LOG_TYPES = {  # key = logtype, value = requires objectId for read
	"bootimage": True,
	"clientconnect": True,
	"instlog": True,
	"opsiconfd": False,
	"userlogin": True,
	"winpe": True,
}


def truncate_log_data(data: str, max_size: int) -> str:
	"""
	Truncating `data` to not be longer than `max_size` chars.
	"""
	if len(data) <= max_size:
		return data

	data = data[:max_size]
	idx = data.rfind("\n")
	if idx > 0:
		data = data[: idx + 1]
	return data


LICENSING_INFO_CACHE_TTL = 3600  # seconds
LICENSING_INFO_CACHE_TTL_JITTER = 0.1
LICENSING_FILES_CHECK_INTERVAL = 5.0  # seconds


class LicensingInfoCache:
	"""
	Process wide cache for the licensing information.

	The files of the license pool are checked for changes at most every LICENSING_FILES_CHECK_INTERVAL seconds.
	The TTL has a random jitter, so that the workers do not recalculate the information at the same time.
	Only one thread calculates the information of a key, other threads wait for the result.
	"""

	def __init__(self) -> None:
		self._lock = threading.Lock()
		self._key_locks: dict[tuple[bool, bool, bool], threading.Lock] = {}
		self._entries: dict[tuple[bool, bool, bool], tuple[float, dict[str, Any]]] = {}
		self._generation = 0
		self._files_checked_until = 0.0
		# Serializes the modification check and the reload of the pool
		self.files_lock = threading.Lock()

	def clear(self) -> None:
		with self._lock:
			self._generation += 1
			self._entries.clear()
			self._files_checked_until = 0.0

	def files_check_due(self) -> bool:
		return time.monotonic() >= self._files_checked_until

	def files_checked(self) -> None:
		self._files_checked_until = time.monotonic() + LICENSING_FILES_CHECK_INTERVAL

	def get(self, key: tuple[bool, bool, bool], *, recently_checked: bool = False) -> dict[str, Any] | None:
		"""Never blocks. With `recently_checked` the entry is only returned if the files were checked recently."""
		if recently_checked and self.files_check_due():
			return None
		entry = self._entries.get(key)
		if entry and entry[0] > time.monotonic():
			return entry[1]
		return None

	def get_or_calculate(self, key: tuple[bool, bool, bool], calculate: Callable[[], dict[str, Any]]) -> dict[str, Any]:
		info = self.get(key)
		if info is not None:
			return info
		with self._lock:
			key_lock = self._key_locks.setdefault(key, threading.Lock())
		with key_lock:
			info = self.get(key)
			if info is not None:
				return info
			generation = self._generation
			info = calculate()
			ttl = LICENSING_INFO_CACHE_TTL * (1 - random.uniform(0, LICENSING_INFO_CACHE_TTL_JITTER))
			with self._lock:
				# Do not store the result if the cache was cleared in the meantime
				if generation == self._generation:
					self._entries[key] = (time.monotonic() + ttl, info)
			return info


licensing_info_cache = LicensingInfoCache()


def _get_licensing_info_fast_path(
	self: BackendProtocol, licenses: bool = False, legacy_modules: bool = False, dates: bool = False, allow_cache: bool = True
) -> dict[str, Any] | object:
	"""Answer from the cache without blocking, runs in the event loop."""
	if not allow_cache:
		return FAST_PATH_MISS
	info = licensing_info_cache.get((bool(licenses), bool(legacy_modules), bool(dates)), recently_checked=True)
	return FAST_PATH_MISS if info is None else info


class RPCGeneralMixin(Protocol):
	opsi_modules_file: str = OPSI_MODULES_FILE
	opsi_license_path: str = OPSI_LICENSE_DIR

	@rpc_method()
	def backend_createBase(self) -> None:
		return None

	@rpc_method
	def backend_deleteBase(self) -> None:
		return None

	@rpc_method
	def backend_getInterface(self: BackendProtocol) -> list[dict[str, Any]]:
		return self.get_interface()

	@rpc_method
	async def backend_exit(self: BackendProtocol) -> None:
		session = contextvar_client_session.get()
		if session:
			await session.delete()

	@rpc_method(deprecated=True)
	def backend_setOptions(self: BackendProtocol, options: dict) -> None:
		return None

	@rpc_method(deprecated=True)
	def backend_getOptions(self: BackendProtocol) -> dict:
		return {}

	@rpc_method(check_acl=False)
	def backend_getSystemConfiguration(self: BackendProtocol) -> dict:
		"""
		Returns current system configuration.

		This holds information about server-side settings that may be relevant for clients.

		Under the key `log` information about log settings will be returned in form of a dict.
		In it under `size_limit` you will find the amount of bytes currently allowed as maximum log size.
		Under `types` you will find a list with currently supported log types.

		:rtype: dict
		"""
		return {"log": {"size_limit": config.max_log_size, "keep_rotated": config.keep_rotated_logs, "types": list(LOG_TYPES)}}

	@rpc_method(check_acl=False)
	def accessControl_authenticated(self: BackendProtocol) -> bool:
		session = contextvar_client_session.get()
		if not session or not session.authenticated:
			raise BackendAuthenticationError("Not authenticated")
		return True

	@rpc_method(check_acl=False)
	def accessControl_userIsAdmin(self: BackendProtocol) -> bool:
		session = contextvar_client_session.get()
		if not session:
			raise BackendPermissionDeniedError("Access denied")
		return session.is_admin

	@rpc_method(check_acl=False)
	def accessControl_userIsReadOnlyUser(self: BackendProtocol) -> bool:
		session = contextvar_client_session.get()
		if not session:
			raise BackendPermissionDeniedError("Access denied")
		return session.is_read_only

	@rpc_method(check_acl=False)
	def accessControl_getUserGroups(self: BackendProtocol) -> list[str]:
		session = contextvar_client_session.get()
		if not session:
			raise BackendPermissionDeniedError("Access denied")
		return list(session.user_groups)

	@rpc_method
	def service_healthCheck(self: BackendProtocol, clear_cache: bool = False) -> list[CheckResult]:
		self._check_role("admin")
		return list(health_check(clear_cache))

	@rpc_method
	def service_getHostsWithActiveHealthCheck(self: BackendProtocol) -> list[str]:
		self._check_role("admin")
		return list(get_enabled_hosts())

	@rpc_method
	async def service_getDiagnosticData(self: BackendProtocol) -> dict[str, Any]:
		self._check_role("admin")
		return await get_diagnostic_data()

	@rpc_method
	def service_createBackup(
		self: BackendProtocol,
		config_files: bool = True,
		redis_data: bool = True,
		maintenance_mode: bool = True,
		password: str | None = None,
		return_type: str = "file_id",
	) -> dict[str, dict[str, Any]] | str:
		"""
		Create a backup

		config_files: Backup config files?
		redis_data: Backup redis data?
		maintenance_mode: Run backup in maintenance mode?
		password: Password for backup encryption (optional).
		return_type: file_id, backup_dir or data.
		"""
		self._check_role("admin")
		session = contextvar_client_session.get()
		if not session:
			raise BackendPermissionDeniedError("Access denied")

		file_id = None
		file_encoding = "msgpack"
		file_compression = "lz4"
		backup_file = None
		if return_type in ("file_id", "backup_dir"):
			now = datetime.now().strftime("%Y%m%d-%H%M%S")
			filename = f"opsiconfd-backup-{now}.{file_encoding}.{file_compression}{'.aes' if password else ''}"
			if return_type == "file_id":
				file_meta = prepare_file(filename=filename, content_type="binary/octet-stream")
				file_id = file_meta.file_id
				backup_file = file_meta.file_path
			else:
				backup_file = Path(BACKUP_DIR) / filename

		data = create_backup(
			config_files=config_files,
			redis_data=redis_data,
			backup_file=backup_file,
			file_encoding=file_encoding,
			file_compression=file_compression,
			password=password,
			maintenance=maintenance_mode,
			maintenance_address_exceptions=["::1/128", "127.0.0.1/32", session.client_addr],
		)
		if file_id:
			return file_id
		if return_type == "backup_dir":
			return str(backup_file)
		return data

	@rpc_method
	def service_restoreBackup(
		self: BackendProtocol,
		data_or_file_id: dict[str, dict[str, Any]] | str,
		config_files: bool = False,
		redis_data: bool = False,
		server_id: str = "backup",
		password: str | None = None,
		batch: bool = True,
	) -> None:
		"""
		Restore a backup

		data_or_file_id: file_id or raw data.
		config_files: Restore config files?
		redis_data: Restore redis data?
		server_id: The server ID to set ("local", "backup" or "<server-id>").
		password: Password for backup decryption (optional).
		batch: Batch mode or restore objects one by one.
		"""
		self._check_role("admin")
		session = contextvar_client_session.get()
		if not session:
			raise BackendPermissionDeniedError("Access denied")

		data_or_file: dict[str, dict[str, Any]] | Path = {}
		file_id = None
		if isinstance(data_or_file_id, str):
			file_id = UUID(data_or_file_id)
			data_or_file = Path(FILE_TRANSFER_STORAGE_DIR) / str(file_id)
			if not data_or_file.exists():
				raise ValueError("Invalid file ID")
		else:
			data_or_file = data_or_file_id

		restore_backup(
			data_or_file=data_or_file,
			config_files=config_files,
			redis_data=redis_data,
			server_id=server_id,
			password=password,
			batch=batch,
			maintenance_address_exceptions=["::1/128", "127.0.0.1/32", session.client_addr],
		)
		if file_id:
			delete_file(file_id)

	@rpc_method
	def service_setAppState(self: BackendProtocol, app_state: dict[str, Any], wait_accomplished: float = 30.0) -> dict[str, Any]:
		self._check_role("admin")
		self._app.set_app_state(AppState.from_dict(app_state), wait_accomplished=wait_accomplished)
		return self._app.app_state.to_dict()

	@rpc_method
	def service_getConfig(self: BackendProtocol) -> dict[str, Any]:
		self._check_role("admin")
		return config.items()

	@rpc_method
	def service_updateConfig(self: BackendProtocol, options: dict[str, Any], on_change: str) -> None:
		self._check_role("admin")
		if not config.allow_update_config_via_api:
			raise BackendPermissionDeniedError("Updating config via API is not allowed")

		options = {k.strip().lower().strip("-").replace("-", "_"): v for k, v in options.items()}
		# Remove options that should not be set via this method
		options.pop("run_as_user", None)

		literal_on_change: Literal["reload", "restart"] | None = None
		if on_change == "reload":
			literal_on_change = "reload"
		elif on_change == "restart":
			literal_on_change = "restart"
		config.update_config(options, parse_values=False, on_change=literal_on_change)

	@rpc_method(check_acl=False)
	def getDomain(self: BackendProtocol) -> str:
		try:
			client_address = contextvar_client_address.get()
			if not client_address:
				raise ValueError("Failed to get client address")
			if client_address not in ("127.0.0.1", "::1"):
				names = socket.gethostbyaddr(client_address)
				if names[0] and names[0].count(".") >= 2:
					return ".".join(names[0].split(".")[1:])
		except Exception as err:
			logger.debug("Failed to get domain by client address: %s", err)

		return ".".join(FQDN.split(".")[1:])

	@rpc_method(check_acl=False)
	def getOpsiCACert(self: BackendProtocol) -> str:
		return get_opsi_ca_cert_as_pem()

	@rpc_method(check_acl=False)
	def getCACerts(self: BackendProtocol) -> str:
		return get_ca_certs_as_pem()

	def _get_client_info(self: BackendProtocol) -> dict[str, int]:
		logger.info("%s fetching client info", self)

		result = {"macos": 0, "linux": 0, "windows": 0, "inactive": 0}
		with self._mysql.session() as session:
			res = session.execute(
				"""
				SELECT
					SUM(NOT c.`active`) AS `inactive`,
					SUM(c.`active` AND c.macos) AS macos,
					SUM(c.`active` AND c.linux) AS linux,
					SUM(c.`active` AND NOT c.macos AND NOT c.linux) AS windows
				FROM (
					SELECT
						IFNULL(DATEDIFF(NOW(), h.lastSeen) < :inactive_after, 0) AS `active`,
						(m.productId IS NOT NULL) AS macos,
						(l.productId IS NOT NULL) AS linux
					FROM HOST AS h
					LEFT JOIN PRODUCT_ON_CLIENT AS m
						ON m.clientId = h.hostId AND m.productId = "opsi-mac-client-agent" AND m.installationStatus = "installed"
					LEFT JOIN PRODUCT_ON_CLIENT AS l
						ON l.clientId = h.hostId AND l.productId = "opsi-linux-client-agent" AND l.installationStatus = "installed"
					WHERE h.type = "OpsiClient"
				) AS c
			""",
				params={"inactive_after": OPSI_CLIENT_INACTIVE_AFTER},
			).fetchone()
			if res:
				result.update({k: int(v or 0) for k, v in dict(res).items()})
		return result

	def _get_licensing_info(
		self: BackendProtocol,
		pool: OpsiLicensePool,
		licenses: bool = False,
		legacy_modules: bool = False,
		dates: bool = False,
	) -> dict[str, Any]:
		"""
		Returns opsi licensing information.
		"""
		for config_id in ("client_limit_warning_percent", "client_limit_warning_absolute"):
			try:
				setattr(pool, config_id, int(self.config_getObjects(id=f"licensing.{config_id}")[0].getDefaultValues()[0]))
			except Exception as err:
				logger.debug(err)

		try:
			disable_warning_for_modules = [
				m for m in self.config_getObjects(id="licensing.disable_warning_for_modules")[0].getDefaultValues() if m in OPSI_MODULE_IDS
			]
		except Exception as err:
			logger.debug(err)
			disable_warning_for_modules = []

		try:
			client_limit_warning_days = int(self.config_getObjects(id="licensing.client_limit_warning_days")[0].getDefaultValues()[0])
		except Exception as err:
			logger.debug(err)
			client_limit_warning_days = 30

		modules = pool.get_modules()
		info: dict[str, Any] = {
			"client_numbers": pool.client_numbers,
			"known_modules": OPSI_MODULE_IDS,
			"obsolete_modules": OPSI_OBSOLETE_MODULE_IDS,
			"available_modules": [module_id for module_id, info in modules.items() if info["available"]],
			"modules": modules,
			"licenses_checksum": pool.get_licenses_checksum(),
			"config": {
				"client_limit_warning_percent": pool.client_limit_warning_percent,
				"client_limit_warning_absolute": pool.client_limit_warning_absolute,
				"client_limit_warning_days": client_limit_warning_days,
				"disable_warning_for_modules": disable_warning_for_modules,
			},
		}
		if licenses:
			info["licenses"] = [lic.to_dict(serializable=True, with_state=True) for lic in pool.get_licenses()]
		if legacy_modules:
			info["legacy_modules"] = pool.get_legacy_modules()
		if dates:
			info["dates"] = {}
			for at_date in pool.get_relevant_dates():
				info["dates"][str(at_date)] = {"modules": pool.get_modules(at_date=at_date)}
		return info

	@rpc_method(fast_path=_get_licensing_info_fast_path)
	def backend_getLicensingInfo(
		self: BackendProtocol, licenses: bool = False, legacy_modules: bool = False, dates: bool = False, allow_cache: bool = True
	) -> dict[str, Any]:
		pool = get_default_opsi_license_pool(
			license_file_path=self.opsi_license_path, modules_file_path=self.opsi_modules_file, client_info=self._get_client_info
		)
		if not allow_cache:
			licensing_info_cache.clear()
		if not allow_cache or licensing_info_cache.files_check_due():
			with licensing_info_cache.files_lock:
				# Another thread may have checked the files while waiting for the lock
				if not allow_cache or licensing_info_cache.files_check_due():
					if pool.modified():
						pool.load()
						# Results which are being calculated with the old files are discarded
						licensing_info_cache.clear()
					licensing_info_cache.files_checked()

		return licensing_info_cache.get_or_calculate(
			(bool(licenses), bool(legacy_modules), bool(dates)),
			lambda: self._get_licensing_info(pool=pool, licenses=licenses, legacy_modules=legacy_modules, dates=dates),
		)

	@rpc_method
	def backend_info(self: BackendProtocol) -> dict[str, Any]:
		"""
		Get info about the used opsi version and the licensed modules.

		:rtype: dict
		"""
		modules: dict[str, str | bool] = {"valid": False}
		realmodules: dict[str, str] = {}

		if os.path.exists(self.opsi_modules_file):
			omf = OpsiModulesFile(self.opsi_modules_file)
			omf.read()
			for lic in omf.licenses:
				assert lic.customer_name and lic.signature
				modules["valid"] = modules[lic.module_id] = lic.get_state() == OPSI_LICENSE_STATE_VALID
				modules["customer"] = lic.customer_name
				modules["expires"] = "never" if lic.valid_until == OPSI_LICENSE_DATE_UNLIMITED else str(lic.valid_until)
				modules["signature"] = lic.signature.hex()
				if lic.client_number > 0 and lic.client_number < OPSI_LICENSE_CLIENT_NUMBER_UNLIMITED:
					realmodules[lic.module_id] = str(lic.client_number if lic.is_signature_valid() else 0)

		return {"opsiVersion": __version__, "modules": modules, "realmodules": realmodules}

	@rpc_method
	def log_write(self: BackendProtocol, logType: str, data: str, objectId: str | None = None, append: bool = False) -> None:
		"""
		Write log data into the corresponding log file.

		:param logType: Type of log. Currently supported: *bootimage*, *clientconnect*, *instlog*, *opsiconfd* or *userlogin*.
		:param data: Log content
		:type data: Unicode
		:param objectId: Specialising of ``logType``
		:param append: Changes the behaviour to either append or overwrite the log.
		:type append: bool
		"""
		log_type = str(logType)
		if log_type not in LOG_TYPES:
			raise BackendBadValueError(f"Unknown log type '{log_type}'")

		if not objectId:
			raise BackendBadValueError(f"Writing {log_type} log requires an objectId")

		object_id = to_object_id(objectId)
		append = to_bool(append)

		bdata = data.encode("utf-8", "replace")
		if len(bdata) > LOG_SIZE_HARD_LIMIT:
			bdata = bdata[:LOG_SIZE_HARD_LIMIT]
			idx = bdata.rfind(b"\n")
			if idx > 0:
				bdata = bdata[: idx + 1]

		log_file = Path(LOG_DIR) / log_type / f"{object_id}.log"
		log_file.parent.mkdir(mode=0o2770, parents=True, exist_ok=True)

		try:
			if not append or (append and log_file.exists() and os.path.getsize(log_file) + len(bdata) > config.max_log_size * 1_000_000):
				logger.info("Rotating file '%s'", log_file)
				if config.keep_rotated_logs <= 0:
					log_file.unlink()
				else:
					for num in range(config.keep_rotated_logs, 0, -1):
						src_file_path = log_file
						if num > 1:
							src_file_path = log_file.with_name(f"{log_file.name}.{num - 1}")
						if not src_file_path.exists():
							continue
						dst_file_path = log_file.with_name(f"{log_file.name}.{num}")
						src_file_path.rename(dst_file_path)
						try:
							shutil.chown(dst_file_path, -1, opsi_config.get("groups", "admingroup"))
							dst_file_path.chmod(0o644)
						except Exception as err:
							logger.error("Failed to set file permissions on '%s': %s", dst_file_path, err)

			for lfile in log_file.parent.glob(f"{log_file.name}.*"):
				try:
					if int(lfile.suffix[1:]) > config.keep_rotated_logs:
						lfile.unlink()
				except ValueError:
					lfile.unlink()
		except Exception as err:
			logger.error("Failed to rotate log files: %s", err)

		with open(log_file, mode="ab" if append else "wb") as file:
			file.write(bdata)

		try:
			shutil.chown(log_file, group=opsi_config.get("groups", "admingroup"))
			log_file.chmod(0o644)
		except Exception as err:
			logger.error("Failed to set file permissions on '%s': %s", log_file, err)

		self._send_messagebus_event("log_updated", data={"type": logType, "object_id": objectId})

	@rpc_method
	def log_read(self: BackendProtocol, logType: str, objectId: str | None = None, maxSize: int = 0) -> str:
		"""
		Return the content of a log.

		:param logType: Type of log. Currently supported: *bootimage*, *clientconnect*, *instlog*, *opsiconfd* or *userlogin*.
		:type data: Unicode
		:param objectId: Specialising of ``logType``
		:param maxSize: Limit for the size of returned characters in bytes. Setting this to `0` disables limiting.
		"""
		log_type = str(logType)
		max_size = int(maxSize)

		if log_type not in LOG_TYPES:
			raise BackendBadValueError(f"Unknown log type '{log_type}'")

		if objectId:
			objectId = to_object_id(objectId)
			log_file = os.path.join(LOG_DIR, log_type, f"{objectId}.log")
		else:
			if LOG_TYPES[log_type]:
				raise BackendBadValueError(f"Log type '{log_type}' requires objectId")
			log_file = os.path.join(LOG_DIR, log_type, "opsiconfd.log")

		if not os.path.exists(log_file):
			return ""
		with open(log_file, encoding="utf-8", errors="replace") as log:
			data = log.read()

		if len(data) > max_size > 0:
			return truncate_log_data(data, max_size)

		return data

	@rpc_method
	def sleep(self: BackendProtocol, seconds: float = 0.0) -> None:
		"""
		Sleep for the specified time in seconds.
		For test purposes only.
		"""
		time.sleep(seconds)
