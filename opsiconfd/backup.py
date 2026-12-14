# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
backup
"""

import time
from collections.abc import Generator
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from msgspec import json, msgpack
from opsi.compression import compress, decompress
from opsi.opsi.service.model.type import to_host_id
from rich.progress import Progress

from opsiconfd import __version__
from opsiconfd.application import MaintenanceState, app
from opsiconfd.backend import get_unprotected_backend
from opsiconfd.backend.mysql import MySQLConnection
from opsiconfd.backend.mysql.schema import create_database, drop_database, update_database
from opsiconfd.backend.rpc.cache import rpc_cache_clear
from opsiconfd.check.cache import clear_check_cache
from opsiconfd.config import (
	FQDN,
	OPSI_LICENSE_DIR,
	OPSI_MODULES_FILE,
	SSH_COMMANDS_CUSTOM_FILE,
	SSH_COMMANDS_DEFAULT_FILE,
	config,
	get_server_role,
	opsi_config,
)
from opsiconfd.logging import logger, secret_filter
from opsiconfd.metrics.statistics import setup_metric_downsampling
from opsiconfd.redis import DumpedKey, delete_recursively, dump, redis_client, redis_lock, restore
from opsiconfd.utils.cryptography import aes_decrypt_with_password, aes_encrypt_with_password

OBJECT_CLASSES = (
	"User",
	"Host",
	"Config",
	"ConfigState",
	"Product",
	"ProductProperty",
	"ProductDependency",
	"ProductIcon",
	"ProductOnDepot",
	"ProductOnClient",
	"ProductPropertyState",
	"Group",
	"ObjectToGroup",
	"AuditLog",
	"AuditSoftware",
	"AuditSoftwareOnClient",
	"AuditHardware",
	"AuditHardwareOnHost",
	"LicenseContract",
	"SoftwareLicense",
	"LicensePool",
	"AuditSoftwareToLicensePool",
	"SoftwareLicenseToLicensePool",
	"LicenseOnClient",
)


BACKUP_TIME_TOLERANCE = round((config.max_backup_age * 0.10 + 1) * 60 * 60)  # 10% + 1h tolerance

# Object classes with many entries per host are read in chunks of hosts: class -> (table, host column = filter attribute).
# Values are taken from the table column so that rows of unknown hosts are not skipped.
OBJECT_CHUNK_SOURCES = {
	"ConfigState": ("CONFIG_STATE", "objectId"),
	"ProductPropertyState": ("PRODUCT_PROPERTY_STATE", "objectId"),
	"ProductOnClient": ("PRODUCT_ON_CLIENT", "clientId"),
	"AuditSoftwareOnClient": ("SOFTWARE_CONFIG", "clientId"),
	"AuditHardwareOnHost": ("HOST", "hostId"),
	"LicenseOnClient": ("LICENSE_ON_CLIENT", "clientId"),
}
BACKUP_HOST_CHUNK_SIZE = 100
RESTORE_OBJECT_CHUNK_SIZE = 10_000


@contextmanager
def maintenance_mode(
	message: str, wait_accomplished: float, address_exceptions: list[str] | None = None, progress: Progress | None = None
) -> Generator[None]:
	logger.notice("Entering maintenance mode")
	if progress:
		maint_task = progress.add_task("Entering maintenance mode", total=None)
	orig_state = app.app_state
	if not isinstance(orig_state, MaintenanceState):
		# Not already in maintenance state
		app.set_app_state(
			MaintenanceState(retry_after=300, message=message, address_exceptions=address_exceptions or []),
			wait_accomplished=wait_accomplished,
		)
	if progress:
		progress.update(maint_task, total=1, completed=True)
	try:
		yield
	finally:
		if not isinstance(orig_state, MaintenanceState):
			logger.notice("Reentering %s mode", orig_state.type)
			if progress:
				progress.console.print(f"Reentering {orig_state.type} mode")
			app.set_app_state(orig_state, wait_accomplished=0)


def get_config_files() -> dict[str, Path]:
	backend_config_dir = Path(config.backend_config_dir)
	config_files = {
		"opsiconfd_conf": Path(config.config_file),
		"opsi_conf": Path(opsi_config.config_file),
		"ssl_ca_key": Path(config.ssl_ca_key),
		"ssl_ca_cert": Path(config.ssl_ca_cert),
		"ssl_server_key": Path(config.ssl_server_key),
		"ssl_server_cert": Path(config.ssl_server_cert),
		"ssh_commands_custom": Path(SSH_COMMANDS_CUSTOM_FILE),
		"ssh_commands_default": Path(SSH_COMMANDS_DEFAULT_FILE),
		"dhcpd_conf": backend_config_dir / "dhcpd.conf",
		"hostcontrol_conf": backend_config_dir / "hostcontrol.conf",
		"monitoring_conf": backend_config_dir / "monitoring.conf",
		"mysql_conf": backend_config_dir / "mysql.conf",
		"opsipxeconfd_conf": backend_config_dir / "opsipxeconfd.conf",
		"acl_conf": Path(config.acl_file),
	}
	extension_config_dir = Path(config.extension_config_dir)
	for extension_config_file in extension_config_dir.glob("*.conf"):
		config_files[f"extension_conf_{extension_config_file.with_suffix('').name}"] = extension_config_file

	modules_file = Path(OPSI_MODULES_FILE)
	if modules_file.exists():
		config_files["modules"] = modules_file

	license_dir = Path(OPSI_LICENSE_DIR)
	for license_file in license_dir.glob("*.opsilic"):
		config_files[f"opsilic_{license_file.with_suffix('').name}"] = license_file

	if config.add_config_files:
		for config_file in config.add_config_files:
			config_file = Path(config_file)
			if not config_file.exists():
				raise FileNotFoundError(f"Additional config file '{config_file}' not found")
			if config_file.is_dir():
				# Find all files in the directory
				for file in config_file.glob("**"):
					if file.is_file():
						config_files[f"additional_{file.name}"] = file
			else:
				# Add the file directly
				config_files[f"additional_{config_file.name}"] = config_file

	return config_files


def get_object_hashes(backend: Any, obj_class: str) -> list[dict[str, Any]]:
	method = getattr(backend, f"{obj_class[0].lower()}{obj_class[1:]}_getObjects")
	source = OBJECT_CHUNK_SOURCES.get(obj_class)
	if not source:
		return [obj.to_hash() for obj in method()]

	table, column = source
	with backend._mysql.session() as session:
		query = f"SELECT DISTINCT `{column}` FROM `{table}` ORDER BY `{column}`"
		values = [row[0] for row in session.execute(query).fetchall()]

	# Values with wildcards or operators would be interpreted by the filter
	if len(values) <= BACKUP_HOST_CHUNK_SIZE or any("*" in val or val.startswith(("<", ">", "=")) for val in values):
		return [obj.to_hash() for obj in method()]

	hashes: list[dict[str, Any]] = []
	for pos in range(0, len(values), BACKUP_HOST_CHUNK_SIZE):
		chunk = values[pos : pos + BACKUP_HOST_CHUNK_SIZE]
		hashes.extend(obj.to_hash() for obj in method(**{column: chunk}))
	return hashes


@clear_check_cache(check_id="opsi_backup")
def create_backup(
	backup_file: Path | None = None,
	*,
	config_files: bool = True,
	redis_data: bool = True,
	file_encoding: Literal["msgpack", "json"] = "msgpack",
	file_compression: Literal["lz4", "gz"] = "lz4",
	password: str | None = None,
	maintenance: bool = True,
	maintenance_address_exceptions: list[str] | None = None,
	progress: Progress | None = None,
) -> dict[str, dict[str, Any]] | None:
	"""Returns the backup data only if no backup file is given."""
	if get_server_role() != "configserver":
		raise RuntimeError("Not a config server")

	with redis_lock("backup-restore", acquire_timeout=10.0, lock_timeout=12 * 3600):
		backend = get_unprotected_backend()
		now = datetime.now(tz=UTC)
		server_ids = backend.host_getIdents(returnType="str", type="OpsiConfigserver")
		if not server_ids:
			raise ValueError("No configserver in database")
		data: dict[str, dict[str, Any]] = {
			"meta": {
				"type": "opsiconfd_backup",
				"version": "1",
				"opsiconfd_version": __version__,
				"timestamp": now.timestamp(),
				"datetime": now.strftime("%Y-%m-%d %H:%M:%S"),
				"node_name": config.node_name,
				"fqdn": FQDN,
				"host_id": str(opsi_config.get("host", "id")),
				"server_id": server_ids[0],
			},
			"objects": {},
			"config_files": {},
		}

		ctm = (
			maintenance_mode(
				message="Maintenance mode, backup in progress, please try again later",
				wait_accomplished=30,
				address_exceptions=maintenance_address_exceptions or [],
				progress=progress,
			)
			if maintenance
			else nullcontext()
		)
		with ctm:
			logger.notice("Backing up objects")
			if progress:
				progress.console.print("Backing up database objects")
				backup_task = progress.add_task("Backing up database objects", total=len(OBJECT_CLASSES))
			for obj_class in OBJECT_CLASSES:
				logger.notice("Fetching objects of type %s", obj_class)
				if progress:
					progress.console.print(f"Backing up objects of type [bold]{obj_class}[/bold]")
				data["objects"][obj_class] = get_object_hashes(backend, obj_class)
				logger.info("Read %d objects of type %s", len(data["objects"][obj_class]), obj_class)
				if progress:
					progress.advance(backup_task)

			if config_files:
				logger.notice("Backing up config files")
				conf_files = get_config_files()
				num_files = len(conf_files)
				if progress:
					progress.console.print(f"Backing up {num_files} config files")
					file_task = progress.add_task("Backing up config files", total=num_files)

				for name, file in conf_files.items():
					content = None
					if file.exists():
						content = file.read_text(encoding="utf-8")
					else:
						logger.warning("Config file '%s' not found, skipping in backup", file)
					data["config_files"][name] = {
						"path": str(file.absolute()),
						"content": content,
					}
					if progress:
						progress.advance(file_task)

			if redis_data:
				logger.notice("Backing up redis data")
				if progress:
					progress.console.print("Backing up redis data")
					redis_task = progress.add_task("Backing up redis data", total=None)
				data["redis"] = {"dumped_keys": list(dump(config.redis_key(), excludes=[config.redis_key("locks")]))}
				if progress:
					progress.update(redis_task, total=1, completed=True)

		if not backup_file:
			redis = redis_client()
			redis.set(f"{config.redis_key('stats')}:backup", ex=int(config.max_backup_age) * 60 * 60, value=now.timestamp())
			return data

		if not isinstance(backup_file, Path):
			backup_file = Path(backup_file)

		if progress:
			file_task = progress.add_task("Creating backup file", total=None)

		logger.notice("Encoding data to %s", file_encoding)
		if progress:
			progress.console.print(f"Encoding data to {file_encoding}")
		encode = json.encode if file_encoding == "json" else msgpack.encode
		bdata = encode(data)
		# Not needed anymore, free before compressing
		del data

		logger.notice("Compressing data with %s", file_compression)
		if progress:
			progress.console.print(f"Compressing data with {file_compression}")
		bdata = compress(bdata, compression=file_compression)

		# Written part by part to avoid another copy of the whole data
		parts: tuple[bytes, ...] = (bdata,)
		del bdata
		if password:
			logger.notice("Encrypting data")
			if progress:
				progress.console.print("Encrypting data")
			ciphertext, key_salt, mac_tag, nonce = aes_encrypt_with_password(plaintext=parts[0], password=password)
			parts = (b"{aes-256-gcm-sha256}", key_salt, mac_tag, nonce, ciphertext)

		logger.notice("Writing data to file %s", backup_file)
		if progress:
			progress.console.print("Writing data to file")
		with backup_file.open("wb") as fh:
			for part in parts:
				fh.write(part)

		if progress:
			progress.update(file_task, total=1, completed=True)

		redis = redis_client()
		redis.set(
			f"{config.redis_key('stats')}:backup", ex=int(config.max_backup_age) * 60 * 60 + BACKUP_TIME_TOLERANCE, value=now.timestamp()
		)

		return None


def read_backup_file_data(backup_file: Path, progress: Progress | None = None, password: str | None = None) -> dict:
	logger.notice("Reading data from file %s", backup_file)
	if progress:
		progress.console.print("Reading data from file")
		file_task = progress.add_task("Processing backup file", total=None)

	bdata = backup_file.read_bytes()

	head = bdata[0:4].hex()

	if head == "7b616573":
		if not password:
			raise ValueError("Backup file is encrypted, but no password supplied")
		logger.notice("Decrypting data")
		if progress:
			progress.console.print("Decrypting data")
		pos = bdata.find(b"}")
		if pos == -1 or pos > 30 or bdata[1:pos] != b"aes-256-gcm-sha256":
			raise RuntimeError("Failed to decrypt data")
		pos += 1
		view = memoryview(bdata)
		key_salt = bytes(view[pos : pos + 32])
		mac_tag = bytes(view[pos + 32 : pos + 48])
		nonce = bytes(view[pos + 48 : pos + 64])
		# Slice as view to avoid a copy of the whole ciphertext
		bdata = aes_decrypt_with_password(ciphertext=view[pos + 64 :], key_salt=key_salt, mac_tag=mac_tag, nonce=nonce, password=password)
		del view
		head = bdata[0:4].hex()

	compression = None
	if head == "04224d18":
		compression = "lz4"
	elif head.startswith("1f8b"):
		compression = "gz"
	if compression:
		logger.notice("Decomressing %s data", compression)
		if progress:
			progress.console.print(f"Decomressing {compression} data")
		bdata = decompress(bdata, compression=compression)

	encoding = "json" if bdata.startswith(b"{") else "msgpack"
	logger.notice("Decoding %s data", encoding)
	if progress:
		progress.console.print(f"Decoding {encoding} data")
	decode = json.decode if encoding == "json" else msgpack.decode
	data = decode(bdata)
	if progress:
		progress.update(file_task, total=1, completed=True)
	return data


def restore_backup(
	data_or_file: dict[str, dict[str, Any]] | Path,
	*,
	config_files: bool = False,
	redis_data: bool = False,
	hw_audit: bool = True,
	sw_audit: bool = True,
	keep_users: bool = False,
	server_id: str = "backup",
	password: str | None = None,
	batch: bool = True,
	ignore_errors: bool = False,
	maintenance_address_exceptions: list[str] | None = None,
	progress: Progress | None = None,
) -> None:
	with redis_lock("backup-restore", acquire_timeout=10.0, lock_timeout=12 * 3600):
		data = {}
		# Data read from file is owned by this function and can be released early
		from_file = isinstance(data_or_file, Path)
		if isinstance(data_or_file, Path):
			backup_file = data_or_file
			data = read_backup_file_data(backup_file=backup_file, progress=progress, password=password)
		else:
			data = data_or_file

		if data.get("meta", {}).get("type") != "opsiconfd_backup":
			raise ValueError("Invalid backup")
		version = data["meta"].get("version")
		if version != "1":
			raise ValueError(f"Invalid backup version: {version!r}")

		backup_server_id = data["meta"].get("server_id")
		if not backup_server_id:
			raise ValueError("Server id missing in backup meta data")

		if server_id == "backup":
			server_id = backup_server_id
		elif server_id == "local":
			server_id = str(opsi_config.get("host", "id"))
		else:
			server_id = to_host_id(server_id)

		with maintenance_mode(
			message="Maintenance mode, restore in progress, please try again later",
			wait_accomplished=30,
			address_exceptions=maintenance_address_exceptions or [],
			progress=progress,
		):
			users = []
			if keep_users:
				logger.notice("Keeping current users")
				backend = get_unprotected_backend()
				users = [user.to_hash() for user in backend.user_getObjects()]

			logger.notice("Preparing database")
			if progress:
				db_task = progress.add_task("Preparing database", total=3)

			mysql = MySQLConnection()
			mysql.connect(read_tables=False)

			if progress:
				progress.console.print("Dropping database")
			logger.notice("Dropping database")
			drop_database(mysql)
			if progress:
				progress.advance(db_task)
				progress.console.print("Creating database")

			logger.notice("Creating database")
			create_database(mysql)
			if progress:
				progress.advance(db_task)
				progress.console.print("Updating database")

			logger.notice("Reconnecting database")
			mysql.disconnect()
			time.sleep(2)

			mysql.connect()
			logger.notice("Updating database")
			update_database(mysql, force=True)
			if progress:
				progress.advance(db_task)

			backend = get_unprotected_backend()
			total_objects = sum(
				len(objs)
				for obj_class, objs in data["objects"].items()
				if (not keep_users or obj_class != "User")
				if (hw_audit or obj_class not in ("AuditHardware", "AuditHardwareOnHost"))
				and (sw_audit or obj_class not in ("AuditSoftware", "AuditSoftwareOnClient"))
			)
			total_objects += len(users)

			logger.notice("Restoring %d database objects", total_objects)
			if progress:
				restore_task = progress.add_task("Restoring database objects", total=total_objects, refresh_per_second=2)

			with backend.events_disabled(), mysql.disable_unique_hardware_addresses():
				for obj_class in OBJECT_CLASSES:
					if not hw_audit and obj_class in ("AuditHardware", "AuditHardwareOnHost"):
						continue
					if not sw_audit and obj_class in ("AuditSoftware", "AuditSoftwareOnClient"):
						continue

					objects = users if keep_users and obj_class == "User" else data["objects"].get(obj_class)
					if not objects:
						continue

					num_objects = len(objects)
					logger.notice("Restoring %d objects of type %s", num_objects, obj_class)
					if progress:
						progress.console.print(f"Restoring {num_objects} objects of type [bold]{obj_class}[/bold]")

					method_prefix = f"{obj_class[0].lower()}{obj_class[1:]}"
					method = getattr(backend, f"{method_prefix}_insertObject")
					if batch:
						method = getattr(backend, f"{method_prefix}_bulkInsertObjects", getattr(backend, f"{method_prefix}_createObjects"))
						for pos in range(0, num_objects, RESTORE_OBJECT_CHUNK_SIZE):
							chunk = objects[pos : pos + RESTORE_OBJECT_CHUNK_SIZE]
							logger.info("Batch inserting %d objects", len(chunk))
							try:
								method(chunk)
							except Exception as err:
								if not ignore_errors:
									raise
								logger.error(err)
								if progress:
									progress.console.print(f"[red]Ignoring error: {err}[/red]")
							if progress:
								progress.advance(restore_task, advance=len(chunk))
					else:
						for obj in objects:
							logger.trace("Insert %s object: %s", obj_class, obj)
							try:
								method(obj)
							except Exception as err:
								if not ignore_errors:
									raise
								logger.error(err)
								if progress:
									progress.console.print(f"[red]Ignoring error: {err}[/red]")
							if progress:
								progress.advance(restore_task)

					if from_file:
						data["objects"].pop(obj_class, None)
						del objects

				if redis_data and data.get("redis", {}).get("dumped_keys"):
					logger.notice("Restoring redis data")
					raw_keys = data["redis"]["dumped_keys"]
					if progress:
						progress.console.print(f"Restoring {len(raw_keys)} redis keys")
						redis_task = progress.add_task("Restoring redis data", total=None)

					delete_recursively(config.redis_key(), excludes=[config.redis_key("locks")])
					restore(DumpedKey.from_dict(k) for k in raw_keys)
					setup_metric_downsampling()
					if progress:
						progress.update(redis_task, total=1, completed=True)

				if config_files and data.get("config_files"):
					logger.notice("Restoring config files")
					num_files = len([cf for cf in data["config_files"].values() if cf["content"] is not None])
					if progress:
						progress.console.print(f"Restoring {num_files} config files")
						file_task = progress.add_task("Restoring config files", total=num_files)
					for name, file in get_config_files().items():
						config_file = data["config_files"].get(name)
						if config_file and config_file["content"] is not None:
							logger.info("Restoring config file %r (%s)", name, file)
							file.write_text(config_file["content"], encoding="utf-8")
							if progress:
								progress.advance(file_task)
						else:
							logger.info("Skipping config file %r (%s)", name, file)

				if server_id != backup_server_id:
					logger.notice("Renaming server from %r to %r", backup_server_id, server_id)
					if progress:
						progress.console.print(f"Renaming server from {backup_server_id!r} to {server_id!r}")
						rename_task = progress.add_task("Renaming server", total=None)
					backend.host_renameOpsiDepotserver(backup_server_id, server_id)
					if progress:
						progress.update(rename_task, total=1, completed=True)

			rpc_cache_clear()

			server_key = backend.host_getObjects(attributes=["opsiHostKey"], type="OpsiConfigserver")[0].opsiHostKey
			secret_filter.add_secrets(server_key)

			if opsi_config.get("host", "id") != server_id:
				logger.notice("Setting host.id to %r in %r", server_id, opsi_config.config_file)
				opsi_config.set("host", "id", server_id, persistent=True)
			if opsi_config.get("host", "key") != server_key:
				logger.notice("Updating host.key in %r", opsi_config.config_file)
				opsi_config.set("host", "key", server_key, persistent=True)
