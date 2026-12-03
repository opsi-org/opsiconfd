# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.setup.backend
"""

from __future__ import annotations

import os
import re
import string
import time
from pathlib import Path
from socket import AF_INET, AF_INET6

from opsi.opsi.service.model.object import OpsiConfigserver
from rich import print as rich_print
from rich.prompt import Confirm, Prompt
from sqlalchemy.exc import OperationalError

from opsiconfd.backend import get_mysql
from opsiconfd.backend.mysql import MySQLConnection
from opsiconfd.backend.mysql.cleanup import cleanup_database
from opsiconfd.backend.mysql.schema import (
	create_database,
	drop_database,
	update_database,
)
from opsiconfd.config import (
	DEPOT_DIR,
	FQDN,
	REPOSITORY_DIR,
	WORKBENCH_DIR,
	config,
	get_configserver_id,
	get_depotserver_id,
	get_server_role,
	opsi_config,
)
from opsiconfd.exception import ConfigurationError
from opsiconfd.logging import logger, secret_filter
from opsiconfd.setup.legacy_file_backend import LegacyFileBackendReader, import_legacy_file_backend
from opsiconfd.ssl import fetch_server_cert, store_local_server_cert, store_local_server_key
from opsiconfd.utils import get_primary_ip_interface, get_random_string


def _is_mysql_connection_error(error: Exception) -> bool:
	if not isinstance(error, OperationalError):
		return False
	error_code = error.orig.args[0] if error.orig and error.orig.args else None
	if error_code == 2026:
		# TLS configuration errors are permanent; only retry interrupted connections.
		return any(message in str(error.orig).lower() for message in ("unexpected eof", "connection reset", "broken pipe"))
	return error_code in (1053, 2002, 2003, 2006, 2013, 2055)


def setup_mysql_user(root_mysql: MySQLConnection, mysql: MySQLConnection) -> None:
	mysql_address = mysql.address = root_mysql.address
	mysql.database = root_mysql.database
	mysql.password = "opsi" if config._pytest else get_random_string(16, alphabet=string.ascii_letters + string.digits)
	secret_filter.add_secrets(mysql.password)
	user_address = (
		"localhost"
		if mysql_address in ("localhost", "127.0.0.1", "::1") or mysql_address.startswith("/")  # Unix socket
		else get_primary_ip_interface((AF_INET, AF_INET6)).ip.exploded
	)

	logger.info("Creating MySQL user %r and granting all rights on %r", mysql.username, mysql.database)
	with root_mysql.session() as session:
		session.execute(f"CREATE USER IF NOT EXISTS '{mysql.username}'@'{user_address}'")
		try:
			session.execute(f"ALTER USER '{mysql.username}'@'{user_address}' IDENTIFIED WITH mysql_native_password BY '{mysql.password}'")
		except Exception as err:
			logger.debug(err)
			try:
				session.execute(f"ALTER USER '{mysql.username}'@'{user_address}' IDENTIFIED BY '{mysql.password}'")
			except Exception as err2:
				logger.debug(err2)
				session.execute(f"SET PASSWORD FOR '{mysql.username}'@'{user_address}' = PASSWORD('{mysql.password}')")
		session.execute(f"GRANT ALL ON {mysql.database}.* TO '{mysql.username}'@'{user_address}'")
		session.execute("FLUSH PRIVILEGES")
		logger.notice("MySQL user %r created and privileges set", mysql.username)

	mysql.update_config_file()


def setup_mysql_connection(interactive: bool = False, force: bool = False) -> None:
	error: Exception | None = None

	mysql = MySQLConnection()
	if not force:
		try:
			mysql.connect()
			return
		except Exception as err:
			logger.info("Failed to connect to MySQL database: %s", err)
			if not interactive and _is_mysql_connection_error(err):
				raise
			error = err
		finally:
			mysql.disconnect()

	assert error
	mysql_root = MySQLConnection()
	auto_try = False
	if not force and mysql_root.address in ("localhost", "127.0.0.1", "::1") or mysql_root.address.startswith("/"):
		# Try unix socket connection as user root
		address = "localhost"
		for unix_socket in ("/run/mysql/mysqld.sock", "/run/mysql/mysql.sock", "/var/lib/mysql/mysql.sock", "/var/run/mysqld/mysqld.sock"):
			if Path(unix_socket).exists():
				logger.info("MySQL socket found at %s", unix_socket)
				address = unix_socket
				break
		auto_try = True
		mysql_root.address = address
		mysql_root.database = mysql_root.database or "opsi"
		mysql_root.username = "root"
		mysql_root.password = os.environ.get("MYSQL_ROOT_PASSWORD", "")
		if not mysql_root.password and Path("/etc/mysql.secret").exists():
			mysql_root.password = Path("/etc/mysql.secret").read_text().strip()

		logger.info("Trying to connect to local MySQL database as %s", mysql_root.username)

	while True:
		if not auto_try:
			if not interactive:
				raise error
			if error:
				error_str = str(error).split("\n", 1)[0]
				match = re.search(r"(\(\d+,\s.*)", error_str)
				if match:
					error_str = match.group(1).strip("()")
				rich_print(f"[b][red]Failed to connect to MySQL database[/red]: {error_str}[/b]")
			if not Confirm.ask("Do you want to configure the MySQL database connection?"):
				raise error
			mysql_root.address = Prompt.ask("Enter MySQL server address", default=mysql_root.address, show_default=True)
			mysql_root.database = Prompt.ask("Enter MySQL database", default=mysql_root.database, show_default=True)
			mysql_root.username = Prompt.ask("Enter MySQL admin username", default="root", show_default=True)
			mysql_root.password = Prompt.ask("Enter MySQL admin password", password=True)
			secret_filter.add_secrets(mysql_root.password)
			if force:
				mysql.username = Prompt.ask("Enter MySQL username for opsiconfd", default=mysql.username, show_default=True)
		try:
			with mysql_root.connection():
				if not auto_try:
					rich_print("[b][green]MySQL admin connection established[/green][/b]")
					rich_print("[b]Setting up MySQL user[/b]")
				setup_mysql_user(mysql_root, mysql)
				if not auto_try:
					rich_print("[b][green]MySQL user setup successful[/green][/b]")
				break
		except Exception as err:
			if not auto_try:
				error = err

		auto_try = False
		mysql_root = MySQLConnection()


def setup_mysql(interactive: bool = False, explicit: bool = False, force: bool = False) -> None:
	"""
	Set up MySQL, retrying transient failures every 5 seconds for up to 30 seconds.

	Interactive and forced configuration do not retry automatically.
	"""
	deadline = time.monotonic() + 30
	while True:
		try:
			_setup_mysql(interactive=interactive, explicit=explicit, force=force)
			return
		except OperationalError as err:
			remaining = deadline - time.monotonic()
			if interactive or force or not _is_mysql_connection_error(err) or remaining <= 0:
				raise
			retry_wait = min(5, remaining)
			logger.warning("MySQL setup failed: %s (retry in %.1f seconds)", err, retry_wait)
			time.sleep(retry_wait)


def _setup_mysql(interactive: bool, explicit: bool, force: bool) -> None:
	setup_mysql_connection(interactive=interactive, force=force)

	mysql = MySQLConnection()
	try:
		mysql.upgrade_config_file()
		if interactive and force:
			rich_print(f"[b]Creating MySQL database {mysql.database!r} on {mysql.address!r}[/b]")
		try:
			mysql.connect()
			create_database(mysql)
		except Exception as err:
			if interactive and force:
				rich_print(f"[b][red]Failed to create MySQL database: {err}[/red][/b]")
			raise
		if interactive and force:
			rich_print("[b][green]MySQL database created successfully[/green][/b]")

		if interactive and force:
			rich_print("[b]Updating MySQL database[/b]")
		try:
			update_database(mysql, force=explicit)
		except Exception as err:
			if interactive and force:
				rich_print(f"[b][red]Failed to update MySQL database: {err}[/red][/b]")
			raise
		if interactive and force:
			rich_print("[b][green]MySQL database updated successfully[/green][/b]")

		if interactive and force:
			rich_print("[b]Cleaning up MySQL database[/b]")
		try:
			cleanup_database(mysql)
		except Exception as err:
			if interactive and force:
				rich_print(f"[b][red]Failed to cleanup MySQL database: {err}[/red][/b]")
			raise
		if interactive and force:
			rich_print("[b][green]MySQL database cleaned up successfully[/green][/b]")
	finally:
		mysql.disconnect()


def file_mysql_migration() -> None:
	dispatch_conf = Path(config.dispatch_config_file)
	if not dispatch_conf.exists():
		return

	file_backend_used = False
	for line in dispatch_conf.read_text(encoding="utf-8").splitlines():
		line = line.strip()
		if not line or line.startswith("#") or ":" not in line:
			continue
		backends = re.split(r"[,\s]+", line.split(":", 1)[1].strip())
		if "file" in backends:
			file_backend_used = True
			break
	if not file_backend_used:
		dispatch_conf.rename(dispatch_conf.with_suffix(".conf.old"))
		return

	logger.notice("Converting File to MySQL backend, please wait...")
	config_server_id = opsi_config.get("host", "id")
	reader = LegacyFileBackendReader(config_server_id=config_server_id)
	legacy_data = reader.read()
	config_servers = [host for host in legacy_data.hosts if isinstance(host, OpsiConfigserver)]

	if not config_servers:
		depot_servers = [host for host in legacy_data.hosts if host.getType() == "OpsiDepotserver"]
		if len(depot_servers) != 1:
			error = (
				"Cannot convert File to MySQL backend:\n"
				f"Configserver {config_server_id!r} not found in File backend.\n"
				f"Depot servers in File backend are: {', '.join(d.id for d in depot_servers)}.\n"
				f"Set host.id in {opsi_config.config_file!r} to the depot ID and retry."
			)
			logger.error(error)
			raise ValueError(error)

		config_server_id = depot_servers[0].id
		opsi_config.set("host", "id", config_server_id, persistent=True)
	logger.notice("Legacy File backend object counts: %s", legacy_data.counts())

	from opsiconfd.backend import get_unprotected_backend

	backend = get_unprotected_backend()
	with backend.events_disabled():
		mysql = get_mysql()
		mysql.connect()
		drop_database(mysql)
		create_database(mysql)
		mysql.disconnect()
		mysql.connect()
		update_database(mysql, force=True)

		with mysql.disable_unique_hardware_addresses(), mysql.disable_unique_systemUUIDs():
			import_legacy_file_backend(legacy_data, backend)

		dispatch_conf.rename(dispatch_conf.with_suffix(".conf.old"))


def setup_backend_configserver(new_server_id: str | None = None) -> None:
	file_mysql_migration()

	from opsiconfd.backend import get_unprotected_backend

	configserver_id = new_server_id or get_configserver_id()

	backend = get_unprotected_backend()
	with backend.events_disabled():
		conf_servers = backend.host_getObjects(type="OpsiConfigserver")
		if not conf_servers:
			logger.notice("Creating config server %r", configserver_id)

			# Prefer IPv4
			iface = get_primary_ip_interface((AF_INET, AF_INET6))

			conf_servers = [
				OpsiConfigserver(
					id=configserver_id,
					opsiHostKey=None,
					depotLocalUrl=f"file://{DEPOT_DIR}",
					depotRemoteUrl=f"smb://{FQDN}/opsi_depot",
					depotWebdavUrl=f"webdavs://{FQDN}:4447/depot",
					repositoryLocalUrl=f"file://{REPOSITORY_DIR}",
					repositoryRemoteUrl=f"webdavs://{FQDN}:4447/repository",
					workbenchLocalUrl=f"file://{WORKBENCH_DIR}",
					workbenchRemoteUrl=f"smb://{FQDN}/opsi_workbench",
					description=None,
					notes=None,
					hardwareAddress=None,
					ipAddress=iface.ip.exploded,
					inventoryNumber=None,
					networkAddress=iface.network.exploded,
					maxBandwidth=0,
					isMasterDepot=True,
					masterDepotId=None,
				)
			]
			backend.host_createObjects(conf_servers)
		elif conf_servers[0].id != configserver_id:
			if new_server_id:
				logger.notice("Renaming configserver from %r to %r, do not abort", conf_servers[0].id, configserver_id)
				backend.host_renameOpsiDepotserver(conf_servers[0].id, configserver_id)
			else:
				raise ConfigurationError(
					f"Config server ID {conf_servers[0].id!r} in database differs from "
					f"host.id {configserver_id!r} in /etc/opsi/opsi.conf. "
					f"Please change host.id in /etc/opsi/opsi.conf to {conf_servers[0].id!r} "
					"or use `opsiconfd setup --rename-server` to fix this issue."
				)

		opsi_config.set("host", "id", configserver_id, persistent=True)
		opsi_config.set("host", "key", conf_servers[0].opsiHostKey, persistent=True)


def setup_backend_depotserver(new_server_id: str | None = None) -> None:
	if not new_server_id:
		return
	depotserver_id = get_depotserver_id()
	if depotserver_id == new_server_id:
		return

	from opsiconfd.backend import get_unprotected_backend

	backend = get_unprotected_backend()
	backend.host_renameOpsiDepotserver(depotserver_id, new_server_id)
	opsi_config.set("host", "id", new_server_id, persistent=True)
	opsi_config.write_config_file()

	(srv_crt, srv_key) = fetch_server_cert(backend, new_server_id)
	store_local_server_key(srv_key)
	store_local_server_cert(srv_crt)


def setup_backend(new_server_id: str | None = None) -> None:
	if get_server_role() == "configserver":
		setup_backend_configserver(new_server_id)
	else:
		setup_backend_depotserver(new_server_id)
	if new_server_id:
		from opsiconfd.backend import reinit_backend

		reinit_backend()
