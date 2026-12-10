# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.backend.mysql
"""

from __future__ import annotations

import math
import re
import time
from base64 import b64decode, b64encode
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from inspect import signature
from json import JSONDecodeError, dumps, loads
from pathlib import Path
from time import sleep
from types import NoneType
from typing import TYPE_CHECKING, Any, Literal, overload
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

from opsi.exception import OpsiServicePermissionError
from opsi.logging import TRACE, secret_filter
from opsi.opsi.service.model.object import (
	OBJECT_CLASSES,
	BaseObject,
	BaseObjectT,
	ProductIcon,
	get_ident_attributes,
	get_object_type,
	get_possible_class_attributes,
)
from opsi.util.version import compare_versions
from sqlalchemy import create_engine
from sqlalchemy.engine.result import Result
from sqlalchemy.engine.row import Row
from sqlalchemy.event import listen
from sqlalchemy.exc import DatabaseError, OperationalError
from sqlalchemy.orm import Session, scoped_session, sessionmaker
from sqlalchemy.pool import QueuePool

from opsiconfd import contextvar_client_session, contextvar_server_timing, server_timing
from opsiconfd.config import config
from opsiconfd.logging import logger

from ..auth import RPCACE
from .schema import create_database

if TYPE_CHECKING:
	from ..rpc.protocol import IdentType

MAX_ALLOWED_PACKET = 16_000_000
# Attributes of ProductOnClient that are reset to NULL by an empty string
CACHE_ATTRIBUTES = ("cacheRequest", "cacheStatus", "cacheVersion", "cacheInfo")
OrderBy = dict[str, Literal["asc", "desc"]]


@dataclass(slots=True)
class ColumnInfo:
	table: str
	column: str
	client_id_column: bool
	select: str | None


@contextmanager
def query_log_level(level: str) -> Generator[None]:
	current = MySQLSession.query_log
	MySQLSession.query_log = getattr(logger, level)
	try:
		yield
	finally:
		MySQLSession.query_log = current


def split_values_on_comma(values: str | None) -> list[str]:
	if not values:
		return []
	return [v.strip() for v in values.split(",")]


def join_values_with_comma(values: list[str]) -> str:
	return ",".join(v.strip() for v in values)


def encode_binary_value(value: bytes | bytearray | str | None) -> str | None:
	"""Convert binary database content to the Base64 string used in objects."""
	if isinstance(value, (bytes, bytearray)):
		return b64encode(value).decode("ascii")
	return value


def decode_binary_value(value: str | bytes | None) -> bytes | None:
	"""Convert the Base64 string used in objects to binary database content."""
	if isinstance(value, str):
		return b64decode(value, validate=True)
	return value


# A wait for a database connection longer than this is logged
CONNECTION_CHECKOUT_WARNING_SECONDS = 1.0


class TimedQueuePool(QueuePool):
	"""
	QueuePool which measures the time to check out a connection (waiting for a free connection
	and pre ping). The sum per request is added to the Server-Timing as `database_checkout`.
	"""

	def connect(self) -> Any:
		start = time.perf_counter()
		try:
			return super().connect()
		finally:
			duration = time.perf_counter() - start
			if (server_timing_values := contextvar_server_timing.get()) is not None:
				server_timing_values["database_checkout"] = server_timing_values.get("database_checkout", 0.0) + duration * 1000
			if duration >= CONNECTION_CHECKOUT_WARNING_SECONDS:
				logger.warning("Waited %0.2f seconds for a database connection (pool: %s)", duration, self.status())


class MySQLSession(Session):
	retry_on_server_has_gone_away = 3
	retry_on_lost_connection = 10
	retry_on_deadlock = 3
	retry_on_concurrent_ddl = 10
	retry_on_lock_wait_timeout = 10
	query_log: Callable | None = None

	def execute(self, statement: str, params: Any | None = None) -> Result:  # ty: ignore[incompatible-method-override]
		attempt = 0
		retry_wait = 0.01
		start = time.perf_counter()
		# The duration of all statements of a request is added up
		with server_timing("database", accumulate=True):
			while True:
				attempt += 1
				if self.query_log:
					self.query_log("query: %s\nparams: %s\nattempt: %d", statement, params, attempt)
				try:
					result = super().execute(statement=statement, params=params)
					logger.trace(
						"Statement %r with params %r took %0.4f ms",
						statement,
						params,
						(time.perf_counter() - start) * 1000,
					)
					return result
				except DatabaseError as err:
					str_err = str(err).lower()
					max_attempts = 1
					rollback = False
					if "deadlock" in str_err:
						max_attempts = self.retry_on_deadlock + 1
					elif "server has gone away" in str_err:
						max_attempts = self.retry_on_server_has_gone_away + 1
						rollback = True
					elif "lost connection to server" in str_err:
						max_attempts = self.retry_on_lost_connection + 1
						rollback = True
						retry_wait = 5.0
					elif "concurrent ddl statement" in str_err:
						max_attempts = self.retry_on_concurrent_ddl + 1
						retry_wait = 1.0
					elif "lock wait timeout exceeded" in str_err:
						max_attempts = self.retry_on_lock_wait_timeout + 1
						retry_wait = 1.0

					log = logger.error if max_attempts > 1 and attempt >= max_attempts else logger.debug
					log(
						"Failed statement, attempt %d/%d: %s",
						attempt,
						max_attempts,
						err,
					)
					logger.trace(
						"Failed statement %r (attempt: %d/%d) with params %r: %s",
						statement,
						attempt,
						max_attempts,
						params,
						err.__cause__,
						exc_info=True,
					)
					if attempt >= max_attempts:
						raise
					if rollback:
						self.rollback()
					sleep(retry_wait)


class MySQLConnection:
	_column_to_attribute = {  # noqa: RUF012
		"AUDIT_LOG": {"auditLogId": "id"},
		"AUDIT_CONFIG": {"auditLogId": "id"},
		"AUDIT_PRODUCT_ACTION_REQUEST": {"auditLogId": "id"},
		"USER": {"userId": "id"},
		"CONFIG": {"configId": "id"},
		"HOST": {"hostId": "id"},
		"PRODUCT": {"productId": "id"},
		"GROUP": {"groupId": "id"},
		"LICENSE_CONTRACT": {"licenseContractId": "id"},
		"SOFTWARE_LICENSE": {"softwareLicenseId": "id"},
		"LICENSE_POOL": {"licensePoolId": "id"},
	}
	_attribute_to_column = {  # noqa: RUF012
		"AUDIT_LOG": {"id": "auditLogId"},
		"AUDIT_CONFIG": {"id": "auditLogId"},
		"AUDIT_PRODUCT_ACTION_REQUEST": {"id": "auditLogId"},
		"USER": {"id": "userId"},
		"CONFIG": {"id": "configId"},
		"HOST": {"id": "hostId"},
		"PRODUCT": {"id": "productId"},
		"GROUP": {"id": "groupId"},
		"LICENSE_CONTRACT": {"id": "licenseContractId"},
		"SOFTWARE_LICENSE": {"id": "softwareLicenseId"},
		"LICENSE_POOL": {"id": "licensePoolId"},
	}
	_client_id_column = {  # noqa: RUF012
		"HOST": "hostId",
		"PRODUCT_ON_CLIENT": "clientId",
		"CONFIG_STATE": "objectId",
		"PRODUCT_PROPERTY_STATE": "objectId",
		"SOFTWARE_CONFIG": "clientId",
		"LICENSE_ON_CLIENT": "clientId",
	}
	record_separator = "␞"

	schema_version = 29

	def __init__(self) -> None:
		self.address = "localhost"
		self.port = 3306
		self.username = "opsi"
		self.password = "opsi"
		self.database = "opsi"
		self._driver = "mysqldb"  # pymysql
		self._database_charset = "utf8mb4"
		self._ssl = False
		self._ssl_ca = None
		self._ssl_key = None
		self._ssl_cert = None
		self._ssl_check_hostname = False

		# These values are used to configure the connection pool.
		# When the number of checked-out connections reaches pool_size,
		# additional connections will be returned up max_overflow.
		# The pool_size is shared among the workers.
		self._connection_pool_size = 100
		self._connection_pool_max_overflow = 0
		self._connection_pool_timeout = 30
		self._connection_pool_recycling = -1

		self.unique_hardware_addresses = True
		self.unique_system_uuids = True

		self._Session: scoped_session | None = None
		self._session_factory = None
		self._engine = None

		self.connected = False
		self.tables: dict[str, dict[str, dict[str, str | bool | None]]] = {}

		self.read_config_file()
		self.get_opsiconfd_config()
		secret_filter.add_secrets(self.password)

	def __repr__(self) -> str:
		return f"<{self.__class__.__name__}(address={self.address})>"

	@contextmanager
	def disable_unique_hardware_addresses(self) -> Generator[None]:
		unique_hardware_addresses = self.unique_hardware_addresses
		self.unique_hardware_addresses = False
		try:
			yield
		finally:
			self.unique_hardware_addresses = unique_hardware_addresses

	@contextmanager
	def disable_unique_systemUUIDs(self) -> Generator[None]:
		unique_systemUUID = self.unique_system_uuids
		self.unique_system_uuids = False
		try:
			yield
		finally:
			self.unique_system_uuids = unique_systemUUID

	def _parse_config(self, conf: dict[str, Any]) -> None:
		for key, val in conf.items():
			attr = "".join([f"_{c.lower()}" if c.isupper() else c for c in key])
			if not hasattr(self, attr):
				attr = f"_{attr}"
			if not hasattr(self, attr):
				logger.warning("Skipping invalid config option %s", key)
				continue

			_type = type(getattr(self, attr))
			if _type is NoneType:
				_type = str
			if _type is bool and isinstance(val, str):
				val = val.lower() in ("true", "1")
			setattr(self, attr, _type(val))

		if self._database_charset.replace("-", "").lower() == "utf8":
			self._database_charset = "utf8mb4"
		if self.password:
			secret_filter.add_secrets(self.password)
		if self.address == "::1":
			self.address = "[::1]"

	def get_opsiconfd_config(self) -> None:
		if not config.mysql_internal_url:
			return
		uri = urlparse(config.mysql_internal_url)
		if uri.password:
			secret_filter.add_secrets(uri.password)
		if "+" in uri.scheme:
			self._driver = uri.scheme.split("+")[1]
		self.address = uri.hostname
		self.port = int(uri.port or self.port)
		self.database = uri.path.lstrip("/")
		self.username = unquote(uri.username or "")
		self.password = unquote(uri.password or "")
		self._parse_config({k: v[0] for k, v in parse_qs(uri.query).items()})

	def read_config_file(self) -> None:
		mysql_conf = Path(config.backend_config_dir) / "mysql.conf"
		if not mysql_conf.exists():
			return
		loc: dict[str, Any] = {}
		exec(compile(mysql_conf.read_bytes(), "<string>", "exec"), None, loc)  # noqa: S102
		self._parse_config(loc["config"])

	def upgrade_config_file(self) -> None:
		mysql_conf = Path(config.backend_config_dir) / "mysql.conf"
		if not mysql_conf.exists():
			logger.info("MySQL config file '%s' does not exist, skipping upgrade", mysql_conf)
			return

		num_config_regex = re.compile(r'^(\s*)"([^"]+)"(\s*:\s*)(\d+)')
		lines = mysql_conf.read_text(encoding="utf-8").split("\n")
		new_lines = []
		changed = False
		for line in lines:
			new_lines.append(line)
			match = num_config_regex.search(line)
			if match:
				option = match.group(2)
				if option in ("connectionPoolSize", "connectionPoolMaxOverflow"):
					# Previously, the config file used the number of connections per worker
					# Convert camelCase to snake_case without leading underscore
					snake_option = re.sub(r"(?<!^)(?=[A-Z])", "_", option).lower()
					value = int(match.group(4))
					# Add a comment explaining the change
					new_lines[-1] = (
						f"{match.group(1)}# {option} was automatically converted to {snake_option}, which is now per server instead of per worker."
					)
					# Comment out the old line
					new_lines.append(f'{match.group(1)}# "{option}"{match.group(3)}{value},')
					# Add the new converted line
					new_lines.append(f'{match.group(1)}"{snake_option}"{match.group(3)}{value * config.workers},')
					changed = True
		if changed:
			mysql_conf.write_text("\n".join(new_lines), encoding="utf-8")
			logger.notice("Updated '%s' to use connection pool size per server instead of per worker.", mysql_conf)

	def update_config_file(self) -> None:
		mysql_conf = Path(config.backend_config_dir) / "mysql.conf"
		config_regex = re.compile(r'^(\s*)"([^"]+)"(\s*:\s*)\S.*$')
		lines = mysql_conf.read_text(encoding="utf-8").split("\n")
		for idx, line in enumerate(lines):
			match = config_regex.search(line)
			if match:
				option = match.group(2)
				if option in ("address", "port", "database", "username", "password"):
					value = getattr(self, option)
					if value != "port":
						value = f'"{value}"'
					lines[idx] = f'{match.group(1)}"{option}"{match.group(3)}{value},'
		mysql_conf.write_text("\n".join(lines), encoding="utf-8")

	def _create_engine(self, uri: str) -> None:
		ssl_args: dict[str, str | bool] = {}
		if self._ssl_ca:
			ssl_args["ca"] = self._ssl_ca
		if self._ssl_key:
			ssl_args["key"] = self._ssl_key
		if self._ssl_cert:
			ssl_args["cert"] = self._ssl_cert
		if self._ssl_check_hostname:
			ssl_args["check_hostname"] = True
		logger.debug("Using ssl_args: %r", ssl_args)

		worker_pool_size = math.ceil(self._connection_pool_size / config.workers)
		worker_pool_max_overflow = math.ceil(self._connection_pool_max_overflow / config.workers)
		logger.info("Setting connection pool size to %d/%d", worker_pool_size, worker_pool_max_overflow)
		self._engine = create_engine(
			uri,
			poolclass=TimedQueuePool,
			pool_pre_ping=True,  # auto reconnect
			pool_size=worker_pool_size,
			max_overflow=worker_pool_max_overflow,
			pool_timeout=self._connection_pool_timeout,
			pool_recycle=self._connection_pool_recycling,
			connect_args={"ssl": ssl_args},
		)
		if not self._engine:
			raise RuntimeError("Failed to create engine")

		dialect = self._engine.dialect
		orig_is_disconnect = dialect.is_disconnect

		def is_disconnect(err: Exception, connection: Any, cursor: Any) -> bool:
			# MariaDB >= 11.4 enables TLS by default.
			# A TLS connection closed by the server (killed, timed out, server restart) raises
			# CR_SSL_CONNECTION_ERROR (2026), which is not detected as disconnect by SQLAlchemy.
			if isinstance(err, dialect.dbapi.OperationalError) and dialect._extract_error_code(err) == 2026:
				return True
			return orig_is_disconnect(err, connection, cursor)

		dialect.is_disconnect = is_disconnect  # type: ignore[method-assign]

		self._session_factory = sessionmaker(bind=self._engine, class_=MySQLSession, autocommit=False, autoflush=False)
		self._Session = scoped_session(self._session_factory)

		# Use the pool connect event, which is called once per new DBAPI connection.
		# The engine_connect event is called on every connection checkout, causing additional round trips.
		listen(self._engine, "connect", self._on_dbapi_connect)

	@staticmethod
	def _on_dbapi_connect(dbapi_connection: Any, connection_record: Any) -> None:
		cursor = dbapi_connection.cursor()
		try:
			cursor.execute(
				"""
				SET SESSION sql_mode=(SELECT
					REPLACE(
						REPLACE(
							REPLACE(
								REPLACE(@@sql_mode,
									'ONLY_FULL_GROUP_BY', ''
								),
								'NO_ZERO_IN_DATE', ''
							),
							'NO_ZERO_DATE', ''
						),
						'STRICT_TRANS_TABLES', ''
					)
				),
				group_concat_max_len = 1000000,
				lock_wait_timeout = 60,
				time_zone = '+00:00'
				/*M!110602 , innodb_snapshot_isolation = OFF */
				"""
			)
		finally:
			cursor.close()

	def _init_connection(self) -> None:
		password = self.password
		if self._driver == "pymysql":
			# Workaround pymysql bug (pymysql will encode password as latin-1)
			password = password.encode("utf-8").decode("latin-1")
		password = quote(password)
		secret_filter.add_secrets(password)
		properties: dict[str, str | int] = {"charset": self._database_charset}
		if self._driver == "pymysql":
			properties["client_flag"] = 1 << 16  # MULTI_STATEMENTS
		address = self.address
		if address.startswith("/"):
			properties["unix_socket"] = address
			address = "localhost"
		else:
			address = f"{address}:{self.port}"
		properties["ssl"] = "true" if self._ssl else "false"

		params = f"?{urlencode(properties)}" if properties else ""

		uri = f"mysql+{self._driver}://{quote(self.username)}:{password}@{address}/{self.database}{params}"
		self._create_engine(uri)

		logger.info("Connecting to %s", uri)
		# Test connection
		with self.session() as session:
			try:
				version_string = session.execute("SELECT @@VERSION").fetchone()[0]
			except OperationalError as err:
				if not str(err.orig).startswith("(1049"):
					raise
				# 1049 - Unknown database
				self._create_engine(f"mysql+{self._driver}://{quote(self.username)}:{password}@{address}/{params}")
				create_database(self)
				self._create_engine(uri)
				version_string = session.execute("SELECT @@VERSION").fetchone()[0]

			logger.info("Connected to server version: %s", version_string)
			server_type = "MariaDB" if "maria" in version_string.lower() else "MySQL"
			match = re.search(r"^([\d\.]+)", version_string)
			if match:
				min_version = "5.7.8"
				if server_type == "MariaDB":
					min_version = "10.2"
				if compare_versions(match.group(1), "<", min_version):
					error = (
						f"{server_type} server version '{version_string}' to old. Supported versions are MariaDB >= 10.1 and MySQL >= 5.6.5"
					)
					logger.error(error)
					raise RuntimeError(error)

			db_time = session.execute("SELECT CURRENT_TIMESTAMP()").fetchone()[0]
			db_time_utc: datetime = datetime.fromisoformat(str(db_time).replace(" ", "T") + "+00:00")
			now = datetime.now(tz=UTC)
			time_diff = abs((db_time_utc - now).total_seconds())
			log = logger.info if time_diff < 30 else logger.warning
			log(
				"Database time is %s (UTC), server time is %s (UTC), time difference is %d seconds",
				db_time_utc.strftime("%Y-%m-%d %H:%M:%S"),
				now.strftime("%Y-%m-%d %H:%M:%S"),
				time_diff,
			)

	@contextmanager
	def connection(self) -> Generator[None]:
		self.connect()
		try:
			yield
		finally:
			self.disconnect()

	def connect(self, read_tables: bool = True) -> None:
		try:
			self._init_connection()
		except OperationalError as err:
			if self.address != "localhost":
				raise
			logger.info("Failed to connect to socket (%s), retrying with tcp/ip", err)
			self.address = "127.0.0.1"
			self._init_connection()
		if read_tables:
			self.read_tables()
		self.connected = True

	def disconnect(self) -> None:
		self.connected = False
		if self._engine:
			self._engine.dispose()

	def get_process_list(self) -> list[dict[str, Any]]:
		with self.session() as session:
			return [
				dict(row)
				for row in session.execute(
					"SELECT * FROM INFORMATION_SCHEMA.PROCESSLIST WHERE DB = :db",
					params={"db": self.database},
				).fetchall()
			]

	@contextmanager
	def session(self, session: MySQLSession | None = None, commit: bool = True) -> Generator[MySQLSession]:
		if session:
			yield session
			return

		if not self._Session or not isinstance(self._Session, scoped_session):
			raise RuntimeError("Not initialized")

		session = self._Session()
		assert session
		try:
			yield session
			if commit:
				session.commit()
		except Exception:
			session.rollback()
			raise
		finally:
			self._Session.remove()

	@contextmanager
	def table_lock(self, session: MySQLSession, locks: dict[str, str]) -> Generator[None]:
		qlock = []
		for table, lock in locks.items():
			if lock.upper() not in ("READ", "WRITE"):
				raise ValueError(f"Invalid lock {lock!r}")
			qlock.append(f"`{table}` {lock}")

		try:
			session.execute(f"LOCK TABLES {', '.join(qlock)}")
			yield
		finally:
			try:
				session.execute("UNLOCK TABLES")
			except OperationalError as err:
				if "was not locked" in str(err):
					# MySQLdb.OperationalError (1100, "Table 'xy' was not locked with LOCK TABLES")
					logger.error(err, exc_info=True)
				else:
					raise

	def read_tables(self) -> None:
		with self.session() as session:
			self.tables = {trow[0].upper(): {} for trow in session.execute("SHOW TABLES").fetchall()}
			for table_name in self.tables:
				for row in session.execute(f"SHOW COLUMNS FROM `{table_name}`"):
					row_dict = {k.lower(): v for k, v in dict(row).items()}
					row_dict["null"] = row_dict["null"].upper() == "YES"
					row_dict["key"] = (row_dict["key"] or "").upper()
					row_dict["type"] = row_dict["type"].lower()
					self.tables[table_name][row_dict["field"]] = row_dict
				if table_name.startswith("HARDWARE_CONFIG_"):
					self._client_id_column[table_name] = "hostId"
				if table_name.startswith("HARDWARE_DEVICE_"):
					self._client_id_column[table_name] = ""

	def get_columns(
		self, tables: list[str], ace: list[RPCACE], attributes: list[str] | tuple[str, ...] | None = None
	) -> dict[str, ColumnInfo]:
		"""Build the column info for the given tables.

		The client id column used for "self" ACEs is taken from the first table,
		so the table holding the client id must be listed first.
		"""
		res: dict[str, ColumnInfo] = {}
		first_table = tables[0]
		client_id_column = self._client_id_column.get(first_table)
		trace_log = logger.isEnabledFor(TRACE)
		for table in tables:
			is_first_table = table == first_table
			for col in self.tables[table]:
				attr = self._column_to_attribute.get(table, {}).get(col, col)
				if attr in res:
					# Prefer first table (needed for LEFT JOIN)
					continue
				res[attr] = ColumnInfo(table=table, column=col, client_id_column=is_first_table and col == client_id_column, select=None)
				if attr == "type":
					res[attr].select = f"`{table}`.`{col}`"
					continue

				if attributes and attr not in attributes:
					continue

				allowed = not ace  # Allowed if no ACEs given
				self_ace = None
				for _ace in ace:
					if _ace.allowed_attributes and attr not in _ace.allowed_attributes:
						continue
					if _ace.denied_attributes and attr in _ace.denied_attributes:
						continue

					if _ace.type == "self":
						self_ace = _ace
					else:
						allowed = True

				if not allowed and not self_ace:
					continue

				res[attr].select = f"`{table}`.`{col}`" if allowed else "NULL"
				if self_ace:
					if client_id_column is None:
						raise RuntimeError(f"No client id attribute defined for table {first_table} using ace {self_ace}")
					if client_id_column:
						res[attr].select = f"IF(`{first_table}`.`{client_id_column}`='{self_ace.id}',`{table}`.`{col}`,{res[attr].select})"
					else:
						res[attr].select = f"`{table}`.`{col}`"

				if trace_log:
					logger.trace("attr=%r, allowed=%r, self_ace=%r", attr, allowed, self_ace)
					logger.trace(res[attr])

		return res

	def get_where(
		self,
		columns: dict[str, ColumnInfo],
		ace: list[RPCACE],
		filter: dict[str, Any] | None = None,
	) -> tuple[str, dict[str, Any]]:
		filter = filter or {}
		allowed_client_ids = self.get_allowed_client_ids(ace)

		conditions = []
		allowed_attributes: set[str] = set()
		denied_attributes: set[str] = set()
		for _ace in ace:
			allowed_attributes.update(attr for attr in _ace.allowed_attributes or [])
			denied_attributes.update(attr for attr in _ace.denied_attributes or [])

		params: dict[str, Any] = {}
		for f_attr, f_val in filter.items():
			if f_attr not in columns:
				if f_attr != "type":
					# logger.warning(
					# 	"Invalid filter %r=%r used, possible attributes are: %s",
					# 	f_attr,
					# 	f_val,
					# 	", ".join(columns),
					# )
					raise ValueError(f"Invalid filter {f_attr!r}={f_val!r} used, possible attributes are: {', '.join(columns)}")
				continue
			if f_val is None:
				continue

			if (allowed_attributes and f_attr not in allowed_attributes) or (denied_attributes and f_attr in denied_attributes):
				raise OpsiServicePermissionError(f"No permission for attribute {f_attr}")

			values = []
			if isinstance(f_val, list):
				values = f_val
			elif isinstance(f_val, (tuple, set)):
				values = list(f_val)
			else:
				values = [f_val]
			if len(values) == 0:
				continue

			if f_attr == "type" and "OpsiDepotserver" in values and "OpsiConfigserver" not in values:
				values.append("OpsiConfigserver")

			col = columns[f_attr]
			cond = []

			# Plain values are combined into a single IN condition if there are many of them.
			# Values with wildcards or operators always need their own condition.
			if len(values) > 10:
				plain_values = []
				special_values = []
				for val in values:
					if isinstance(val, str) and ("*" in val or val.startswith(("<", ">", "="))):
						special_values.append(val)
					else:
						plain_values.append(val)
				if plain_values:
					param = f"p{len(params) + 1}"
					cond.append(f"`{col.table}`.`{col.column}` IN :{param}")
					params[param] = plain_values
				values = special_values

			for val in values:
				operator = "="
				if val is None:
					operator = "IS"
				elif isinstance(val, bool):
					val = int(val)
				elif isinstance(val, str):
					if "*" in val:
						operator = "LIKE"
						val = val.replace("*", "%").replace("_", r"\_")
					elif val.startswith(("<=", ">=")):
						operator = val[:2]
						val = val[2:]
					elif val.startswith(("<", ">", "=")):
						operator = val[0]
						val = val[1:]
				param = f"p{len(params) + 1}"
				cond.append(f"`{col.table}`.`{col.column}` {operator} :{param}")
				params[param] = val

			conditions.append(" OR ".join(cond))

		if allowed_client_ids is not None:
			for col in columns.values():
				if col.client_id_column:
					param = f"p{len(params) + 1}"
					conditions.append(f"`{col.table}`.`{col.column}` IN :{param}")
					params[param] = allowed_client_ids
					break

		if conditions:
			return "WHERE " + " AND ".join([f"({c})" for c in conditions]), params
		return "", {}

	@lru_cache  # noqa: B019 - MySQLConnection instances are long-lived, no memory leak.
	def _get_read_conversions(self, object_type: type[BaseObject]) -> dict[str, Callable]:
		conversions: dict[str, Callable] = {}
		sig = signature(object_type.__init__)
		for name in sig.parameters:
			if name in ("authMethods", "values"):
				conversions[name] = loads
			elif name == "groups":
				conversions[name] = split_values_on_comma
			elif name == "data" and issubclass(object_type, ProductIcon):
				conversions[name] = encode_binary_value
		return conversions

	@lru_cache  # noqa: B019 - MySQLConnection instances are long-lived, no memory leak.
	def _get_write_conversions(self, object_type: type[BaseObject]) -> dict[str, Callable]:
		conversions: dict[str, Callable] = {}
		sig = signature(object_type.__init__)
		for name in sig.parameters:
			if name in ("authMethods", "values"):
				conversions[name] = dumps
			elif name == "groups":
				conversions[name] = join_values_with_comma
			elif name == "data" and issubclass(object_type, ProductIcon):
				conversions[name] = decode_binary_value
		return conversions

	@overload
	def get_ident(
		self,
		data: dict[str, Any],
		ident_attributes: tuple[str, ...] | list[str],
		ident_type: Literal["unicode", "str"],
	) -> str: ...

	@overload
	def get_ident(
		self,
		data: dict[str, Any],
		ident_attributes: tuple[str, ...] | list[str],
		ident_type: Literal["dict", "hash"],
	) -> dict[str, Any]: ...

	@overload
	def get_ident(
		self,
		data: dict[str, Any],
		ident_attributes: tuple[str, ...] | list[str],
		ident_type: Literal["list"],
	) -> list[Any]: ...

	@overload
	def get_ident(
		self,
		data: dict[str, Any],
		ident_attributes: tuple[str, ...] | list[str],
		ident_type: Literal["tuple"],
	) -> tuple[Any, ...]: ...

	def get_ident(
		self,
		data: dict[str, Any],
		ident_attributes: tuple[str, ...] | list[str],
		ident_type: IdentType,
	) -> str | dict[str, Any] | list[Any] | tuple[Any, ...]:
		ident = {a: data[a] for a in ident_attributes}
		if ident_type in ("dict", "hash"):
			return ident
		if ident_type in ("unicode", "str"):
			return ";".join(v or "" for v in ident.values())
		if ident_type == "list":
			return list(ident.values())
		if ident_type == "tuple":
			return tuple(ident.values())
		raise ValueError(f"Invalid ident type {ident_type!r}")

	def _process_aggregates(self, data: dict[str, Any], aggregates: list[str]) -> None:
		for attr in aggregates:
			try:
				data[attr] = data[attr].split(self.record_separator) if data[attr] is not None else []
			except KeyError:
				pass

	def _process_conversions(self, data: dict[str, Any], conversions: dict[str, Callable]) -> None:
		for attr, func in conversions.items():
			try:
				data[attr] = func(data[attr])
			except KeyError:
				pass
			except JSONDecodeError as err:
				logger.warning(err)

	def _row_to_dict(
		self,
		row: Row,
		object_type: type[BaseObject] | None = None,
		ident_type: IdentType | None = None,
		aggregates: list[str] | None = None,
		conversions: dict[str, Callable] | None = None,
	) -> dict[str, Any]:
		data = dict(row)
		try:
			object_type = get_object_type(data["type"]) or object_type
		except KeyError:
			pass

		possible_attributes = get_possible_class_attributes(object_type)

		if aggregates:
			self._process_aggregates(data, aggregates)
		if conversions:
			self._process_conversions(data, conversions)

		res = {attr: val for attr, val in data.items() if attr in possible_attributes}
		if ident_type:
			ident_attributes = get_ident_attributes(object_type)
			res["ident"] = self.get_ident(data=data, ident_attributes=ident_attributes, ident_type=ident_type)

		return res

	def _row_to_object(
		self,
		row: Row,
		object_type: type[BaseObjectT] | None = None,
		aggregates: list[str] | None = None,
		conversions: dict[str, Callable] | None = None,
	) -> BaseObject:
		data = dict(row)

		if aggregates:
			self._process_aggregates(data, aggregates)
		if conversions:
			self._process_conversions(data, conversions)

		return object_type.fromHash(data)  # ty: ignore

	def get_allowed_client_ids(self, ace: list[RPCACE]) -> list[str] | None:
		allowed_client_ids: list[str] | None = None
		for _ace in ace:
			if _ace.type == "self":
				allowed_client_ids = []
				session = contextvar_client_session.get()
				if session and session.host_id:
					allowed_client_ids = [session.host_id]
			else:
				# All client_ids allowed
				allowed_client_ids = None
				break
		return allowed_client_ids

	@staticmethod
	def _check_attribute_permissions(attr: str, ace: list[RPCACE]) -> None:
		allowed_attributes: set[str] = set()
		denied_attributes: set[str] = set()
		for _ace in ace:
			allowed_attributes.update(_ace.allowed_attributes or [])
			denied_attributes.update(_ace.denied_attributes or [])

		if (allowed_attributes and attr not in allowed_attributes) or (denied_attributes and attr in denied_attributes):
			raise OpsiServicePermissionError(f"No permission for attribute {attr}")

	def _get_order_by(self, columns: dict[str, ColumnInfo], ace: list[RPCACE], order_by: OrderBy | None) -> str:
		if not order_by:
			return ""

		order = []
		for attr, direction in order_by.items():
			if attr not in columns:
				raise ValueError(f"Invalid order by attribute {attr!r} used, possible attributes are: {', '.join(columns)}")

			self._check_attribute_permissions(attr, ace)
			if not isinstance(direction, str):
				raise ValueError(f"Invalid order direction {direction!r} for attribute {attr!r}")  # noqa: TRY004
			direction = direction.lower()
			if direction not in ("asc", "desc"):
				raise ValueError(f"Invalid order direction {direction!r} for attribute {attr!r}")

			col = columns[attr]
			order.append(f"`{col.table}`.`{col.column}` {direction.upper()}")

		return "ORDER BY " + ", ".join(order)

	@overload
	def get_objects(
		self,
		table: str,
		object_type: type[BaseObjectT],
		return_type: Literal["object"] = "object",
		aggregates: dict[str, str] | None = None,
		ace: list[RPCACE] | None = None,
		ident_type: IdentType = "str",
		attributes: list[str] | tuple[str, ...] | None = None,
		filter: dict[str, Any] | None = None,
		order_by: OrderBy | None = None,
		limit: int | None = None,
	) -> list[BaseObjectT] | list:  # list for empty list
		...

	@overload
	def get_objects(
		self,
		table: str,
		object_type: type[BaseObjectT],
		return_type: Literal["dict", "ident"],
		aggregates: dict[str, str] | None = None,
		ace: list[RPCACE] | None = None,
		ident_type: IdentType = "str",
		attributes: list[str] | tuple[str, ...] | None = None,
		filter: dict[str, Any] | None = None,
		order_by: OrderBy | None = None,
		limit: int | None = None,
	) -> list[dict] | list:  # list for empty list
		...

	def get_objects(
		self,
		table: str,
		object_type: type[BaseObjectT],
		return_type: Literal["object", "dict", "ident"] = "object",
		aggregates: dict[str, str] | None = None,
		ace: list[RPCACE] | None = None,
		ident_type: IdentType = "str",
		attributes: list[str] | tuple[str, ...] | None = None,
		filter: dict[str, Any] | None = None,
		order_by: OrderBy | None = None,
		limit: int | None = None,
	) -> list[dict] | list[BaseObjectT] | list:  # list for empty list
		if not self.connected:
			raise RuntimeError("Not connected to MySQL server")
		if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 0):
			raise ValueError(f"Invalid limit {limit!r}")
		ace = ace or []
		aggregates = aggregates or {}
		if not table.lstrip().upper().startswith("FROM"):
			if " " not in table:
				table = f"`{table}`"
			table = f"FROM {table}"
		tables = re.findall(r"(?:FROM|JOIN)\s+`?([a-zA-Z_]+)`?", table)

		ident_attributes: tuple[str, ...] = ()
		if return_type == "ident" or attributes or aggregates:
			ident_attributes = get_ident_attributes(object_type)

		if return_type == "ident":
			attributes = ident_attributes
		elif attributes:
			attributes = list(attributes)
			for attr in ident_attributes:
				if attr not in attributes:
					attributes.append(attr)

		columns = self.get_columns(tables=tables, ace=ace, attributes=attributes)
		aggs = [f"{agg} AS `{name}`" for name, agg in aggregates.items()] if aggregates else ""
		query = (
			"SELECT "
			f"{', '.join(aggs) + ', ' if aggs else ''}"
			f"""{", ".join([f"{c.select} AS `{a}`" for a, c in columns.items() if c.select])}"""
			f" {table}"
		)
		where, params = self.get_where(columns=columns, ace=ace, filter=filter)
		group_by = ""
		if aggregates:
			# Use first table for performance!
			group_by = "GROUP BY " + ", ".join(
				[f"`{tables[0]}`.`{col.column}`" for attr, col in columns.items() if attr in ident_attributes]
			)
		order = self._get_order_by(columns=columns, ace=ace, order_by=order_by)
		limit_query = ""
		if limit is not None:
			params["limit"] = limit
			limit_query = "LIMIT :limit"

		with self.session() as session:
			query = f"{query} {where} {group_by} {order} {limit_query}"
			result = session.execute(query, params=params).fetchall()

			with server_timing("database_result_processing", accumulate=True):
				if not result:
					return []

				l_aggregates = list(aggregates)
				if return_type == "ident":
					return [
						self.get_ident(
							data=dict(row),
							ident_attributes=ident_attributes,
							ident_type=ident_type,
						)
						for row in result
					]

				conversions = self._get_read_conversions(object_type)
				if return_type == "dict":
					return [
						self._row_to_object(
							row=row,
							object_type=object_type,
							aggregates=l_aggregates,
							conversions=conversions,
						).to_hash()
						for row in result
					]
				return [
					self._row_to_object(
						row=row,
						object_type=object_type,
						aggregates=l_aggregates,
						conversions=conversions,
					)
					for row in result
				]

	def get_idents(
		self,
		table: str,
		object_type: type[BaseObject],
		ace: list[RPCACE],
		ident_type: IdentType = "str",
		filter: dict[str, Any] | None = None,
	) -> list[dict]:
		ident_attributes = get_ident_attributes(object_type)
		if not ident_attributes:
			raise ValueError(f"Failed to get ident attributes for {object_type}")
		return self.get_objects(
			table=table,
			ace=ace,
			object_type=object_type,
			ident_type=ident_type or "str",
			return_type="ident",
			attributes=ident_attributes,
			filter=filter,
		)

	def insert_query(
		self,
		table: str,
		obj: BaseObject | dict[str, Any],
		ace: list[RPCACE],
		create: bool = True,
		set_null: bool = True,
		additional_data: dict[str, Any] | None = None,
		related_write_attributes: tuple[str, ...] = (),
	) -> tuple[str, dict[str, Any]]:
		"""Build an authorized object write and check attributes written by the caller in related tables."""
		if not isinstance(obj, BaseObject):
			obj = OBJECT_CLASSES[obj["type"]].fromHash(obj)
		assert isinstance(obj, BaseObject)
		if set_null:
			obj.setDefaults()
		data = obj.to_hash()
		columns = self.get_columns([table], ace=[])
		client_id_attr = next((attr for attr, column in columns.items() if column.client_id_column), None)
		client_session = contextvar_client_session.get()
		owns_row = bool(client_id_attr and client_session and client_session.host_id and data.get(client_id_attr) == client_session.host_id)
		write_ace = [entry for entry in ace if entry.type != "self" or owns_row]
		if ace and not write_ace:
			raise OpsiServicePermissionError("No permission to write this object")

		def entry_allows_attribute(entry: RPCACE, attr: str) -> bool:
			"""Check attribute restrictions on a single applicable ACE."""
			return (not entry.allowed_attributes or attr in entry.allowed_attributes) and attr not in entry.denied_attributes

		def can_write(attr: str) -> bool:
			"""Check whether an applicable ACE grants write access to the attribute."""
			return not ace or any(entry_allows_attribute(entry, attr) for entry in write_ace)

		if table == "HOST" and any(entry.type == "self" for entry in write_ace):
			# Only a grant independent of self may authorize an upsert that assigns the host type.
			create = create and any(entry.type != "self" and entry_allows_attribute(entry, "type") for entry in write_ace)

		for attr in related_write_attributes:
			if not can_write(attr):
				raise OpsiServicePermissionError(f"No permission for attribute {attr}")

		ident_attrs = []
		if not create:
			ident_attrs = list(obj.getIdent("dict"))
			if client_id_attr and any(entry.type == "self" for entry in write_ace) and client_id_attr not in ident_attrs:
				ident_attrs.append(client_id_attr)
		conversions = self._get_write_conversions(type(obj))

		cols = []
		vals = []
		where = []
		updates = []
		ident_columns = []
		for attr, column in columns.items():
			if attr not in data:
				continue

			if attr in ident_attrs:
				where.append(f"`{column.column}` = :{attr}")
				ident_columns.append(f"`{column.column}`")

			if attr == "type":
				if data[attr] in (
					"Host",
					"Config",
					"Product",
					"Group",
					"ProductProperty",
				):
					# Abstract class
					continue
				if not create and table == "HOST":
					continue

			if attr in ("systemUUID", "ipAddress", "hardwareAddress", *CACHE_ATTRIBUTES) and data.get(attr) == "":
				data[attr] = None
			elif not set_null and data.get(attr) is None:
				continue

			if not can_write(attr):
				if attr in ident_attrs:
					continue
				raise OpsiServicePermissionError(f"No permission for attribute {attr}")

			try:
				data[attr] = conversions[attr](data[attr])
			except KeyError:
				pass

			cols.append(f"`{column.column}`")
			vals.append(f":{attr}")
			updates.append(f"`{column.column}` = :{attr}")

		if additional_data:
			for col, val in additional_data.items():
				attr = self._column_to_attribute.get(table, {}).get(col, col)
				if col not in self.tables[table] or attr in data or col in data or columns[attr].client_id_column:
					raise ValueError(f"Invalid additional write column {col!r} for {table}")
				cols.append(f"`{col}`")
				vals.append(f":{col}")
				updates.append(f"`{col}` = :{col}")
				where.append(f"`{col}` = :{col}")
				data[col] = val

		if not updates and related_write_attributes and ident_columns:
			# Let the caller detect an existing parent row without changing its identifier.
			updates.append(f"{ident_columns[0]} = {ident_columns[0]}")

		if not updates:
			return "", {}

		if create:
			query = f"INSERT INTO `{table}` ({','.join(cols)}) VALUES ({','.join(vals)}) ON DUPLICATE KEY UPDATE {','.join(updates)}"
		else:
			if not where:
				raise RuntimeError("No where")
			query = f"UPDATE `{table}` SET {','.join(updates)} WHERE {' AND '.join(where)}"
		return query, data

	def insert_object(
		self,
		table: str,
		obj: BaseObject | dict[str, Any],
		ace: list[RPCACE],
		create: bool = True,
		set_null: bool = True,
		additional_data: dict[str, Any] | None = None,
		session: MySQLSession | None = None,
	) -> Any:
		if not self.connected:
			raise RuntimeError("Not connected to MySQL server")
		query, params = self.insert_query(
			table=table,
			obj=obj,
			ace=ace,
			create=create,
			set_null=set_null,
			additional_data=additional_data,
		)
		if query:
			with self.session(session) as session:  # noqa: PLR1704
				result = session.execute(query, params=params)
				return result.lastrowid  # ty: ignore[missing-attribute]
		return None

	def bulk_insert_objects(
		self,
		table: str,
		objs: list[BaseObject | dict[str, Any]],
		session: MySQLSession | None = None,
	) -> Any:
		if not self.connected:
			raise RuntimeError("Not connected to MySQL server")
		obj_type = type(objs[0]) if isinstance(objs[0], BaseObject) else OBJECT_CLASSES[objs[0]["type"]]
		columns = self.get_columns([table], ace=[])
		conversions = self._get_write_conversions(obj_type)

		cols = []
		vals = []
		attrs = []
		for attr, column in columns.items():
			attrs.append(attr)
			cols.append(f"`{column.column}`")
			vals.append(f":{attr}")

		data = []
		for obj in objs:
			if isinstance(obj, BaseObject):
				obj = obj.to_hash()

			dat = {}
			for attr in attrs:
				val = obj.get(attr)
				if val == "" and attr in CACHE_ATTRIBUTES:
					val = None
				if val is not None:
					conv = conversions.get(attr)
					if conv:
						val = conv(val)
				dat[attr] = val
			data.append(dat)

		query = f"INSERT INTO `{table}` ({','.join(cols)}) VALUES ({','.join(vals)})"
		with self.session(session) as session:  # noqa: PLR1704
			session.execute(query, params=data)

	def delete_query(
		self,
		table: str,
		object_type: type[BaseObjectT],
		obj: list[BaseObjectT] | BaseObjectT | list[dict[str, Any]] | dict[str, Any],
		ace: list[RPCACE],
	) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
		ident_attributes = get_ident_attributes(object_type)
		columns = self.get_columns(tables=[table], ace=ace, attributes=ident_attributes)
		if len(columns) < len(ident_attributes):
			raise OpsiServicePermissionError("No permission")
		allowed_client_ids = self.get_allowed_client_ids(ace)

		conditions = []
		params: dict[str, Any] = {}
		idents: list[dict[str, Any]] = []
		for entry in obj if isinstance(obj, (list, tuple, set)) else [obj]:
			cond = []
			ident = {}
			for attr in ident_attributes:
				col = columns[attr]
				val = None
				if isinstance(entry, dict):
					val = entry.get(attr)
				else:
					val = getattr(entry, attr)
				if not val:
					if attr == "type":
						continue
					if val is None:
						# Empty string allowed
						raise ValueError(f"No value for ident attribute {attr!r}")

				if col.client_id_column and allowed_client_ids is not None and val not in allowed_client_ids:
					# No permission
					break

				param = f"p{len(params) + 1}"
				cond.append(f"`{col.column}` = :{param}")
				params[param] = val
				ident[attr] = val
			if cond and ident:
				idents.append(ident)
				conditions.append(f"({' AND '.join(cond)})")

		if not conditions:
			raise OpsiServicePermissionError("No objects to delete")

		return f"DELETE FROM `{table}` WHERE {' OR '.join(conditions)}", params, idents

	def delete_objects(
		self,
		table: str,
		object_type: type[BaseObjectT],
		obj: list[BaseObjectT] | BaseObjectT | list[dict[str, Any]] | dict[str, Any],
		ace: list[RPCACE],
	) -> None:
		if not self.connected:
			raise RuntimeError("Not connected to MySQL server")
		query, params, _idents = self.delete_query(table=table, object_type=object_type, obj=obj, ace=ace)
		with self.session() as session:
			session.execute(query, params=params)
