# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
global config
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import sys
import threading
import warnings
from _colorize import ANSIColors, Argparse, can_colorize
from argparse import OPTIONAL, SUPPRESS, ZERO_OR_MORE, Action, ArgumentTypeError, HelpFormatter
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Self, TextIO, cast
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

import certifi
import configargparse
import DNS
import psutil
from opsi.logging import secret_filter
from opsi.network import ip_address_in_network
from opsi.opsi.service.model.object import AuditLogEventType
from opsi.opsi.service.model.type import to_domain
from opsi.opsi.service.server import OpsiConfig
from opsi.system.certificate_store._linux import get_system_ca_cert_info
from opsi.system.file.lock import LockMethod, lock_file
from opsi.system.network import get_fqdn
from packaging.version import Version

from opsiconfd.metrics.metric import ALL_METRICS
from opsiconfd.utils import (
	is_manager,
	reload_opsiconfd_if_running,
	restart_opsiconfd_if_running,
	running_in_docker,
)

if TYPE_CHECKING:
	from fastapi.templating import Jinja2Templates


DEFAULT_CONFIG_FILE = "/etc/opsi/opsiconfd.conf"
DEFAULT_RUN_AS_USER = "opsiconfd"
RUN_AS_USER_CONFIG_FILE_ARGUMENTS = ("run-as-user", "run_as_user")
CONFIG_FILE_HEADER = """
# This file was automatically migrated from an older opsiconfd version
# For available options see: opsiconfd --help
# config examples:
# log-level-file = 5
# networks = [192.168.0.0/16, 10.0.0.0/8, ::/0, host.example.corp]
# update-ip = true
"""
DEPRECATED = ("verify-ip", "dispatch-config-file", "jsonrpc-time-to-cache", "debug")
CA_KEY_DEFAULT_PASSPHRASE = "Toohoerohpiep8yo"
SERVER_KEY_DEFAULT_PASSPHRASE = "ye3heiwaiLu9pama"
GC_THRESHOLDS = (150_000, 50, 100)
LOG_SIZE_HARD_LIMIT = 10000000
BOOT_DIR = "/tftpboot"
if not os.path.exists(BOOT_DIR) and os.path.exists("/var/lib/tftpboot"):
	BOOT_DIR = "/var/lib/tftpboot"
OPSI_BOOT_DIR = BOOT_DIR + "/opsi"
TMP_DIR = "/var/lib/opsi/tmp"
DEPOT_DIR = "/var/lib/opsi/depot"
PRODUCT_BOOT_DIR = "/var/lib/opsi/boot"
BACKUP_DIR = "/var/lib/opsi/backup"
FILE_TRANSFER_STORAGE_DIR = "/var/lib/opsi/tmp/file-transfer"
LOG_DIR = "/var/log/opsi"
NTFS_IMAGES_DIR = "/var/lib/opsi/ntfs-images"
OPSI_LICENSE_DIR = "/etc/opsi/licenses"
OPSI_MODULES_FILE = "/etc/opsi/modules"
OPSI_PASSWD_FILE = "/etc/opsi/passwd"
OPSICONFD_DIR = "/var/lib/opsiconfd"
OPSICONFD_HOME = "/var/lib/opsiconfd/home"
LETSENCRYPT_DATA_DIR = "/var/lib/opsiconfd/letsencrypt"
PUBLIC_DIR = "/var/lib/opsi/public"
REPOSITORY_DIR = "/var/lib/opsi/repository"
RPC_DEBUG_DIR = "/tmp/opsiconfd-rpc-debug"
DEPRECATED_RPC_CALL_EXPIRE_SECONDS = 30 * 24 * 3600  # 30 days
PROD_DEP_DEBUG_DIR = "/tmp/opsiconfd-prod-dep-debug"
SSH_COMMANDS_CUSTOM_FILE = "/var/lib/opsi/server_commands_custom.conf"
SSH_COMMANDS_DEFAULT_FILE = "/etc/opsi/server_commands_default.conf"
ADDON_DIR = "/usr/lib/opsiconfd/addons"
VAR_ADDON_DIR = "/var/lib/opsiconfd/addons"
WORKBENCH_DIR = "/var/lib/opsi/workbench"
SMB_CONF = "/etc/samba/smb.conf"
SUDOERS_CONF = "/etc/sudoers"
PACKAGE_SCRIPT_TIMEOUT = 600  # Seconds
AUDIT_HARDWARE_CONFIG_FILE = "/etc/opsi/hwaudit/opsihwaudit.conf"
AUDIT_HARDWARE_CONFIG_LOCALES_DIR = "/etc/opsi/hwaudit/locales"
MANAGER_THREAD_POOL_WORKERS = 8
REDIS_LOG_ADAPTER_THREAD_POOL_WORKERS = 4
REDIS_CONECTION_TIMEOUT = 30
GRUB_CFG_TEMPLATE = "/usr/share/opsiconfd/grub.cfg"
DEFAULT_PRODUCT_GRUB_CFG_TEMPLATE = f"{OPSI_BOOT_DIR}/opsi-linux-bootimage/grub.cfg"


SKIP_SETUP_ACTIONS = [
	"backend",
	"dhcpd",
	"file_permissions",
	"files",
	"grafana",
	"groups",
	"kiosk_icons",
	"limits",
	"log_files",
	"metric_downsampling",
	"opsi_ca",
	"redis",
	"samba",
	"saml",
	"server_cert",
	"ssl",
	"sudoers",
	"systemd",
	"users",
]
OPSICONFD_ACTIONS = [
	"start",
	"stop",
	"force-stop",
	"status",
	"restart",
	"reload",
	"setup",
	"log-viewer",
	"health-check",
	"diagnostic-data",
	"backup",
	"backup-info",
	"backup-extract",
	"restore",
	"get-config",
	"set-config",
	"test",
]
OPSICONFD_SUB_COMMANDS = [
	"setup",
	"log-viewer",
	"health-check",
	"diagnostic-data",
	"backup",
	"backup-info",
	"backup-extract",
	"restore",
	"get-config",
	"set-config",
	"test",
]

try:
	FQDN = get_fqdn()
except RuntimeError:
	FQDN = socket.gethostname()

DEFAULT_NODE_NAME = FQDN.split(".", 1)[0]

opsi_config = OpsiConfig()


def configure_warnings() -> None:
	# Disable sqlalchemy 2.0 deprecation warnings
	# Import here because import is slow
	import sqlalchemy.util.deprecations

	sqlalchemy.util.deprecations.SILENCE_UBER_WARNING = True
	warnings.filterwarnings(
		"ignore", category=DeprecationWarning, module="redis.asyncio.connection", message="There is no current event loop"
	)
	warnings.filterwarnings("ignore", category=ResourceWarning, module="asyncio.runners", message="unclosed resource")
	if getattr(sys, "frozen", False):
		# Disable warnings if frozen
		warnings.simplefilter("ignore", ResourceWarning)
		warnings.simplefilter("ignore", DeprecationWarning)


if running_in_docker():
	try:
		ip = socket.gethostbyname(FQDN)
		if ip not in ("127.0.0.1", "::1") and (name := DNS.revlookup(ip).split(".", 1)[0].replace("docker_", "")):
			DEFAULT_NODE_NAME = name
	except DNS.DNSError:
		pass


def mask_secrets(config: dict[str, Any]) -> dict[str, Any]:
	config = config.copy()
	for key in list(config):
		key_normalized = key.lower().replace("-", "_")
		if (
			"passphrase" in key_normalized
			or "password" in key_normalized
			or "private_key" in key_normalized
			or "encryption_key" in key_normalized
		):
			if isinstance(config[key], list):
				config[key] = ["********" for _ in config[key]]
			else:
				config[key] = "********"
		elif "url" in key_normalized and isinstance(config[key], str):
			config[key] = re.sub(r"//.*@", "//********@", str(config[key]))
	return config


def get_server_role() -> str:
	return opsi_config.get("host", "server-role")


def get_configserver_id() -> str:
	server_role = get_server_role()
	if server_role != "configserver":
		raise ValueError(f"Not a configserver (server-role {server_role!r} configured in {opsi_config.config_file!r})")
	return opsi_config.get("host", "id")


def get_depotserver_id() -> str:
	server_role = get_server_role()
	if server_role not in ("depotserver", "configserver"):
		raise ValueError(f"Not a depotsever (no server-role configured in {opsi_config.config_file!r})")
	return opsi_config.get("host", "id")


@lru_cache
def jinja_templates() -> Jinja2Templates:
	from fastapi.templating import Jinja2Templates

	return Jinja2Templates(directory=config.jinja_templates_dir)


def network_address(value: str) -> str:
	try:
		return ipaddress.ip_network(value).compressed
	except ValueError as err:
		raise ArgumentTypeError(f"Invalid network address '{value}: {err}") from err


def network_address_or_domain(value: str) -> str:
	try:
		return ipaddress.ip_network(value).compressed
	except ValueError:
		try:
			return to_domain(value)
		except ValueError:
			pass
	raise ArgumentTypeError(f"Neither a valid network address nor a valid domain name: {value!r}")


def ip_address(value: str) -> str:
	try:
		return ipaddress.ip_address(value).compressed
	except ValueError as err:
		raise ArgumentTypeError(f"Invalid ip address: {value}: {err}") from err


def str2bool(value: str) -> bool:
	if isinstance(value, bool):
		return value
	return str(value).lower() in ("yes", "true", "y", "1")


def str_lower(value: str) -> str:
	return str(value).lower()


AUDIT_LOG_ACTOR_TYPES = ("user", "depot", "client", "agent")


def audit_log_event_actor(value: str) -> str:
	"""Validate an `<event type>:<actor type>` pair."""
	event_type, sep, actor_type = str(value).rpartition(":")
	if not sep or event_type not in (a.value for a in AuditLogEventType if a != AuditLogEventType.UNKNOWN):
		raise ArgumentTypeError(f"Invalid audit log event type in {value!r}, expected <event type>:<actor type>")
	if actor_type not in AUDIT_LOG_ACTOR_TYPES:
		raise ArgumentTypeError(f"Invalid audit log actor type in {value!r} (possible options are: {', '.join(AUDIT_LOG_ACTOR_TYPES)})")
	return value


def str2version(value: str) -> Version:
	return Version(value)


def format_help_without_msg(parser: configargparse.ArgumentParser) -> str:
	return parser.orig_format_help().rsplit("\n\n", 1)[0]  # ty: ignore[missing-attribute]


configargparse.ArgumentParser.orig_format_help = configargparse.ArgumentParser.format_help  # ty: ignore[missing-attribute]
configargparse.ArgumentParser.format_help = format_help_without_msg  # ty: ignore[invalid-assignment]


class OpsiconfdHelpFormatter(HelpFormatter):
	RE_DEFAULT = re.compile(r"\(default: (.*)\)")
	RE_ENV_VAR: re.Pattern = re.compile(r"\[env var: ([^\]]*)\]")
	_theme: Argparse

	def __init__(self, sub_command: str | None = None) -> None:
		super().__init__("opsiconfd", max_help_position=10, width=100)
		self._sub_command = sub_command
		self._color = can_colorize()

	def _split_lines(self, text: str, width: int) -> list[str]:
		# The textwrap module is used only for formatting help.
		# Delay its import for speeding up the common usage of argparse.
		from textwrap import wrap

		t = self._theme
		c = self._color
		text = self.RE_ENV_VAR.sub(f"\n{ANSIColors.BOLD if c else ''}[env var: \\g<1>]{t.reset if c else ''}", text)
		text = self.RE_DEFAULT.sub(f"\n{ANSIColors.BOLD if c else ''}(default: \\g<1>){t.reset if c else ''}", text)
		lines = []

		for line in text.split("\n"):
			lines += wrap(line, width)
		return lines

	def format_help(self) -> str:
		text = HelpFormatter.format_help(self)
		text = text.split("Args that start")[0].rstrip()
		if self._sub_command:
			text += "\n\n"
		else:
			text += (
				"\n"
				"\n"
				"Arguments can also be set in the configuration file and environment variables.\n"
				"Entries in the configuration file overwrite the defaults.\n"
				"Environment variables overwrite entries in the configuration file.\n"
				"Command line parameters overwrite environment variables.\n"
				"Config file and environment var syntax allows: option=value, flag=true, list-option=[a,b,c].\n"
				"\n"
			)

		return text

	def _get_help_string(self, action: Action) -> str:
		text = action.help or ""
		if "%(default)" not in (action.help or "") and action.default is not SUPPRESS:
			defaulting_nargs = (OPTIONAL, ZERO_OR_MORE)
			if action.dest == "config_file":
				text += f" (default: {DEFAULT_CONFIG_FILE})"
			elif action.option_strings or action.nargs in defaulting_nargs:
				text += " (default: %(default)s)"
		return text


class Config:
	_instance: Config | None = None

	def __new__(cls, *args: Any, **kwargs: Any) -> Self:
		if cls._instance is None:
			cls._instance = super().__new__(cls)
		return cast(Self, cls._instance)

	def __init__(self) -> None:
		if getattr(self, "_initialized", False):
			return
		self._initialized = True

		proc_name = os.path.basename(sys.argv[0])
		self._pytest = proc_name == "pytest" or "pytest" in sys.argv or "vscode_pytest" in sys.argv or proc_name == "run_pytest_script.py"
		self._pyinstaller_scan = proc_name == "_child.py"

		self._args: list[str] = []
		self._ex_help = False
		self._parser: configargparse.ArgumentParser | None = None
		self._sub_command = None
		self._config = configargparse.Namespace()
		self._config.config_file = DEFAULT_CONFIG_FILE
		self._config_file_lock = threading.RLock()
		self._file_lock_method: LockMethod = LockMethod.FLOCK
		self.jinja_templates_dir = "."

		self._set_args()

	def __getattr__(self, name: str) -> Any:
		if not name.startswith("_") and self._config:
			return getattr(self._config, name)
		raise AttributeError()

	def __setattr__(self, name: str, value: Any) -> None:
		if not name.startswith("_") and hasattr(self._config, name):
			return setattr(self._config, name, value)
		return super().__setattr__(name, value)

	def _set_args(self, args: list[str] | None = None) -> None:
		self._args = sys.argv[1:] if args is None else args

		action: str | None = None
		try:
			# Pre-parse command line / env to get sub_command and ex-help (may fail)
			self._init_parser()
			assert self._parser

			conf, _unknown = self._parser.parse_known_args(self._args, ignore_help_args=True, config_file_contents="")
			self._config.config_file = conf.config_file
			self._ex_help = conf.ex_help
			if self._ex_help and "--help" not in self._args:
				self._args.append("--help")
			self._sub_command = conf.action if conf.action in OPSICONFD_SUB_COMMANDS else None
			action = conf.action
			if self._sub_command:
				self._args.remove(self._sub_command)
		except BaseException:  # noqa: S110
			pass

		# Prefer flock if supported by filesystem and fallback to lockf
		with self._config_file_lock:  # noqa: SIM117
			with open(self._config.config_file, "r" if os.path.exists(self._config.config_file) else "a+", encoding="utf-8") as file:
				self._file_lock_method = LockMethod.FLOCK
				try:
					with lock_file(file, lock_method=self._file_lock_method):
						pass
				except Exception:
					self._file_lock_method = LockMethod.LOCKF

		self._init_parser()

		current_pid = os.getpid()
		current_proc = psutil.Process(current_pid)
		if action in ("start", "setup") and is_manager(current_proc):
			self._update_config_file()

		self._parse_args()

	def _help(self, help_type: str | tuple[str, ...], help_text: str) -> str:
		help_type = help_type if isinstance(help_type, tuple) else (help_type,)
		if "expert" in help_type:
			return help_text if self._ex_help and self._sub_command is None else SUPPRESS

		if "all" in help_type or not self._sub_command:
			return help_text

		return help_text if self._sub_command in help_type else SUPPRESS

	@staticmethod
	def _add_internal_url_env_defaults(env_vars: dict[str, str]) -> None:
		"""Add internal service URLs from Docker-style environment variables."""
		if not env_vars.get("OPSICONFD_REDIS_INTERNAL_URL") and env_vars.get("REDIS_HOST"):
			protocol = env_vars.get("REDIS_PROTOCOL") or "redis"
			if not env_vars.get("REDIS_PROTOCOL") and env_vars["REDIS_HOST"].startswith("/"):
				protocol = "unix"

			auth = ""
			if env_vars.get("REDIS_PASSWORD"):
				username = quote(env_vars.get("REDIS_USER") or "default", safe="")
				password = quote(env_vars["REDIS_PASSWORD"], safe="")
				auth = f"{username}:{password}@"

			port = ""
			if protocol != "unix":
				port = f":{env_vars.get('REDIS_PORT') or '6379'}"

			properties = ""
			if env_vars.get("REDIS_DATABASE"):
				properties = f"?db={env_vars['REDIS_DATABASE']}"

			env_vars["OPSICONFD_REDIS_INTERNAL_URL"] = f"{protocol}://{auth}{env_vars['REDIS_HOST']}{port}{properties}"

		if not env_vars.get("OPSICONFD_MYSQL_INTERNAL_URL") and env_vars.get("MYSQL_HOST"):
			protocol = env_vars.get("MYSQL_PROTOCOL") or "mysql"

			auth = ""
			if env_vars.get("MYSQL_PASSWORD"):
				username = quote(env_vars.get("MYSQL_USER") or "", safe="")
				password = quote(env_vars["MYSQL_PASSWORD"], safe="")
				auth = f"{username}:{password}@"

			db = ""
			if env_vars.get("MYSQL_DATABASE"):
				db = f"/{env_vars['MYSQL_DATABASE']}"

			properties = {}
			host = env_vars["MYSQL_HOST"]
			port = f":{env_vars.get('MYSQL_PORT') or '3306'}"
			if host.startswith("/"):
				host = "localhost"
				port = ""
				properties["unix_socket"] = [env_vars["MYSQL_HOST"]]

			if env_vars.get("MYSQL_PROPERTIES"):
				properties.update(parse_qs(env_vars["MYSQL_PROPERTIES"].lstrip("?")))
			str_properties = f"?{urlencode(properties, doseq=True)}" if properties else ""

			env_vars["OPSICONFD_MYSQL_INTERNAL_URL"] = f"{protocol}://{auth}{host}{port}{db}{str_properties}"

		if not env_vars.get("OPSICONFD_GRAFANA_INTERNAL_URL") and env_vars.get("GRAFANA_HOST"):
			protocol = env_vars.get("GRAFANA_PROTOCOL") or "http"

			auth = ""
			if env_vars.get("GF_SECURITY_ADMIN_PASSWORD"):
				username = quote(env_vars.get("GF_SECURITY_ADMIN_USER") or "", safe="")
				password = quote(env_vars["GF_SECURITY_ADMIN_PASSWORD"], safe="")
				auth = f"{username}:{password}@"

			env_vars["OPSICONFD_GRAFANA_INTERNAL_URL"] = (
				f"{protocol}://{auth}{env_vars['GRAFANA_HOST']}:{env_vars.get('GRAFANA_PORT') or '3000'}"
			)

	def _parse_args(self, ignore_env: bool = False) -> None:
		if not self._parser:
			raise RuntimeError("Parser not initialized")
		env_vars = {} if ignore_env else dict(os.environ)
		self._add_internal_url_env_defaults(env_vars)
		if self._pytest or self._pyinstaller_scan:
			self._parser.exit_on_error = False
			self._config, _unknown = self._parser.parse_known_args(
				self._args, config_file_contents=self._config_file_contents(), env_vars=env_vars
			)
		else:
			self._parser.exit_on_error = True
			self._config = self._parser.parse_args(self._args, config_file_contents=self._config_file_contents(), env_vars=env_vars)
		self._post_process_config()

	def _post_process_config(self) -> None:
		if self._sub_command:
			self._config.action = self._sub_command

		opsi_config.config_file = os.path.abspath(self._config.opsi_config)

		self.jinja_templates_dir = os.path.join(self.static_dir, "templates")

		if self._config.admin_password:
			secret_filter.add_secrets(self._config.admin_password)

		if not self._config.ssl_ca_key_passphrase:
			# Use None if empty string
			self._config.ssl_ca_key_passphrase = None
		if not self._config.ssl_server_key_passphrase:
			# Use None if empty string
			self._config.ssl_server_key_passphrase = None

		if self._config.ssl_ca_permitted_domains:
			ssl_ca_permitted_domains = {f".{d.lstrip('.')}" for d in self._config.ssl_ca_permitted_domains}
			ssl_ca_permitted_domains.add("localhost")
			self._config.ssl_ca_permitted_domains = sorted(ssl_ca_permitted_domains)
		else:
			self._config.ssl_ca_permitted_domains = []

		secret_filter.add_secrets(self._config.saml_sp_private_key)
		if self._config.ssl_ca_key_passphrase:
			secret_filter.add_secrets(self._config.ssl_ca_key_passphrase)
		if self._config.ssl_server_key_passphrase:
			secret_filter.add_secrets(self._config.ssl_server_key_passphrase)

		try:
			if self._config.password:
				secret_filter.add_secrets(self._config.password)
		except AttributeError:
			pass

		try:
			# Value is True if the option was given without a password (interactive prompt)
			if isinstance(self._config.set_depot_user_password, str) and self._config.set_depot_user_password:
				secret_filter.add_secrets(self._config.set_depot_user_password)
		except AttributeError:
			pass

		scheme = "http"
		if self._config.ssl and self._config.ssl_server_key and self._config.ssl_server_cert:
			scheme = "https"

		os.putenv("SSL_CERT_FILE", self._config.ssl_trusted_certs)

		if self._config.redis_internal_url:
			url = urlparse(self._config.redis_internal_url)
			if url.password:
				secret_filter.add_secrets(url.password)
				secret_filter.add_secrets(unquote(url.password))

		if self._config.mysql_internal_url:
			url = urlparse(self._config.mysql_internal_url)
			if url.password:
				secret_filter.add_secrets(url.password)
				secret_filter.add_secrets(unquote(url.password))

		if not self._config.internal_url:
			self._config.internal_url = f"{scheme}://{FQDN}:{self._config.port}"
		if not self._config.external_url:
			self._config.external_url = f"{scheme}://{FQDN}:{self._config.port}"
		if not self._config.grafana_data_source_url:
			self._config.grafana_data_source_url = f"{scheme}://{FQDN}:{self._config.port}"
		if self._config.grafana_internal_url:
			url = urlparse(self._config.grafana_internal_url)
			if url.password:
				secret_filter.add_secrets(url.password)
				secret_filter.add_secrets(unquote(url.password))
		if not self._config.skip_setup:
			self._config.skip_setup = []
		elif "all" in self._config.skip_setup:
			self._config.skip_setup = SKIP_SETUP_ACTIONS
		elif "ssl" in self._config.skip_setup:
			if "opsi_ca" not in self._config.skip_setup:
				self._config.skip_setup.append("opsi_ca")
			if "server_cert" not in self._config.skip_setup:
				self._config.skip_setup.append("server_cert")
		if not self._config.ssl_server_cert_sans:
			self._config.ssl_server_cert_sans = []

		if self._config.auth_allowed_groups:
			cleaned_groups = []
			for group in self._config.auth_allowed_groups:
				group = group.strip()
				if group.startswith("{") and group.endswith("}"):
					group = opsi_config.get("groups", group.strip("{}"))
				if not group:
					continue
				cleaned_groups.append(group)
			self._config.auth_allowed_groups = cleaned_groups
		else:
			self._config.auth_allowed_groups = []

		if not self._config.saml_role_group_mappings:
			self._config.saml_role_group_mappings = []
		if not self._config.client_cert_auth:
			self._config.client_cert_auth = []
		if not self._config.disabled_features:
			self._config.disabled_features = []
		if "terminal" in self._config.disabled_features:
			self._config.disabled_features.remove("terminal")
			self._config.disabled_features.append("messagebus_terminal")
		if not self._config.debug_options:
			self._config.debug_options = []
		if not self._config.development_options:
			self._config.development_options = []
		if not self._config.profiler:
			self._config.profiler = []

		if not self._config.database_encryption_keys:
			self._config.database_encryption_keys = []
		for encryption_key in self._config.database_encryption_keys:
			secret_filter.add_secrets(encryption_key)
			if "=" in encryption_key:
				secret_filter.add_secrets(encryption_key.split("=", 1)[1].strip())

		for attr in "networks", "admin_networks", "max_sessions_excludes":
			conf = getattr(self._config, attr)
			if conf:
				add = True
				for network in conf:
					try:
						if ip_address_in_network("127.0.0.1", network):
							add = False
					except ValueError:
						# Not a valid network address, assume it is a domain name
						pass
				if add:
					conf.append("127.0.0.1/32")

		jinja_templates.cache_clear()

	def redis_key(self, prefix_type: str | None = None) -> str:
		if not prefix_type:
			return self._config.redis_prefix
		return f"{self._config.redis_prefix}:{prefix_type}"

	def get_parser(self) -> configargparse.ArgumentParser:
		if not self._parser:
			self._init_parser()
		assert isinstance(self._parser, configargparse.ArgumentParser)
		return self._parser

	def reload(self) -> None:
		self._parse_args()

		from opsiconfd.audit_log import audit_log_event_enabled

		audit_log_event_enabled.cache_clear()

	def items(self) -> dict[str, Any]:
		return self._config.__dict__

	def set_items(self, items: dict[str, Any]) -> None:
		self._config.__dict__.update(items)
		self._post_process_config()

	def update_config(
		self, options: dict[str, Any], *, parse_values: bool = False, on_change: Literal["reload", "restart"] | None = None
	) -> None:
		cur_conf = self.items().copy()
		parser = self.get_parser()

		for option, value in options.items():
			if option not in cur_conf:
				raise ValueError(f"Invalid option {option!r}")

		if parse_values:
			# Parse the options to get the correct types
			try:
				conf = parser.parse_args(
					args=[], config_file_contents="\n".join([f"{o.replace('_', '-')} = {v}" for o, v in options.items()])
				)
			except configargparse.ArgumentError as err:
				raise ValueError(str(err)) from err

			for option in list(options):
				options[option] = conf.__dict__[option]

		else:
			actions = {a.dest: a for a in self.get_parser()._actions}
			for option, value in options.items():
				action = actions.get(option)
				if not action:
					raise ValueError(f"Invalid option {option!r}")

				cur_val = cur_conf[option]
				if isinstance(cur_val, list) and not isinstance(value, list):
					value = [value]

				try:
					if isinstance(value, list):
						value = [action.type(v) for v in value]  # ty: ignore[not-callable]
					else:
						value = action.type(value) if action.type else str(value)  # ty: ignore[not-callable]
				except ValueError as err:
					raise ValueError(f"Option {option!r}: {err}") from err
				options[option] = value

		# Set the options and trigger post processing
		self.set_items(options)

		changed = False
		for option in list(options):
			value = getattr(config, option)
			if value != cur_conf[option]:
				changed = True
			# Always set config to ensure that the configuration file is up to date
			self.set_config_in_config_file(option.replace("_", "-"), value)

		if changed:
			if on_change == "reload":
				reload_opsiconfd_if_running()
			elif on_change == "restart":
				restart_opsiconfd_if_running()

	def set_config_file(self, config_file: str) -> None:
		self._config.config_file = config_file
		for idx, arg in enumerate(self._args):
			if arg in ("-c", "--config-file"):
				if len(self._args) > idx + 1:
					self._args[idx + 1] = self._config.config_file
					return
			elif arg.startswith("--config-file="):
				self._args[idx] = f"--config-file={self._config.config_file}"
				return
		self._args = ["--config-file", self._config.config_file] + self._args

	def _parse_config_file(self, file: TextIO) -> dict[str, Any]:
		conf: dict[str, Any] = {}
		file.seek(0)
		data = file.read()
		re_opt = re.compile(r"^\s*([^#;\s][^=]+)\s*=\s*(\S.*)\s*$")
		for line in data.split("\n"):
			match = re_opt.match(line)
			if match:
				conf[match.group(1).strip().lower()] = match.group(2).strip()
		return conf

	def _generate_config_file(self, file: TextIO, conf: dict[str, Any]) -> str:
		def _to_str(val: Any) -> str:
			if isinstance(val, bool):
				return str(val).lower()
			if isinstance(val, list):
				return "[" + ", ".join(str(v) for v in val) + "]"
			return str(val)

		conf = conf.copy()
		file.seek(0)
		data = file.read()
		re_opt = re.compile(r"^(\s*)([^#;\s][^=]+)\s*=\s*(\S.*)\s*$")
		new_lines = []
		for line in data.split("\n"):
			match = re_opt.match(line)
			if match:
				indent = match.group(1)
				arg = match.group(2).strip().lower()
				val = match.group(3).strip()
				if arg in conf:
					new_val = conf.pop(arg)
					if val != new_val:
						# Update argument value in file
						line = f"{indent}{arg} = {_to_str(new_val)}"
				else:
					# Remove argument from file
					continue
			new_lines.append(line)

		if conf:
			# Add new arguments
			if new_lines and not new_lines[-1]:
				new_lines.pop()
			new_lines.extend(f"{arg} = {_to_str(val)}" for arg, val in conf.items())
			new_lines.append("")

		data = "\n".join(new_lines)
		file.seek(0)
		file.truncate()
		file.write(data)
		return data

	def _remove_default_run_as_user_config_file_entry(self, conf: dict[str, Any]) -> None:
		for arg in RUN_AS_USER_CONFIG_FILE_ARGUMENTS:
			if arg not in conf:
				continue

			value = str(conf[arg]).strip()
			if value == DEFAULT_RUN_AS_USER:
				conf.pop(arg)
				continue

			raise ValueError(
				f"Configuration option {arg!r} is not allowed in configuration file {self._config.config_file!r} "
				f"with value {value!r}. Configure it as command line parameter '--run-as-user {value}' "
				"or environment variable OPSICONFD_RUN_AS_USER instead."
			)

	def _config_file_contents(self) -> str:
		with self._config_file_lock:  # noqa: SIM117
			with open(self._config.config_file, "r" if os.path.exists(self._config.config_file) else "a+", encoding="utf-8") as file:
				with lock_file(file, lock_method=self._file_lock_method):
					conf = self._parse_config_file(file)
					self._remove_default_run_as_user_config_file_entry(conf)
					masked_config_file_arguments: tuple[str, ...] = ()
					if self._sub_command:
						masked_config_file_arguments = ("log-level-stderr", "log-level-file", "log-level")
					return "\n".join([f"{arg} = {val}" for arg, val in conf.items() if arg not in masked_config_file_arguments])

	def set_config_in_config_file(self, arg: str, value: Any) -> str:
		with self._config_file_lock:
			with open(self._config.config_file, "a+", encoding="utf-8") as file:  # noqa: SIM117
				with lock_file(file, lock_method=self._file_lock_method, exclusive=True):
					conf = self._parse_config_file(file)
					conf[arg] = value
					self._remove_default_run_as_user_config_file_entry(conf)
					result = self._generate_config_file(file, conf)

			return result

	def _update_config_file(self) -> str:
		with self._config_file_lock:
			with open(self._config.config_file, "a+", encoding="utf-8") as file:  # noqa: SIM117
				with lock_file(file, lock_method=self._file_lock_method, exclusive=True):
					conf = self._parse_config_file(file)
					self._remove_default_run_as_user_config_file_entry(conf)
					for deprecated in DEPRECATED:
						conf.pop(deprecated, None)
					result = self._generate_config_file(file, conf)
			return result

	def _init_parser(self) -> None:
		self._parser = configargparse.ArgumentParser(formatter_class=lambda prog: OpsiconfdHelpFormatter(self._sub_command))
		assert isinstance(self._parser, configargparse.ArgumentParser)

		self._parser.add_argument(
			"-c",
			"--config-file",
			env_var="OPSICONFD_CONFIG_FILE",
			required=False,
			is_config_file=True,
			default=DEFAULT_CONFIG_FILE,
			help=self._help("opsiconfd", "Path to config file."),
		)
		self._parser.add_argument("--version", action="store_true", help=self._help("opsiconfd", "Show version info and exit."))
		self._parser.add_argument("--python-info", action="store_true", help=self._help("opsiconfd", "Show python info and exit."))
		self._parser.add_argument("--setup", action="store_true", help=self._help("opsiconfd", "Run full setup tasks on start."))
		self._parser.add_argument(
			"--run-as-user",
			env_var="OPSICONFD_RUN_AS_USER",
			default=DEFAULT_RUN_AS_USER,
			metavar="USER",
			help=self._help("opsiconfd", "Run service as USER."),
		)
		self._parser.add_argument(
			"--workers",
			env_var="OPSICONFD_WORKERS",
			type=int,
			default=1,
			help=self._help("opsiconfd", "Number of workers to fork."),
		)
		self._parser.add_argument(
			"--worker-stop-timeout",
			env_var="OPSICONFD_WORKER_STOP_TIMEOUT",
			type=int,
			default=15,
			help=self._help(
				"opsiconfd",
				"A worker terminates only when all open client connections have been closed."
				"How log, in seconds, to wait for a worker to stop."
				"After the timeout expires the worker will be forced to stop.",
			),
		)
		self._parser.add_argument(
			"--backend-config-dir",
			env_var="OPSICONFD_BACKEND_CONFIG_DIR",
			default="/etc/opsi/backends",
			help=self._help("opsiconfd", "Location of the backend config dir."),
		)
		self._parser.add_argument(
			"--dispatch-config-file",
			env_var="OPSICONFD_DISPATCH_CONFIG_FILE",
			default="/etc/opsi/backendManager/dispatch.conf",
			help=self._help("opsiconfd", "Location of the backend dispatcher config file."),
		)
		self._parser.add_argument(
			"--extension-config-dir",
			env_var="OPSICONFD_EXTENSION_CONFIG_DIR",
			default="/etc/opsi/backendManager/extend.d",
			help=self._help("opsiconfd", "Location of the backend extension config dir."),
		)
		self._parser.add_argument(
			"--acl-file",
			env_var="OPSICONFD_ACL_FILE",
			default="/etc/opsi/backendManager/acl.conf",
			help=self._help("opsiconfd", "Location of the acl file."),
		)
		self._parser.add_argument(
			"--opsi-config",
			env_var="OPSICONFD_OPSI_CONFIG",
			default="/etc/opsi/opsi.conf",
			help=self._help("expert", "Location of the opsi.conf."),
		)
		self._parser.add_argument(
			"--static-dir",
			env_var="OPSICONFD_STATIC_DIR",
			default="/usr/share/opsiconfd/static",
			help=self._help("opsiconfd", "Location of the static files."),
		)
		self._parser.add_argument(
			"--networks",
			nargs="*",
			env_var="OPSICONFD_NETWORKS",
			default=[],
			type=network_address_or_domain,
			help=self._help("opsiconfd", "A list of network addresses or domain names from which connections are allowed."),
		)
		self._parser.add_argument(
			"--admin-networks",
			nargs="*",
			env_var="OPSICONFD_ADMIN_NETWORKS",
			default=[],
			type=network_address_or_domain,
			help=self._help("opsiconfd", "A list of network addresses or domain names from which administrative connections are allowed."),
		)
		self._parser.add_argument(
			"--trusted-proxies",
			nargs="*",
			env_var="OPSICONFD_TRUSTED_PROXIES",
			default=["127.0.0.1/32", "::1/128"],
			type=network_address,
			help=self._help("opsiconfd", "A list of trusted reverse proxy addresses."),
		)
		self._parser.add_argument(
			"--log-mode",
			env_var="OPSICONFD_LOG_MODE",
			default="redis",
			choices=("redis", "local"),
			help=self._help("opsiconfd", "Set the logging mode. 'redis': use centralized redis logging, 'local': local logging."),
		)
		self._parser.add_argument(
			"--log-level",
			env_var="OPSICONFD_LOG_LEVEL",
			type=int,
			default=0 if self._sub_command in ("health-check", "test") else 4,
			choices=range(10),
			help=self._help(
				"opsiconfd",
				"Set the general log level. "
				"0: nothing, 1: essential, 2: critical, 3: errors, 4: warnings, 5: notices, "
				"6: infos, 7: debug messages, 8: trace messages, 9: secrets",
			),
		)
		self._parser.add_argument(
			"--log-levels",
			env_var="OPSICONFD_LOG_LEVELS",
			type=str,
			default="",
			help=self._help(
				"expert",
				"Set the log levels of individual loggers.\n"
				"<logger-regex>:<level>[,<logger-regex-2>:<level-2>]\n"
				"Available opsiconfd related logger are:\n"
				"opsiconfd, opsiconfd.general, opsiconfd.session, opsiconfd.headers, opsiconfd.host_control, "
				"opsiconfd.reverse_proxy, opsiconfd.messagebus, opsiconfd.metrics, opsiconfd.saml\n"
				r'Example: --log-levels="opsi.*:4,opsiconfd\.headers:8"',
			),
		)
		self._parser.add_argument(
			"--log-file",
			env_var="OPSICONFD_LOG_FILE",
			default=f"{LOG_DIR}/opsiconfd/%m.log",
			help=self._help(
				"opsiconfd",
				"The macro %%m can be used to create use a separate log file for each client. %%m will be replaced by <client-ip>",
			),
		)
		self._parser.add_argument(
			"--symlink-logs",
			env_var="OPSICONFD_SYMLINK_LOGS",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help(
				"opsiconfd",
				"If separate log files are used and this option is enabled "
				"opsiconfd will create a symlink in the log dir which points "
				"to the clients log file. The name of the symlink will be the same "
				"as the log files but %%m will be replaced by <client-fqdn>.",
			),
		)
		self._parser.add_argument(
			"--max-log-size",
			env_var="OPSICONFD_MAX_LOG_SIZE",
			type=float,
			default=5.0,
			help=self._help(
				"opsiconfd",
				"Limit the size of logfiles to SIZE megabytes. "
				"Setting this to 0 will disable any limiting. "
				"If you set this to 0 we recommend using a proper logrotate configuration "
				"so that your disk does not get filled by the logs.",
			),
		)
		self._parser.add_argument(
			"--keep-rotated-logs",
			env_var="OPSICONFD_KEEP_ROTATED_LOGS",
			type=int,
			default=1,
			help=self._help("opsiconfd", "Number of rotated log files to keep."),
		)
		self._parser.add_argument(
			"--log-level-file",
			env_var="OPSICONFD_LOG_LEVEL_FILE",
			type=int,
			default=0 if self._sub_command else 4,
			choices=range(10),
			help=self._help(
				"opsiconfd",
				"Set the log level for logfiles. "
				"0: nothing, 1: essential, 2: critical, 3: errors, 4: warnings, 5: notices, "
				"6: infos, 7: debug messages, 8: trace messages, 9: secrets",
			),
		)
		self._parser.add_argument(
			"--log-format-file",
			env_var="OPSICONFD_LOG_FORMAT_FILE",
			default="[%(opsilevel)d] [%(asctime)s.%(msecs)03d] [%(contextstring)-15s] %(message)s   (%(filename)s:%(lineno)d)",
			help=self._help("opsiconfd", "Set the log format for logfiles."),
		)
		self._parser.add_argument(
			"-l",
			"--log-level-stderr",
			env_var="OPSICONFD_LOG_LEVEL_STDERR",
			type=int,
			default=0 if self._sub_command in ("health-check", "test") else 4,
			choices=range(10),
			help=self._help(
				"all",
				"Set the log level for stderr. "
				"0: nothing, 1: essential, 2: critical, 3: errors, 4: warnings, 5: notices "
				"6: infos, 7: debug messages, 8: trace messages, 9: secrets",
			),
		)
		self._parser.add_argument(
			"--log-format-stderr",
			env_var="OPSICONFD_LOG_FORMAT_STDERR",
			default=(
				"%(log_color)s[%(opsilevel)d] [%(asctime)s.%(msecs)03d]%(reset)s "
				"[%(contextstring)-15s] %(message)s   (%(filename)s:%(lineno)d)"
			),
			help=self._help("opsiconfd", "Set the log format for stder."),
		)
		self._parser.add_argument(
			"--log-max-msg-len",
			env_var="OPSICONFD_LOG_MAX_MSG_LEN",
			type=int,
			default=5000,
			help=self._help("expert", "Set maximum log message length."),
		)
		self._parser.add_argument(
			"--log-filter",
			env_var="OPSICONFD_LOG_FILTER",
			help=self._help(
				("opsiconfd", "log-viewer"),
				"Filter log records contexts (<ctx-name-1>=<val1>[,val2][;ctx-name-2=val3]).\n"
				'Example: --log-filter="client_address=192.168.20.101"',
			),
		)
		self._parser.add_argument(
			"--internal-url", env_var="OPSICONFD_INTERNAL_URL", help=self._help("opsiconfd", "The internal base url.")
		)
		self._parser.add_argument(
			"--external-url", env_var="OPSICONFD_EXTERNAL_URL", help=self._help("opsiconfd", "The external base url.")
		)
		self._parser.add_argument(
			"--interface",
			type=ip_address,
			env_var="OPSICONFD_INTERFACE",
			default="0.0.0.0",
			help=self._help(
				"opsiconfd",
				"The network interface to bind to (ip address of an network interface). "
				"Use 0.0.0.0 to listen on all ipv4 interfaces. "
				"Use :: to listen on all ipv6 (and ipv4) interfaces.",
			),
		)
		self._parser.add_argument(
			"--port",
			env_var="OPSICONFD_PORT",
			type=int,
			default=4447,
			help=self._help("opsiconfd", "The port where opsiconfd will listen for https requests."),
		)
		self._parser.add_argument(
			"--database-encryption-keys",
			env_var="OPSICONFD_DATABASE_ENCRYPTION_KEYS",
			nargs="*",
			default=["0=7be4a050e419cafe9945dcfa15856503c43f3622e521ad7288133cf556458d3a"],
			help=self._help(
				"opsiconfd",
				"The encryption keys used to secure sensitive data in the database (<key-id> = <hex-key>). "
				"Key IDs may only include lowercase letters, numbers, hyphens, and underscores, and cannot exceed 16 characters in length. "
				"Keys will be ordered in descending order by their ID. "
				"The first key in the list will be used for encrypting new data, while all keys will be available for decrypting existing data.",
			),
		)

		ca_cert_path = get_system_ca_cert_info().ca_cert_path
		if not ca_cert_path.exists():
			ca_cert_path = Path(certifi.where())
		self._parser.add_argument(
			"--ssl-trusted-certs",
			env_var="OPSICONFD_SSL_TRUSTED_CERTS",
			default=str(ca_cert_path),
			help=self._help("opsiconfd", "Path to the database of trusted certificates"),
		)
		self._parser.add_argument(
			"--ssl-verify-x509-strict",
			env_var="OPSICONFD_SSL_VERIFY_X509_STRICT",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help(
				"opsiconfd",
				"Use strict X.509 validation for outgoing HTTPS requests made through the shared requests session. "
				"Disable for compatibility with legacy CA certificates. Certificate trust and hostname verification remain enabled.",
			),
		)
		# Cipher Strings from https://www.openssl.org/docs/man1.1.1/man1/ciphers.html
		# iPXE 1.20.1 supports these TLS v1.2 cipher suites:
		# AES128-SHA256 (TLS_RSA_WITH_AES_128_CBC_SHA256, 0x003c)
		# AES256-SHA256 (TLS_RSA_WITH_AES_256_CBC_SHA256, 0x003d)
		self._parser.add_argument(
			"--ssl-ciphers",
			env_var="OPSICONFD_SSL_CIPHERS",
			default="TLSv1.2",
			help=self._help(
				"opsiconfd",
				"TLS cipher suites to enable (OpenSSL cipher list format https://www.openssl.org/docs/man1.1.1/man1/ciphers.html).",
			),
		)
		self._parser.add_argument(
			"--ssl-ca-subject-cn",
			env_var="OPSICONFD_SSL_CA_SUBJECT_CN",
			# Do not change to OPSI CA to keep backward compatibility
			default="opsi CA",
			help=self._help("opsiconfd", "The common name to use in the OPSI CA subject."),
		)
		self._parser.add_argument(
			"--ssl-ca-key",
			env_var="OPSICONFD_SSL_CA_KEY",
			default="/etc/opsi/ssl/opsi-ca-key.pem",
			help=self._help("expert", "The location of the OPSI ssl ca key."),
		)
		self._parser.add_argument(
			"--ssl-ca-key-passphrase",
			env_var="OPSICONFD_SSL_CA_KEY_PASSPHRASE",
			default=CA_KEY_DEFAULT_PASSPHRASE,
			help=self._help("opsiconfd", "Passphrase to use to encrypt CA key."),
		)
		self._parser.add_argument(
			"--ssl-ca-cert",
			env_var="OPSICONFD_SSL_CA_CERT",
			default="/etc/opsi/ssl/opsi-ca-cert.pem",
			help=self._help("expert", "The location of the OPSI ssl ca certificate."),
		)
		self._parser.add_argument(
			"--ssl-ca-cert-valid-days",
			env_var="OPSICONFD_SSL_CA_CERT_VALID_DAYS",
			type=int,
			default=730,
			help=self._help("expert", "The period of validity of the OPSI ssl ca certificate in days."),
		)
		self._parser.add_argument(
			"--ssl-ca-cert-renew-days",
			env_var="OPSICONFD_SSL_CA_CERT_RENEW_DAYS",
			type=int,
			default=700,
			help=self._help("expert", "The CA will be renewed if the validity falls below the specified number of days."),
		)
		self._parser.add_argument(
			"--ssl-ca-permitted-domains",
			env_var="OPSICONFD_SSL_CA_PERMITTED_DOMAINS",
			nargs="*",
			default=[],
			help=self._help("opsiconfd", "The CA will be limited to these domains (X.509 Name Constraints)."),
		)
		self._parser.add_argument(
			"--ssl-server-cert-type",
			env_var="OPSICONFD_SSL_SERVER_CERT_TYPE",
			choices=("opsi-ca", "letsencrypt", "custom-ca"),
			default="opsi-ca",
			help=self._help(
				"expert",
				"The type of the server certificate.\n"
				"opsi-ca: Automatically managed and signed by the OPSI CA\n"
				"letsencrypt: Automatically managed Let's Encrypt certificate\n"
				"custom-ca: Use custom certificates.",
			),
		)
		self._parser.add_argument(
			"--letsencrypt-directory-url",
			env_var="OPSICONFD_LETSENCRYPT_DIRECTORY_URL",
			default="https://acme-v02.api.letsencrypt.org/directory",
			help=self._help("expert", "The URL of the Let's Encrypt directory."),
		)
		self._parser.add_argument(
			"--letsencrypt-contact-email",
			env_var="OPSICONFD_LETSENCRYPT_CONTACT_EMAIL",
			default="",
			help=self._help("expert", "The contact e-mail for the Let's Encrypt account."),
		)
		self._parser.add_argument(
			"--ssl",
			env_var="OPSICONFD_SSL",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help(
				"expert",
				"If enabled, SSL will be used.",
			),
		)
		self._parser.add_argument(
			"--ssl-server-key",
			env_var="OPSICONFD_SSL_SERVER_KEY",
			default="/etc/opsi/ssl/opsiconfd-key.pem",
			help=self._help("expert", "The location of the ssl server key."),
		)
		self._parser.add_argument(
			"--ssl-server-key-passphrase",
			env_var="OPSICONFD_SSL_SERVER_KEY_PASSPHRASE",
			default=SERVER_KEY_DEFAULT_PASSPHRASE,
			help=self._help("opsiconfd", "Passphrase to use to encrypt server key."),
		)
		self._parser.add_argument(
			"--ssl-server-cert",
			env_var="OPSICONFD_SSL_SERVER_CERT",
			default="/etc/opsi/ssl/opsiconfd-cert.pem",
			help=self._help("expert", "The location of the ssl server certificate."),
		)
		self._parser.add_argument(
			"--ssl-server-cert-valid-days",
			env_var="OPSICONFD_SSL_SERVER_CERT_VALID_DAYS",
			type=int,
			default=90,
			help=self._help("expert", "The period of validity of the server certificate in days."),
		)
		self._parser.add_argument(
			"--ssl-server-cert-renew-days",
			env_var="OPSICONFD_SSL_SERVER_CERT_RENEW_DAYS",
			type=int,
			default=30,
			help=self._help(
				"expert",
				"The server certificate will be renewed if the validity falls below the specified number of days.",
			),
		)
		self._parser.add_argument(
			"--ssl-server-cert-sans",
			nargs="*",
			env_var="OPSICONFD_SSL_SERVER_CERT_SANS",
			default=[],
			help=self._help("opsiconfd", "Subject alternative names for the OPSI server certificate."),
		)
		self._parser.add_argument(
			"--ssl-client-cert-valid-days",
			env_var="OPSICONFD_SSL_CLIENT_CERT_VALID_DAYS",
			type=int,
			default=360,
			help=self._help("expert", "The period of validity of a client certificate in days."),
		)
		self._parser.add_argument(
			"--ssl-server-cert-check-interval",
			env_var="OPSICONFD_SSL_SERVER_CERT_CHECK_INTERVAL",
			type=int,
			default=86400,
			help=self._help(
				"expert",
				"The interval in seconds at which the server certificate is checked for validity.",
			),
		)
		self._parser.add_argument(
			"--update-ip",
			env_var="OPSICONFD_UPDATE_IP",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help(
				"opsiconfd",
				"If enabled, a client's ip address will be updated in the OPSI database, "
				"when the client connects to the service and authentication is successful.",
			),
		)
		self._parser.add_argument(
			"--session-lifetime",
			env_var="OPSICONFD_SESSION_LIFETIME",
			type=int,
			default=120,
			help=self._help("opsiconfd", "The interval in seconds after an inactive session expires."),
		)
		self._parser.add_argument(
			"--max-auth-failures",
			env_var="OPSICONFD_MAX_AUTH_FAILURES",
			type=int,
			default=10,
			help=self._help("opsiconfd", "The maximum number of authentication failures before a client ip is blocked."),
		)
		self._parser.add_argument(
			"--auth-failures-interval",
			env_var="OPSICONFD_AUTH_FAILURES_INTERVAL",
			type=int,
			default=120,
			help=self._help("opsiconfd", "The time window in seconds in which max auth failures are counted."),
		)
		self._parser.add_argument(
			"--auth-allowed-groups",
			env_var="OPSICONFD_AUTH_ALLOWED_GROUPS",
			type=str_lower,
			nargs="*",
			default=["{admingroup}", "{readonly}"],
			help=self._help(
				"opsiconfd",
				"A list of groups which are allowed to connect.\n"
				"If the list is empty, all groups are allowed to connect.\n"
				"Placeholders in the form of {groupname} can be used to refer to groups from /etc/opsi/opsi.conf.",
			),
		)
		self._parser.add_argument(
			"--disabled-auth-methods",
			env_var="OPSICONFD_DISABLED_AUTH_METHODS",
			type=str_lower,
			nargs="*",
			default=[],
			choices=("saml", "pam", "ldap", "database", "opsi_passwd"),
			help=self._help(
				"opsiconfd",
				"A list of authentication methods to disable.\nIf the list is empty, all authentication methods are allowed.\nopsi_passwd is obsolete!\n",
			),
		)
		self._parser.add_argument(
			"--database-password-hash-migration",
			env_var="OPSICONFD_DATABASE_PASSWORD_HASH_MIGRATION",
			type=str_lower,
			default=None,
			help=self._help("opsiconfd", "Migrate database password hashes to the specified method on successful authentication."),
			choices=("database",),
		)
		self._parser.add_argument(
			"--database-password-hashing-method",
			env_var="OPSICONFD_DATABASE_PASSWORD_HASHING_METHOD",
			type=str_lower,
			default="argon2id",
			help=self._help("opsiconfd", "Database password hashing method to use."),
			choices=("sha512", "bcrypt", "argon2id"),
		)
		self._parser.add_argument(
			"--multi-factor-auth",
			env_var="OPSICONFD_MULTI_FACTOR_AUTH",
			type=str_lower,
			default="inactive",
			help=self._help("opsiconfd", "The multi factor authentication mode to use."),
			choices=("inactive", "totp_optional", "totp_mandatory"),
		)
		self._parser.add_argument(
			"--totp-tolerance",
			env_var="OPSICONFD_TOTP_TOLERANCE",
			type=int,
			default=0,
			help=self._help("opsiconfd", 'The number of "past" and "future" passwords that are valid during TOTP validation.'),
		)
		self._parser.add_argument(
			"--client-cert-auth",
			env_var="OPSICONFD_CLIENT_CERT_AUTH",
			nargs="*",
			default=None,
			help=self._help("expert", "HTTPS client certificate authentication settings."),
			choices=("client", "depot", "user"),
		)
		self._parser.add_argument(
			"--saml-idp-entity-id",
			env_var="OPSICONFD_SAML_IDP_ENTITY_ID",
			default=None,
			help=self._help(
				"opsiconfd",
				"Entity ID of the SAML Identity Provider (IdP)\nExample:\nhttps://keycloak.my.corp/realms/master\n",
			),
		)
		self._parser.add_argument(
			"--saml-idp-x509-cert",
			env_var="OPSICONFD_SAML_IDP_X509_CERT",
			default=None,
			help=self._help(
				"opsiconfd",
				"Public X.509 certificate of the SAML Identity Provider (IdP) as Base64 encoded string.\n"
				"This certificate is used by the SP to verify signatures from the IdP and to encrypt assertions sent to the IdP.\n",
			),
		)
		self._parser.add_argument(
			"--saml-idp-sso-url",
			env_var="OPSICONFD_SAML_IDP_SSO_URL",
			default=None,
			help=self._help(
				"opsiconfd",
				"URL target of the IdP where the Authentication Request Message will be sent.\n"
				"Example:\nhttps://keycloak.my.corp/realms/master/protocol/saml\n",
			),
		)
		self._parser.add_argument(
			"--saml-idp-slo-url",
			env_var="OPSICONFD_SAML_IDP_SLO_URL",
			default=None,
			help=self._help(
				"opsiconfd",
				"URL target of the IdP where the Logout Request Message will be sent.\n"
				"Example:\nhttps://keycloak.my.corp/realms/master/protocol/saml\n",
			),
		)
		self._parser.add_argument(
			"--saml-sp-client-signature",
			env_var="OPSICONFD_SAML_SP_CLIENT_SIGNATURE",
			type=str2bool,
			nargs="?",
			const=True,
			default=False,
			help=self._help(
				"opsiconfd",
				"Enable signining of messages and assertions.",
			),
		)
		self._parser.add_argument(
			"--saml-encrypted-assertions",
			env_var="OPSICONFD_SAML_ENCRYPTED_ASSERTIONS",
			type=str2bool,
			nargs="?",
			const=True,
			default=False,
			help=self._help(
				"opsiconfd",
				"Enable encrypted assertions.",
			),
		)
		self._parser.add_argument(
			"--saml-check-client-address",
			env_var="OPSICONFD_SAML_CHECK_CLIENT_ADDRESS",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help(
				"opsiconfd",
				"Only accept the SAML login callback from the client address that started the login (protection against session fixation).\n"
				"Disable this if the client address changes during the login, e.g. because of load balanced outgoing proxies.\n",
			),
		)
		self._parser.add_argument(
			"--saml-sp-x509-cert",
			env_var="OPSICONFD_SAML_SP_X509_CERT",
			default=None,
			help=self._help(
				"opsiconfd",
				"Public X.509 certificate of the SAML Service Provider (SP) as Base64 encoded string.\n"
				"This certificate is used by the IdP to verify signatures from the SP and to encrypt assertions sent to the SP.\n",
			),
		)
		self._parser.add_argument(
			"--saml-sp-private-key",
			env_var="OPSICONFD_SAML_SP_PRIVATE_KEY",
			default=None,
			help=self._help(
				"opsiconfd",
				"Private key of the SAML Service Provider (SP) as Base64 encoded string.\n"
				"This key is used to sign messages and assertions sent to the IdP and to decrypt assertions sent by the IdP.\n",
			),
		)
		self._parser.add_argument(
			"--saml-role-group-mappings",
			nargs="*",
			env_var="OPSICONFD_SAML_ROLE_GROUP_MAPPINGS",
			default=[],
			help=self._help("opsiconfd", "Map SAML roles to OPSI groups (<role> = <group>)."),
		)
		self._parser.add_argument(
			"--saml-slo",
			env_var="OPSICONFD_SAML_SLO",
			type=str2bool,
			nargs="?",
			const=True,
			default=False,
			help=self._help(
				"opsiconfd",
				"If enabled, SAML Single Logout (SLO) will be triggered on logout.",
			),
		)
		self._parser.add_argument(
			"--client-block-time",
			env_var="OPSICONFD_CLIENT_BLOCK_TIME",
			type=int,
			default=120,
			help=self._help("opsiconfd", "Time in seconds for which the client is blocked after max auth failures."),
		)
		self._parser.add_argument(
			"--max-session-per-ip",
			env_var="OPSICONFD_MAX_SESSIONS_PER_IP",
			type=int,
			default=100,
			help=self._help("opsiconfd", "The maximum number of sessions that can be opened through one ip address."),
		)
		self._parser.add_argument(
			"--file-transfer-max-size",
			env_var="OPSICONFD_FILE_TRANSFER_MAX_SIZE",
			type=int,
			default=2048,
			help=self._help("expert", "The maximum size in MiB of a file uploaded via file transfer (0 = unlimited)."),
		)
		self._parser.add_argument(
			"--max-sessions-excludes",
			nargs="*",
			env_var="OPSICONFD_MAX_SESSIONS_EXCLUDES",
			default=["127.0.0.1", "::1"],
			type=network_address_or_domain,
			help=self._help("expert", "Allow unlimited sessions for these network addresses or domain names."),
		)
		self._parser.add_argument(
			"--min-configed-version",
			env_var="OPSICONFD_MIN_CONFIGED_VERSION",
			type=str,
			default="4.3.2.18",
			help=self._help("opsiconfd", "Minimum opsi-configed version allowed to connect."),
		)
		self._parser.add_argument(
			"--allowed-user-agents",
			nargs="*",
			env_var="OPSICONFD_ALLOWED_USER_AGENTS",
			default=[],
			help=self._help("opsiconfd", "List of user agents that are allowed to connect. If empty, all user agents are allowed."),
		)
		self._parser.add_argument(
			"--collect-metrics",
			env_var="OPSICONFD_COLLECT_METRICS",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help(
				"opsiconfd",
				"Collect metrics and write them to redis.",
			),
		)
		metric_ids = [m.id for m in ALL_METRICS]
		self._parser.add_argument(
			"--disabled-metrics",
			nargs="*",
			env_var="OPSICONFD_DISABLED_METRICS",
			default=None,
			help=self._help(
				"opsiconfd",
				f"A list of metrics to disable (metrics: {','.join(metric_ids)}.",
			),
			choices=metric_ids,
		)
		self._parser.add_argument(
			"--check-running",
			env_var="OPSICONFD_CHECK_RUNNING",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help(
				"expert",
				"Check if other opsiconfd manager instance already running on startup.",
			),
		)
		self._parser.add_argument(
			"--skip-setup",
			nargs="*",
			env_var="OPSICONFD_SKIP_SETUP",
			default=None,
			help=self._help(
				("opsiconfd", "setup"),
				f"A list of setup tasks to skip (tasks: {','.join(['all'] + SKIP_SETUP_ACTIONS)}).",
			),
			choices=["all"] + SKIP_SETUP_ACTIONS,
		)

		sudo_entries = ["set_rights_file_admin_group", "set_rights_opsiconfd", "opsiconfd_setup_admin_group", "opsiconfd_dhcpd_reload"]
		self._parser.add_argument(
			"--setup-sudo-entries",
			nargs="*",
			env_var="OPSICONFD_SETUP_SUDO_ENTRIES",
			default=sudo_entries,
			help=self._help(
				("opsiconfd", "setup"),
				f"A list of sudo entries to setup (entries: {', '.join(sudo_entries)}).",
			),
			choices=sudo_entries,
		)

		self._parser.add_argument(
			"--checks",
			nargs="*",
			env_var="OPSICONFD_CHECKS",
			default=None,
			help=self._help(
				("opsiconfd", "health-check"),
				"A list of checks to perform. If not set, all checks are executed.",
			),
		)

		self._parser.add_argument(
			"--skip-checks",
			nargs="*",
			env_var="OPSICONFD_SKIP_CHECKS",
			default=None,
			help=self._help(
				("opsiconfd", "health-check"),
				"A list of checks to skip.",
			),
		)
		self._parser.add_argument(
			"--list",
			action="store_true",
			help=self._help("health-check", "List all available checks."),
		)
		self._parser.add_argument(
			"--format",
			env_var="OPSICONFD_HEALTH_CHECK_FORMAT",
			default="cli",
			help=self._help(("opsiconfd", "health-check"), "Health-Check output format."),
			choices=("cli", "checkmk", "nagios", "zabbix", "json"),
		)
		self._parser.add_argument(
			"--health-check-interval",
			env_var="OPSICONFD_HEALTH_CHECK_INTERVAL",
			type=int,
			default=86400,  # 24 hours
			help=self._help(("opsiconfd", "health-check"), "The interval in seconds at which the health check is executed."),
		)

		self._parser.add_argument(
			"--mysql-internal-url",
			env_var="OPSICONFD_MYSQL_INTERNAL_URL",
			default=None,
			help=self._help(
				"opsiconfd",
				"MySQL connection URL."
				"By default the config from /etc/opsi/backends/mysql.conf will be used!\n"
				"Examples:\n"
				"mysql://<username>:<password>@mysql-server:3306/opsi?ssl=true\n"
				"mysql://<username>:<password>@mysql-server\n\n"
				"The MySQL connection URL can also be built using the following environment variables:\n"
				"MYSQL_PROTOCOL, MYSQL_USER, MYSQL_PASSWORD, MYSQL_HOST, MYSQL_PORT, MYSQL_DATABASE, MYSQL_PROPERTIES",
			),
		)
		self._parser.add_argument(
			"--redis-internal-url",
			env_var="OPSICONFD_REDIS_INTERNAL_URL",
			default="redis://localhost",
			help=self._help(
				"opsiconfd",
				"Redis connection URL. Examples:\n"
				"rediss://<username>:<password>@redis-server:6379?db=0\n"
				"unix:///var/run/redis/redis-server.sock\n\n"
				"The Redis connection URL can also be built using the following environment variables:\n"
				"REDIS_PROTOCOL, REDIS_USER, REDIS_PASSWORD, REDIS_HOST, REDIS_PORT, REDIS_DATABASE",
			),
		)
		self._parser.add_argument(
			"--redis-prefix",
			env_var="OPSICONFD_REDIS_PREFIX",
			default="opsiconfd",
			help=self._help("expert", "Prefix for redis keys"),
		)
		self._parser.add_argument(
			"--grafana-internal-url",
			env_var="OPSICONFD_GRAFANA_INTERNAL_URL",
			default="http://localhost:3000",
			help=self._help(
				"opsiconfd",
				(
					"Grafana base URL for internal use. Examples:\n"
					"http://localhost:3000\n"
					"https://grafana.acme.com\n\n"
					"The Grafana connection URL can also be built using the following environment variables:\n"
					"GRAFANA_PROTOCOL, GF_SECURITY_ADMIN_USER, GF_SECURITY_ADMIN_PASSWORD, GRAFANA_HOST, GRAFANA_PORT"
				),
			),
		)
		self._parser.add_argument(
			"--grafana-external-url",
			env_var="OPSICONFD_GRAFANA_EXTERNAL_URL",
			default="/grafana",
			help=self._help("opsiconfd", "External grafana base url."),
		)
		self._parser.add_argument(
			"--grafana-verify-cert",
			env_var="OPSICONFD_GRAFANA_VERIFY_CERT",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help("opsiconfd", "If enabled, opsiconfd will check the tls certificate when connecting to grafana."),
		)
		self._parser.add_argument(
			"--grafana-data-source-url",
			env_var="OPSICONFD_GRAFANA_DATA_SOURCE_URL",
			help=self._help("opsiconfd", "Grafana data source base url."),
		)
		self._parser.add_argument(
			"--restart-worker-mem",
			env_var="OPSICONFD_RESTART_WORKER_MEM",
			type=int,
			default=0,
			help=self._help("opsiconfd", "Restart worker if allocated process memory (rss) exceeds this value (in MB)."),
		)
		self._parser.add_argument(
			"--max-backup-age",
			env_var="OPSICONFD_MAX_BACKUP_AGE",
			type=int,
			default=24,
			help=self._help("opsiconfd", "The maximum age of the last successful backup in hours."),
		)
		self._parser.add_argument(
			"--audit-log-enabled",
			env_var="OPSICONFD_AUDIT_LOG_ENABLED",
			type=str2bool,
			nargs="?",
			const=True,
			default=False,
			help=self._help(
				"opsiconfd",
				"Enable audit log.",
			),
		)
		audit_log_events = [a.value for a in AuditLogEventType if a != AuditLogEventType.UNKNOWN]
		self._parser.add_argument(
			"--audit-log-events",
			nargs="*",
			env_var="OPSICONFD_AUDIT_LOG_EVENTS",
			default=audit_log_events,
			help=self._help(
				"opsiconfd",
				f"A list of audit log events to capture (possible options are: {', '.join(audit_log_events)}).",
			),
			choices=audit_log_events,
		)
		self._parser.add_argument(
			"--audit-log-exclude-actors",
			nargs="*",
			env_var="OPSICONFD_AUDIT_LOG_EXCLUDE_ACTORS",
			type=audit_log_event_actor,
			default=[],
			help=self._help(
				"opsiconfd",
				"A list of <event type>:<actor type> pairs. "
				"Audit log events of the given type are not captured if they are caused by the given actor type "
				f"(possible actor types are: {', '.join(AUDIT_LOG_ACTOR_TYPES)}). "
				"Example: authentication.login.succeeded:client authentication.logout:client",
			),
		)
		self._parser.add_argument(
			"--audit-log-retention-days",
			env_var="OPSICONFD_AUDIT_LOG_RETENTION_DAYS",
			type=int,
			default=180,
			help=self._help("opsiconfd", "The number of days audit log entries are kept."),
		)
		self._parser.add_argument(
			"--welcome-page",
			env_var="OPSICONFD_WELCOME_PAGE",
			type=str2bool,
			default=True,
			help=self._help("opsiconfd", "Show welcome page on index."),
		)
		self._parser.add_argument(
			"--zeroconf",
			env_var="OPSICONFD_ZEROCONF",
			type=str2bool,
			default=True,
			help=self._help("opsiconfd", "Publish opsiconfd service via zeroconf."),
		)
		self._parser.add_argument("--ex-help", action="store_true", help=self._help("expert", "Show expert help message and exit."))
		self._parser.add_argument(
			"--debug-options",
			nargs="*",
			env_var="OPSICONFD_DEBUG_OPTIONS",
			default=None,
			help=self._help(
				"expert",
				"A list of debug options (possible options are: asyncio, rpc-log, rpc-error-log, prod-dep-log).",
			),
			choices=("asyncio", "rpc-log", "rpc-error-log", "prod-dep-log"),
		)
		self._parser.add_argument(
			"--development-options",
			nargs="*",
			env_var="OPSICONFD_DEVELOPMENT_OPTIONS",
			default=None,
			help=self._help(
				"expert",
				"A list of development options (possible options are: delay-get-session, markupsafe-native, no-memory-cleanup).",
			),
			choices=("delay-get-session", "markupsafe-native", "no-memory-cleanup"),
		)
		self._parser.add_argument(
			"--profiler",
			nargs="*",
			env_var="OPSICONFD_PROFILER",
			default=None,
			help=self._help("expert", "Turn profilers on. This will slow down requests, never use in production."),
			choices=("yappi", "tracemalloc"),
		)
		self._parser.add_argument(
			"--node-name",
			env_var="OPSICONFD_NODE_NAME",
			help=self._help("expert", "Node name to use."),
			default=DEFAULT_NODE_NAME,
		)
		self._parser.add_argument(
			"--executor-workers",
			env_var="OPSICONFD_EXECUTOR_WORKERS",
			type=int,
			default=16,
			help=self._help("expert", "Maximum number of anyio threads running in a worker."),
		)
		self._parser.add_argument(
			"--timeout-keep-alive",
			env_var="OPSICONFD_TIMEOUT_KEEP_ALIVE",
			type=int,
			default=30,
			help=self._help("expert", "Set the timeout for keep-alive connections, in seconds."),
		)
		self._parser.add_argument(
			"--websocket-protocol",
			env_var="OPSICONFD_WEBSOCKET_PROTOCOL",
			default="wsproto_opsiconfd",
			help=self._help("expert", "Set the websocket protocol."),
			choices=("wsproto_opsiconfd", "wsproto", "websockets-sansio"),
		)
		self._parser.add_argument(
			"--websocket-open-timeout",
			env_var="OPSICONFD_WEBSOCKET_OPEN_TIMEOUT",
			type=int,
			default=30,
			help=self._help("expert", "Deprecated and without effect. Kept for compatibility with existing configurations."),
		)
		self._parser.add_argument(
			"--websocket-queue-size",
			env_var="OPSICONFD_WEBSOCKET_QUEUE_SIZE",
			type=int,
			default=32,
			help=self._help("expert", "Maximum number of incoming messages in websockets receive buffer."),
		)
		self._parser.add_argument(
			"--websocket-ping-interval",
			env_var="OPSICONFD_WEBSOCKET_PING_INTERVAL",
			type=int,
			default=15,
			help=self._help(
				"expert",
				"Set the websocket ping interval, in seconds.",
			),
		)
		self._parser.add_argument(
			"--websocket-ping-timeout",
			env_var="OPSICONFD_WEBSOCKET_PING_TIMEOUT",
			type=int,
			default=10,
			help=self._help("expert", "Set the websocket ping timeout, in seconds."),
		)
		# https://www.getpagespeed.com/server-setup/nginx/maximizing-nginx-performance-a-comprehensive-guide-to-tuning-the-backlog-and-net-core-somaxconn-parameters
		self._parser.add_argument(
			"--socket-backlog",
			env_var="OPSICONFD_SOCKET_BACKLOG",
			type=int,
			default=4096,
			help=self._help(
				"expert",
				"Limit for the queue of incoming connections (SOMAXCONN).",
			),
		)
		self._parser.add_argument(
			"--rlimit-nofile",
			env_var="OPSICONFD_RLIMIT_NOFILE",
			type=int,
			default=20000,
			help=self._help(
				"expert",
				"Set process RLIMIT_NOFILE (soft and hard).",
			),
		)
		self._parser.add_argument(
			"--log-slow-async-callbacks",
			env_var="OPSICONFD_LOG_SLOW_ASYNC_CALLBACKS",
			type=float,
			default=0.0,
			metavar="THRESHOLD",
			help=self._help("expert", "Log asyncio callbacks which takes THRESHOLD seconds or more."),
		)
		self._parser.add_argument(
			"--addon-dirs",
			nargs="*",
			env_var="OPSICONFD_ADDON_DIRS",
			default=[ADDON_DIR, VAR_ADDON_DIR],
			help=self._help("expert", "A list of addon directories"),
		)
		self._parser.add_argument(
			"--jsonrpc-time-to-cache",
			env_var="OPSICONFD_JSONRPC_TIME_TO_CACHE",
			default=0.5,
			type=float,
			help=self._help("expert", "Minimum time in seconds that a jsonrpc must take before the data is cached."),
		)
		self._parser.add_argument(
			"--disabled-features",
			nargs="*",
			env_var="OPSICONFD_DISABLED_FEATURES",
			default=None,
			help=self._help(
				"opsiconfd",
				"A list of features to disable "
				"(features: status-page, public-folder, rpc-interface, messagebus_terminal, messagebus_terminal_client, messagebus_execute_process, messagebus_execute_process_client).",
			),
			# terminal was renamed to messagebus_terminal
			choices=(
				"status-page",
				"public-folder",
				"rpc-interface",
				"messagebus_terminal",
				"terminal",
				"messagebus_terminal_client",
				"messagebus_execute_process",
				"messagebus_execute_process_client",
			),
		)
		self._parser.add_argument(
			"--admin-interface-terminal-shell",
			env_var="OPSICONFD_ADMIN_INTERFACE_TERMINAL_SHELL",
			default="/bin/bash",
			help=self._help("opsiconfd", "Shell command for admin interface terminal"),
		)
		self._parser.add_argument(
			"--allow-host-key-only-auth",
			env_var="OPSICONFD_ALLOW_HOST_KEY_ONLY_AUTH",
			type=str2bool,
			nargs="?",
			const=True,
			default=False,
			help=self._help("expert", "Clients are allowed to login with the host key only."),
		)
		self._parser.add_argument(
			"--recover-clients",
			env_var="OPSICONFD_RECOVER_CLIENTS",
			type=str2bool,
			nargs="?",
			const=True,
			default=False,
			help=self._help(
				"expert",
				(
					"Accept all clients and create host objects if they do not exist.\n"
					"WARNING! This overrides the client authentication.\n"
					"The option should only be used in an emergency for a limited period of time."
				),
			),
		)
		self._parser.add_argument(
			"--maintenance",
			nargs="*",
			env_var="OPSICONFD_MAINTENANCE",
			default=False,
			help=self._help("opsiconfd", "Start opsiconfd in maintenance mode, except for these addresses."),
		)
		self._parser.add_argument(
			"--delete-locks",
			env_var="OPSICONFD_DELETE_LOCKS",
			type=str2bool,
			nargs="?",
			const=True,
			default=False,
			help=self._help(("opsiconfd", "setup", "backup", "restore"), "Delete all locks on startup."),
		)
		self._parser.add_argument(
			"--provide-deprecated-methods",
			env_var="OPSICONFD_PROVIDE_DEPRECATED_METHODS",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help("opsiconfd", "Provide deprecated methods in API."),
		)
		self._parser.add_argument(
			"--allow-update-config-via-api",
			env_var="OPSICONFD_ALLOW_UPDATE_CONFIG_VIA_API",
			type=str2bool,
			nargs="?",
			const=True,
			default=False,
			help=self._help("expert", "Allow updating config via API."),
		)
		self._parser.add_argument(
			"--http-security-headers",
			env_var="OPSICONFD_HTTP_SECURITY_HEADERS",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help(
				"opsiconfd",
				"If enabled, opsiconfd will send security headers in http responses.",
			),
		)
		self._parser.add_argument(
			"--cors-origin",
			env_var="OPSICONFD_CORS_ORIGIN",
			default=None,
			help=self._help(
				"opsiconfd",
				"Access-Control-Allow-Origin header value. If not set, will be automatically determined.",
			),
		)
		self._parser.add_argument(
			"--shared-service-connection",
			env_var="OPSICONFD_SHARED_SERVICE_CONNECTION",
			type=str2bool,
			nargs="?",
			const=True,
			default=True,
			help=self._help(
				"expert",
				"Shared use of a single service connection per worker process for all purposes.",
			),
		)
		self._parser.add_argument(
			"--admin-user",
			env_var="OPSICONFD_SETUP_ADMIN_USER",
			default=None,
			help=self._help(
				"setup",
				"Admin user to use for setup.",
			),
		)
		self._parser.add_argument(
			"--admin-password",
			env_var="OPSICONFD_SETUP_ADMIN_PASSWORD",
			default=None,
			help=self._help(
				"setup",
				"Admin password to use for setup.",
			),
		)
		self._parser.add_argument(
			"--clear-cache",
			nargs="?",
			const=True,
			default=False,
			help=self._help(
				"health-check",
				"Clear the cache before running the checks.",
			),
		)

		self._parser.add_argument(
			"--add-config-files",
			env_var="OPSICONFD_ADD_CONFIG_FILES",
			nargs="*",
			default=[],
			help=self._help(
				"backup",
				"Add additional config files to backup. If a directory is specified, all files in this directory are added recursively.",
			),
		)

		if self._pytest or self._pyinstaller_scan:
			self._parser.add_argument("args", nargs="*")
			return

		if not self._sub_command:
			self._parser.add_argument(
				"action",
				nargs=None if self._sub_command else "?",
				choices=OPSICONFD_ACTIONS,
				default="start",
				metavar="ACTION",
				help=self._help(
					"opsiconfd",
					"The ACTION to perform:\n"
					"start:           Start opsiconfd.\n"
					"stop:            Stop opsiconfd, wait for connections to complete.\n"
					"force-stop:      Force stop opsiconfd, close all connections.\n"
					"status:          Get opsiconfd running status.\n"
					"restart:         Restart opsiconfd.\n"
					"reload:          Reload config from file.\n"
					"setup:           Run setup tasks.\n"
					"log-viewer:      Show log stream on console.\n"
					"health-check:    Run a health-check.\n"
					"diagnostic-data: Collect diagnostic data.\n"
					"backup:          Run backup.\n"
					"backup-info:     Show backup info.\n"
					"backup-extract:  Extract backup contents to directory.\n"
					"restore:         Restore backup.\n"
					"get-config:      Show opsiconfd config.\n"
					"set-config:      Modify opsiconfd config.\n"
					"test:            Run a test.\n",
				),
			)
			return

		if self._sub_command == "setup":
			self._parser.add_argument(
				"--non-interactive", action="store_true", help=self._help("setup", "Run non interactive, do not ask questions.")
			)

			self._parser.add_argument("--configure-mysql", action="store_true", help=self._help("setup", "Configure MySQL connection."))
			self._parser.add_argument(
				"--configure-saml",
				action="store_true",
				help=self._help("setup", "Configure SAML authentication.\nPossible unattended config parameters are: idp_metadata_url."),
			)
			self._parser.add_argument(
				"--register-depot",
				action="store_true",
				help=self._help(
					"setup",
					"Register this server as a depotserver.\n"
					"Possible unattended config parameters are: configserver, depot_id, description, username, password.\n"
					"Instead of using username and password in the unattended config, you can use the --admin-user and --admin-password options."
					"For security reasons, these options should preferably be set via environment variables.",
				),
			)
			self._parser.add_argument(
				"--unattended",
				metavar="UNATTENDED_CONFIG",
				nargs="?",
				const=True,
				type=str,
				default=False,
				help=self._help("setup", 'Pass unattended config for --register-depot or --configure-saml as \'{"key":"value"}\''),
			)
			self._parser.add_argument(
				"--set-depot-user-password",
				nargs="?",
				const=True,
				type=str,
				default=None,
				help=self._help("setup", "Set password for user."),
			)
			self._parser.add_argument(
				"--rename-server",
				metavar="NEW_SERVER_ID",
				nargs="?",
				const=True,
				default=False,
				help=self._help("setup", "Rename server if needed. Takes provided ID or host.id from opsi.conf."),
			)

		if self._sub_command == "health-check":
			self._parser.add_argument("--detailed", action="store_true", help=self._help("health-check", "Print details of each check."))
			self._parser.add_argument(
				"--upgrade-check",
				nargs="?",
				const=True,
				default=False,
				help=self._help(
					"health-check",
					"Check for upgrade issues only. If a version number is specified, the check is performed for that specific version.",
				),
			)
			self._parser.add_argument(
				"--documentation",
				"--docs",
				action="store_true",
				help=self._help("health-check", "Outputs a description of each check on the console."),
			)

		if self._sub_command == "diagnostic-data":
			self._parser.add_argument(
				"target",
				nargs="?",
				default=None,
				metavar="TARGET",
				help=self._help(
					"diagnostic-data",
					(
						"The TARGET (file or directory) to write to.\n"
						"If no file name is specified, the name of the file is selected automatically.\n"
						"The compression format is determined by the file extension.\n"
						"Valid compressions are: 'lz4' and 'gz'\n"
					),
				),
			)

		if self._sub_command in ("backup", "backup-info", "backup-extract", "restore"):
			self._parser.add_argument(
				"--password",
				nargs="?",
				default=False,
				help=self._help(
					("backup", "backup-info", "backup-extract", "restore"),
					"Password for backup encryption and decryption. "
					"If the argument is given without a value, the user will be prompted for a password.",
				),
			)

		if self._sub_command in ("diagnostic-data", "backup", "backup-extract", "restore"):
			self._parser.add_argument(
				"--quiet",
				action="store_true",
				help=self._help(
					("diagnostic-data", "backup", "backup-extract", "restore"), "Do not show output or progress except errors."
				),
			)

		if self._sub_command == "backup":
			self._parser.add_argument(
				"--no-maintenance",
				action="store_true",
				help=self._help("backup", "Run backup without maintenance mode."),
			)
			self._parser.add_argument(
				"--no-config-files",
				action="store_true",
				help=self._help("backup", "Do not add config files to backup."),
			)
			self._parser.add_argument(
				"--no-redis-data",
				action="store_true",
				help=self._help("backup", "Do not add redis data to backup."),
			)
			self._parser.add_argument(
				"--overwrite",
				action="store_true",
				help=self._help("backup", "Overwrite existing backup file."),
			)
			self._parser.add_argument(
				"backup_target",
				nargs="?",
				default=None,
				metavar="BACKUP_TARGET",
				help=self._help(
					"backup",
					(
						"The BACKUP_TARGET (file or directory) to write to.\n"
						"If no file name is specified, the name of the backup file is selected automatically.\n"
						"The compression and format are determined by the file extension.\n"
						"Valid encodings are: 'msgpack' and 'json'\n"
						"Valid compressions are: 'lz4' and 'gz'\n"
						"Valid encryptions are: 'aes'\n"
						"Example for a msgpack encoded, lz4 compressed and aes encrypted backup: opsi-backup.msgpack.lz4.aes"
					),
				),
			)

		if self._sub_command == "backup-info":
			self._parser.add_argument(
				"backup_file",
				metavar="BACKUP_FILE",
				help=self._help("backup-info", "The BACKUP_FILE for which the information is to be displayed."),
			)

		if self._sub_command == "backup-extract":
			self._parser.add_argument(
				"backup_file",
				metavar="BACKUP_FILE",
				help=self._help("backup-extract", "The BACKUP_FILE to extract contents from."),
			)
			self._parser.add_argument(
				"extract_dir",
				metavar="EXTRACT_DIR",
				help=self._help("backup-extract", "The directory to extract backup contents to."),
			)
			self._parser.add_argument(
				"--overwrite",
				action="store_true",
				help=self._help("backup-extract", "Overwrite existing files in extract directory."),
			)

		if self._sub_command == "restore":
			self._parser.add_argument(
				"--config-files",
				action="store_true",
				help=self._help("restore", "Restore config files from backup."),
			)
			self._parser.add_argument(
				"--redis-data",
				action="store_true",
				help=self._help("restore", "Restore redis data from backup."),
			)
			self._parser.add_argument(
				"--ignore-errors",
				action="store_true",
				help=self._help("restore", "Continue on errors."),
			)
			self._parser.add_argument(
				"--no-hw-audit",
				action="store_true",
				help=self._help("restore", "Do not restore hardware audit data."),
			)
			self._parser.add_argument(
				"--no-sw-audit",
				action="store_true",
				help=self._help("restore", "Do not restore software audit data."),
			)
			self._parser.add_argument(
				"--keep-users",
				action="store_true",
				help=self._help("restore", "Keep current users and do not restore users from backup."),
			)
			self._parser.add_argument(
				"--server-id",
				env_var="OPSICONFD_SERVER_ID",
				default="backup",
				help=self._help(
					"restore",
					(
						"The server ID to set. The following special values can be used: \n"
						"local: Use the locally configured server ID from opsi.conf.\n"
						"backup: Use the ID of the server from which the backup was created."
					),
				),
			)
			self._parser.add_argument(
				"backup_file",
				metavar="BACKUP_FILE",
				help=self._help("restore", "The BACKUP_FILE to restore from."),
			)

		if self._sub_command == "test":
			self._parser.add_argument(
				"test_function",
				choices=("pam_auth", "ldap_auth"),
				metavar="TEST_FUNCTION",
				help=self._help(
					"test",
					"The TEST_FUNCTION to run:\npam_auth: Try to authenticate a user with pam.\nldap_auth: Try to authenticate a user with ldap.",
				),
			)

		if self._sub_command == "set-config":
			self._parser.add_argument(
				"--on-change",
				choices=("reload", "restart"),
				default=None,
				help=self._help(
					"set-config", "Restart or reload opsiconfd if the configuration has been changed and opsiconfd is running."
				),
			)
			self._parser.add_argument(
				"set_configs",
				metavar="CONFIG",
				# Do not use nargs="+", this will break the cmdline parsing.
				nargs="*",
				help=self._help(
					"set-config",
					"Configuration to set in the form of <option>=<value>.\nExamples:\n"
					'"log-level = 6"\n"welcome-page = false"\n"admin-networks = [127.0.0.1/32, 10.10.10.0/24]"\n',
				),
			)


config = Config()
