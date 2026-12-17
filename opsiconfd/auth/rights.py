# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.auth.rights
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from opsi.opsi.service.model.object import BoolConfig, Config, UnicodeConfig
from opsi.opsi.service.model.type import to_bool

from opsiconfd.logging import get_logger

logger = get_logger("opsiconfd.user-roles")


@dataclass
class RightsLookupCache:
	"""Shared lookup data reused across many Rights/Role/User instantiations to avoid repeated backend queries."""

	depots: list[str] | None = None
	product_groups: list[str] | None = None
	host_groups: list[str] | None = None
	roles: list[str] | None = None


class Terminals(StrEnum):
	CLIENTS = "Clients"
	CONFIGSERVER = "ConfigServer"
	DEPOTS = "Depots"


class MessageTypes(StrEnum):
	Device = "Device"
	User = "User"


class Rights:
	name: str
	role: str = ""
	modified: str = ""
	read_only: bool = False
	create_client: bool = True
	opsi_server_write: bool = True
	depot_access_configured: bool = False
	depot_access: list[str] | None = None
	host_group_access_configured: bool = False
	host_group_access: list[str] | None = None
	product_group_access_configured: bool = False
	product_group_access: list[str] | None = None
	ssh_command_management: bool = False
	ssh_command: bool = True
	ssh_menu_server_console: bool = True
	ssh_server_configuration: bool = True
	connect_terminal_forbidden: list[Terminals] | None = None
	message_of_the_day_forbidden: list[MessageTypes] | None = None
	configs: dict[str, UnicodeConfig | BoolConfig] = {}  # noqa: RUF012
	existing_configs: dict[str, Config] = {}  # noqa: RUF012
	config_prefix: str = "user"

	# @property
	# def depot_access_configured(self) -> bool:
	# 	return bool(self.depot_access)

	# @property
	# def host_group_access_configured(self) -> bool:
	# 	return bool(self.host_group_access)

	# @property
	# def product_group_access_configured(self) -> bool:
	# 	return bool(self.product_group_access)

	def __init__(
		self,
		name: str,
		read_only: bool = False,
		create_client: bool = True,
		opsi_server_write: bool = True,
		depot_access_configured: bool = False,
		depot_access: list[str] | None = None,
		host_group_access_configured: bool = False,
		host_group_access: list[str] | None = None,
		product_group_access_configured: bool = False,
		product_group_access: list[str] | None = None,
		ssh_command_management: bool = False,
		ssh_command: bool = True,
		ssh_menu_server_console: bool = True,
		ssh_server_configuration: bool = True,
		connect_terminal_forbidden: list[Terminals] | None = None,
		message_of_the_day_forbidden: list[MessageTypes] | None = None,
		lookup_cache: RightsLookupCache | None = None,
	):
		self.name = name
		self.read_only = read_only
		self.create_client = create_client
		self.opsi_server_write = opsi_server_write
		self.depot_access_configured = depot_access_configured
		self.depot_access = depot_access
		self.host_group_access_configured = host_group_access_configured
		self.host_group_access = host_group_access
		self.product_group_access_configured = product_group_access_configured
		self.product_group_access = product_group_access
		self.ssh_command_management = ssh_command_management
		self.ssh_command = ssh_command
		self.ssh_menu_server_console = ssh_menu_server_console
		self.ssh_server_configuration = ssh_server_configuration
		self.connect_terminal_forbidden = connect_terminal_forbidden
		self.message_of_the_day_forbidden = message_of_the_day_forbidden

		now = datetime.now(tz=UTC)
		self.modified = now.strftime("%Y-%m-%d %H:%M:%S")

		from opsiconfd.backend import get_unprotected_backend

		self.backend = get_unprotected_backend()
		# Reuse cached depot/group/role lookups when creating many Rights objects at once (e.g. config_createRole)
		self._lookup_cache = lookup_cache if lookup_cache is not None else RightsLookupCache()
		if self._lookup_cache.depots is None:
			self._lookup_cache.depots = [depot.id for depot in self.backend.host_getObjects(type="OpsiDepotserver")]
		if self._lookup_cache.product_groups is None:
			self._lookup_cache.product_groups = [group.id for group in self.backend.group_getObjects(type="ProductGroup")]
		if self._lookup_cache.host_groups is None:
			self._lookup_cache.host_groups = [group.id for group in self.backend.group_getObjects(type="HostGroup")]
		depots = self._lookup_cache.depots
		product_groups = self._lookup_cache.product_groups
		host_groups = self._lookup_cache.host_groups
		forbidden_terminals = [terminal.value for terminal in Terminals]
		forbidden_message_types = [message_type.value for message_type in MessageTypes]

		self.configs = {
			"role": UnicodeConfig(
				id=f"{self.config_prefix}.has_role",
				multiValue=False,
				editable=False,
				defaultValues=[""],
				description="Which role should determine this users configuration.",
			),
			"modified": UnicodeConfig(
				id=f"{self.config_prefix}.modified",
				multiValue=False,
				editable=False,
				defaultValues=[self.modified],
				description="Last modification time for entries of this user.",
			),
			"read_only": BoolConfig(
				id=f"{self.config_prefix}.privilege.host.all.registered_readonly",
				description="The primary value setting is based on the user group.",
			),
			"create_client": BoolConfig(
				id=f"{self.config_prefix}.privilege.host.createclient",
				description="The primary value setting is false.",
			),
			"opsi_server_write": BoolConfig(
				id=f"{self.config_prefix}.privilege.host.opsiserver.write",
				description="The primary value setting is based on the user group.",
			),
			"ssh_command_management": BoolConfig(
				id=f"{self.config_prefix}.ssh.commandmanagement.active", description="The primary value setting is based on the user group."
			),
			"ssh_command": BoolConfig(
				id=f"{self.config_prefix}.ssh.commands.active", description="The primary value setting is based on the user group."
			),
			"ssh_menu_server_console": BoolConfig(
				id=f"{self.config_prefix}.ssh.menu_serverconsole.active",
				description="The primary value setting is based on the user group.",
			),
			"ssh_server_configuration": BoolConfig(
				id=f"{self.config_prefix}.ssh.serverconfiguration.active",
				description="The primary value setting is based on the user group.",
			),
			"depot_access_configured": BoolConfig(
				id=f"{self.config_prefix}.privilege.host.depotaccess.configured",
				description="The primary value setting is false.",
			),
			"depot_access": UnicodeConfig(
				id=f"{self.config_prefix}.privilege.host.depotaccess.depots",
				multiValue=True,
				editable=False,
				description="The primary value setting is an empty selection list, but all existing items as option.",
				defaultValues=[],
				possibleValues=depots,
			),
			"host_group_access_configured": BoolConfig(
				id=f"{self.config_prefix}.privilege.host.groupaccess.configured",
				description="the primary value setting is false",
			),
			"host_group_access": UnicodeConfig(
				id=f"{self.config_prefix}.privilege.host.groupaccess.hostgroups",
				multiValue=True,
				editable=False,
				description="The primary value setting is an empty selection list, but all existing items as option.",
				defaultValues=[],
				possibleValues=host_groups,
			),
			"product_group_access_configured": BoolConfig(
				id=f"{self.config_prefix}.privilege.product.groupaccess.configured",
				description="The primary value setting is false",
			),
			"product_group_access": UnicodeConfig(
				id=f"{self.config_prefix}.privilege.product.groupaccess.productgroups",
				multiValue=True,
				editable=False,
				description="The primary value setting is an empty selection list, but all existing items as option.",
				defaultValues=[],
				possibleValues=product_groups,
			),
			"connect_terminal_forbidden": UnicodeConfig(
				id=f"{self.config_prefix}.connect.terminal.forbidden",
				multiValue=True,
				editable=False,
				description="Forbidden terminals for this role.",
				defaultValues=[],
				possibleValues=forbidden_terminals,
			),
			"message_of_the_day_forbidden": UnicodeConfig(
				id=f"{self.config_prefix}.message_of_the_day.forbidden",
				multiValue=True,
				editable=False,
				description="Forbidden message types for this role.",
				defaultValues=[],
				possibleValues=forbidden_message_types,
			),
		}

	def read_configs(self) -> None:
		logger.debug("Rights: Reading configs for '%s'", self.name)
		stored_configs = self.backend.config_getObjects(configId=f"{self.config_prefix}.*")
		self.existing_configs = {config.id: config for config in stored_configs}
		current_configs = [config for config in stored_configs if config.defaultValues != []]
		logger.trace("Configs before reading: %s", self.configs.items())
		logger.trace("Current configs: %s", current_configs)
		if not current_configs:
			return
		for config_name, config in self.configs.items():
			# modification date should always be new
			if config_name in ("modified"):
				continue
			for current_config in current_configs:
				if current_config.id == config.id:
					if isinstance(config, BoolConfig):
						setattr(self, config_name, to_bool(current_config.defaultValues[0]))
					elif config.multiValue:
						setattr(self, config_name, current_config.defaultValues)
					else:
						setattr(self, config_name, current_config.defaultValues[0])
					current_configs.remove(current_config)
					break
		logger.trace("Configs after reading: %s", self.configs.items())

	def create_configs(self) -> None:
		logger.debug("Rights: Create configs for '%s'", self.name)
		configs_to_update: list[Config] = []
		for config_name, config in self.configs.items():
			logger.trace("Creating config: %s", config)
			if config_name == "role":
				config.possibleValues = self.get_roles()
			value = getattr(self, config_name)
			if value is None:
				config.defaultValues = []
			elif isinstance(value, list):
				config.defaultValues = value
			else:
				config.defaultValues = [value]
			if config_name != "modified" and self._config_differs_from_stored(config):
				configs_to_update.append(config)

		# Only write if something has changed, so the modification time and the audit log stay meaningful
		modified_config = self.configs["modified"]
		if configs_to_update or modified_config.id not in self.existing_configs:
			configs_to_update.append(modified_config)

		if configs_to_update:
			self.backend.config_updateObjects(configs_to_update)
		else:
			logger.debug("Rights: Configs for '%s' are up to date", self.name)

	def _config_differs_from_stored(self, config: Config) -> bool:
		stored = self.existing_configs.get(config.id)
		if stored is None or type(stored) is not type(config):
			return True
		return (
			(stored.description or "") != (config.description or "")
			or bool(stored.editable) != bool(config.editable)
			or bool(stored.multiValue) != bool(config.multiValue)
			or set(stored.defaultValues or []) != set(config.defaultValues or [])
			or set(stored.possibleValues or []) != set(config.possibleValues or [])
		)

	def get_roles(self) -> list[str]:
		if self._lookup_cache.roles is None:
			self._lookup_cache.roles = [r.id.split(".")[2].strip("{}") for r in self.backend.config_getObjects(configId="user.role.*")]
		return [*self._lookup_cache.roles, ""]
