# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.auth.role
"""

from opsiconfd.auth.rights import MessageTypes, Rights, RightsLookupCache, Terminals
from opsiconfd.logging import get_logger

logger = get_logger("opsiconfd.user-roles")


class Role(Rights):
	def __init__(
		self,
		name: str = "",
		has_role: str = "",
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
		logger.debug(f"Creating role {name}")
		self.name = name
		self.config_prefix = f"user.role.{{{self.name}}}"
		super().__init__(
			name,
			read_only,
			create_client,
			opsi_server_write,
			depot_access_configured,
			depot_access,
			host_group_access_configured,
			host_group_access,
			product_group_access_configured,
			product_group_access,
			ssh_command_management,
			ssh_command,
			ssh_menu_server_console,
			ssh_server_configuration,
			connect_terminal_forbidden,
			message_of_the_day_forbidden,
			lookup_cache,
		)

		self.read_configs()

		# if a parent role is set, all values are inherited from it
		if has_role and has_role != name:
			logger.debug("Creating role %s with parent role %s", name, has_role)
			parent_role = Role(name=has_role, lookup_cache=self._lookup_cache)
			self.role = has_role
			self.read_only = parent_role.read_only
			self.create_client = parent_role.create_client
			self.opsi_server_write = parent_role.opsi_server_write
			self.depot_access = parent_role.depot_access
			self.host_group_access = parent_role.host_group_access
			self.product_group_access = parent_role.product_group_access
			self.depot_access_configured = parent_role.depot_access_configured
			self.host_group_access_configured = parent_role.host_group_access_configured
			self.product_group_access_configured = parent_role.product_group_access_configured
			self.ssh_command_management = parent_role.ssh_command_management
			self.ssh_command = parent_role.ssh_command
			self.ssh_menu_server_console = parent_role.ssh_menu_server_console
			self.ssh_server_configuration = parent_role.ssh_server_configuration
			self.connect_terminal_forbidden = parent_role.connect_terminal_forbidden
			self.message_of_the_day_forbidden = parent_role.message_of_the_day_forbidden
		self.create_configs()
		# create_configs() may have cached the roles list before this role was persisted
		# (e.g. while computing this role's own "has_role" possibleValues), so it would be
		# missing this role. Invalidate it so later lookups via the shared cache include it.
		self._lookup_cache.roles = None
