# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd backend interface
"""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import replace
from functools import lru_cache
from inspect import getmembers, ismethod
from types import MethodType
from typing import Any, Self

from opsi.exception import BackendModuleDisabledError, BackendPermissionDeniedError
from opsi.opsi.messagebus import EventMessage, JSONRPCRequestMessage, messagebus_timestamp
from opsi.opsi.service.client import ServiceClient
from opsi.opsi.service.model.object import OpsiDepotserver, serialize
from starlette.concurrency import run_in_threadpool

# server_timing needed for jsonrpc_forward
from opsiconfd import (
	contextvar_client_session,
	server_timing,  # noqa: F401
)
from opsiconfd.application import app
from opsiconfd.backend import get_service_client, stop_service_clients
from opsiconfd.backend.rpc import MethodInterface
from opsiconfd.config import config, get_depotserver_id, get_server_role
from opsiconfd.logging import logger, secret_filter
from opsiconfd.messagebus import get_user_id_for_service_worker
from opsiconfd.messagebus.redis import sync_send_message, sync_send_messages
from opsiconfd.worker import Worker

from ..auth import RPCACE, RPCACE_ALLOW_ALL, acl_bypassed, read_acl_file
from ..mysql import MySQLConnection
from .boot import RPCBootMixin
from .depot import RPCDepotserverMixin
from .dhcpd_control import RPCDHCPDControlMixin
from .driver import RPCDriverMixin
from .ext_admin_tasks import RPCExtAdminTasksMixin
from .ext_deprecated import RPCExtDeprecatedMixin
from .ext_dynamic_depot import RPCExtDynamicDepotMixin
from .ext_easy import RPCExtEasyMixin
from .ext_group_actions import RPCExtGroupActionsMixin
from .ext_kiosk import RPCExtKioskMixin
from .ext_legacy import RPCExtLegacyMixin
from .ext_opsi import RPCExtOpsiMixin
from .ext_ssh_commands import RPCExtSSHCommandsMixin
from .ext_wan import RPCExtWANMixin
from .ext_wim import RPCExtWIMMixin
from .extender import RPCExtenderMixin
from .general import RPCGeneralMixin
from .host_control import RPCHostControlMixin
from .monitoring import RPCMonitoringMixin
from .obj_audit_hardware import RPCAuditHardwareMixin
from .obj_audit_hardware_on_host import RPCAuditHardwareOnHostMixin
from .obj_audit_log import RPCAuditLogMixin
from .obj_audit_software import RPCAuditSoftwareMixin
from .obj_audit_software_on_client import RPCAuditSoftwareOnClientMixin
from .obj_audit_software_to_license_pool import RPCAuditSoftwareToLicensePoolMixin
from .obj_config import RPCConfigMixin
from .obj_config_state import RPCConfigStateMixin
from .obj_group import RPCGroupMixin
from .obj_host import RPCHostMixin
from .obj_license_contract import RPCLicenseContractMixin
from .obj_license_on_client import RPCLicenseOnClientMixin
from .obj_license_pool import RPCLicensePoolMixin
from .obj_object_to_group import RPCObjectToGroupMixin
from .obj_product import RPCProductMixin
from .obj_product_dependency import RPCProductDependencyMixin
from .obj_product_icon import RPCProductIconMixin
from .obj_product_on_client import RPCProductOnClientMixin
from .obj_product_on_depot import RPCProductOnDepotMixin
from .obj_product_property import RPCProductPropertyMixin
from .obj_product_property_state import RPCProductPropertyStateMixin
from .obj_software_license import RPCSoftwareLicenseMixin
from .obj_software_license_to_license_pool import RPCSoftwareLicenseToLicensePoolMixin
from .obj_user import RPCUserMixin
from .opsipxeconfd import RPCOpsiPXEConfdControlMixin
from .reporting import RPCReportingMixin


def describe_interface(instance: Any) -> dict[str, MethodInterface]:
	"""
	Describes what public methods are available and the signatures they use.

	These methods are represented as a dict with the following keys: \
	*name*, *params*, *args*, *varargs*, *keywords*, *defaults*.

	:rtype: [{},]
	"""
	methods = {}
	for _, function in getmembers(instance, ismethod):
		rpc_interface: MethodInterface | None = getattr(function, "rpc_interface", None)
		if rpc_interface and (not rpc_interface.deprecated or config.provide_deprecated_methods):
			methods[rpc_interface.name] = rpc_interface
	return methods


class Backend(
	RPCGeneralMixin,
	RPCUserMixin,
	RPCHostMixin,
	RPCConfigMixin,
	RPCConfigStateMixin,
	RPCGroupMixin,
	RPCObjectToGroupMixin,
	RPCProductMixin,
	RPCProductDependencyMixin,
	RPCProductIconMixin,
	RPCProductPropertyMixin,
	RPCProductPropertyStateMixin,
	RPCProductOnDepotMixin,
	RPCProductOnClientMixin,
	RPCLicenseContractMixin,
	RPCLicenseOnClientMixin,
	RPCLicensePoolMixin,
	RPCSoftwareLicenseToLicensePoolMixin,
	RPCSoftwareLicenseMixin,
	RPCAuditLogMixin,
	RPCAuditSoftwareToLicensePoolMixin,
	RPCAuditSoftwareMixin,
	RPCAuditSoftwareOnClientMixin,
	RPCAuditHardwareMixin,
	RPCAuditHardwareOnHostMixin,
	RPCExtLegacyMixin,
	RPCExtAdminTasksMixin,
	RPCExtDeprecatedMixin,
	RPCExtDynamicDepotMixin,
	RPCExtGroupActionsMixin,
	RPCExtEasyMixin,
	RPCExtKioskMixin,
	RPCExtSSHCommandsMixin,
	RPCExtWIMMixin,
	RPCExtWANMixin,
	RPCExtOpsiMixin,
	RPCDepotserverMixin,
	RPCDriverMixin,
	RPCBootMixin,
	RPCHostControlMixin,
	RPCMonitoringMixin,
	RPCDHCPDControlMixin,
	RPCOpsiPXEConfdControlMixin,
	RPCExtenderMixin,
	RPCReportingMixin,
):
	_instance: Self | None = None
	_shutting_down: bool = False

	def __new__(cls, *args: Any, **kwargs: Any) -> Self:
		if not cls._instance:
			cls._instance = super().__new__(cls, *args, **kwargs)
		return cls._instance

	@classmethod
	def reset_singleton(cls) -> None:
		cls._instance = None

	def __init__(self) -> None:
		if getattr(self, "_initialized", False):
			return
		self._initialized = True
		self.events_enabled = True
		self._app = app
		self._acl: dict[str, list[RPCACE]] = {}
		self._server_role = get_server_role()
		self._depot_id: str = get_depotserver_id()
		self._mysql = MySQLConnection()
		self._service_client: ServiceClient | None = None
		self._opsi_host_key: str | None = None
		self._interface: dict[str, MethodInterface] = {}
		self._interface_list: list[dict[str, Any]] = []
		self._available_modules: list[str] = []
		self._messagebus_user_id = None
		try:
			self._messagebus_user_id = get_user_id_for_service_worker(Worker.get_instance().id)
		except RuntimeError:
			pass

		if self.server_role == "configserver":
			self._config_server_init()
		else:
			self._depot_server_init()

		licensing_info = self.backend_getLicensingInfo(licenses=True)
		self._available_modules = licensing_info["available_modules"]

		self._module_available.cache_clear()

		for base in Backend.__bases__:
			logger.debug("Init %s", base)
			base.__init__(self)

		if self.server_role == "configserver":
			self._interface = describe_interface(self)
			self._interface_list = [self._interface[name].as_dict() for name in sorted(self._interface.keys())]

	def __str__(self) -> str:
		return f"{self.__class__.__name__}({id(self)})"

	__repr__ = __str__

	def _config_server_init(self) -> None:
		self._mysql.connect()

		hosts = self._mysql.get_objects(
			table="HOST",
			object_type=OpsiDepotserver,
			ace=[],
			return_type="object",
			attributes=["id", "opsiHostKey"],
			filter={"type": "OpsiDepotserver", "id": self._depot_id},
		)
		if hosts:
			self._opsi_host_key = hosts[0].opsiHostKey
			if self._opsi_host_key:
				secret_filter.add_secrets(self._opsi_host_key)
		else:
			logger.info("Configserver %r not found in backend", self._depot_id)

	def _create_jsonrpc_instance_methods(self) -> None:
		if self._interface_list is None:
			raise ValueError("No interface specification present for _create_jsonrpc_instance_methods")

		for method in self._interface_list:
			try:
				method_name = method["name"]
				method_interface = MethodInterface(**method)
				if method_interface.deprecated and not config.provide_deprecated_methods:
					continue

				self._interface[method_name] = method_interface

				if method_name.startswith(("depot_", "dhcpd_", "opsipxeconfd_", "network_", "workbench_")) or method_name in (
					"backend_exit",
					"backend_getInterface",
					"jsonrpc_getSessionId",
				):
					continue

				logger.debug("Creating instance method: %s", method_name)

				args = method["args"]
				varargs = method["varargs"]
				keywords = method["keywords"]
				defaults = method["defaults"]

				arg_list = []
				call_list = []
				for i, argument in enumerate(args):
					if argument == "self":
						continue

					if isinstance(defaults, (tuple, list)) and len(defaults) + i >= len(args):
						default = defaults[len(defaults) - len(args) + i]
						if isinstance(default, str):
							default = f"{default!r}".replace('"', "'")
						arg_list.append(f"{argument}={default}")
					else:
						arg_list.append(argument)
					call_list.append(argument)

				if varargs:
					for vararg in varargs:
						arg_list.append(f"*{vararg}")
						call_list.append(vararg)

				if keywords:
					arg_list.append(f"**{keywords}")
					call_list.append(keywords)

				arg_string = ", ".join(arg_list)
				call_string = ", ".join(call_list)

				logger.trace("%s: arg string is: %s", method_name, arg_string)
				logger.trace("%s: call string is: %s", method_name, call_string)
				loc: dict[str, Any] = {}
				exec(  # noqa: S102
					f"def {method_name}(self, {arg_string}):\n"
					'	with server_timing("jsonrpc_forward"):\n'
					f'		return self._service_client.jsonrpc(method="{method_name}", params=[{call_string}])\n',
					None,
					loc,
				)
				func = loc[method_name]
				func.rpc_interface = self._interface[method_name]
				setattr(self, method_name, MethodType(func, self))

			except Exception as err:
				logger.critical("Failed to create instance method '%s': %s", method, err, exc_info=True)

	def _depot_server_init(self) -> None:
		self._service_client = get_service_client("backend")
		self._interface_list = self._service_client.jsonrpc(method="backend_getInterface")
		self._create_jsonrpc_instance_methods()

	@contextmanager
	def events_disabled(self) -> Generator[None]:
		events_enabled = self.events_enabled
		self.events_enabled = False
		try:
			yield
		finally:
			self.events_enabled = events_enabled

	@property
	def server_role(self) -> str | None:
		return self._server_role

	def shutdown(self) -> None:
		self._shutting_down = True
		with self.events_disabled():
			for base in self.__class__.__bases__:
				for method in base.__dict__.values():
					if callable(method) and hasattr(method, "backend_event_shutdown"):
						method(self)
		if self.server_role == "depotserver":
			stop_service_clients()

	def reload_config(self) -> None:
		self._dhcpd_control_reload_config()
		self._read_host_control_config_file()
		self._read_monitoring_config_file()
		self._read_opsipxeconfd_control_config_file()

	def _read_acl_file(self) -> None:
		pass

	def _get_ace(self, method: str) -> list[RPCACE]:
		return []

	def _check_role(self, *required_roles: str) -> None:
		return None

	def _get_client_id(self) -> str | None:
		return None

	def _filter_client_ids_by_acl(self, method: str, client_ids: list[str]) -> list[str]:
		"""Return the subset of `client_ids` the caller may read according to the ACL of `method`."""
		try:
			allowed_client_ids = self._mysql.get_allowed_client_ids(self._get_ace(method))
		except BackendPermissionDeniedError:
			return []
		if allowed_client_ids is None:
			return list(client_ids)
		return [client_id for client_id in client_ids if client_id in allowed_client_ids]

	@lru_cache  # noqa: B019 - Backend is a long-lived singleton, no memory leak.
	def _module_available(self, module: str) -> bool:
		return module in self._available_modules

	def _assert_module(self, module: str) -> None:
		if app.app_state.type == "maintenance":
			# Do not check in maintenance mode (backup / restore)
			return
		if not self._module_available(module):
			raise BackendModuleDisabledError(
				f"This feature is not available, the module {module!r} must be licensed. Please check your OPSI licenses."
			)

	def _get_responsible_depot_id(self, client_id: str) -> str | None:
		"""This method returns the depot a client is assigned to."""
		try:
			return self.configState_getClientToDepotserver(clientIds=[client_id])[0]["depotId"]
		except IndexError, KeyError:
			return None

	def _send_messagebus_event(self, event: str, data: dict[str, Any]) -> None:
		if not self.events_enabled or not self._messagebus_user_id:
			return
		if not event:
			raise ValueError("Event must not be empty")
		sync_send_message(
			EventMessage(
				sender=self._messagebus_user_id,
				channel=f"event:{event}",
				event=event,
				data=data,
			)
		)

	def _send_messagebus_events(self, event: str, data: list[dict[str, Any]]) -> None:
		"""Send one event per entry of data, with one redis roundtrip."""
		if not self.events_enabled or not self._messagebus_user_id:
			return
		if not event:
			raise ValueError("Event must not be empty")
		sync_send_messages(
			[EventMessage(sender=self._messagebus_user_id, channel=f"event:{event}", event=event, data=entry) for entry in data]
		)

	def _execute_rpc_on_depot(self, depot_id: str, method: str, params: list[Any] | None = None) -> None:
		logger.info("Executing RPC method %r on depot %r", method, depot_id)
		worker = Worker.get_instance()
		jsonrpc_request = JSONRPCRequestMessage(
			sender=get_user_id_for_service_worker(worker.id),
			channel=f"service:depot:{depot_id}:jsonrpc",
			expires=messagebus_timestamp(30),
			method=method,
			params=tuple(serialize(params) or []),
		)
		sync_send_message(jsonrpc_request)

	def get_method_interface(self, method: str) -> MethodInterface | None:
		return self._interface.get(method)

	def get_interface(self) -> list[dict[str, Any]]:
		return self._interface_list

	async def async_call(self, method: str, **kwargs: Any) -> Any:
		return await run_in_threadpool(getattr(self, method), **kwargs)


class UnprotectedBackend(Backend):
	def _get_ace(self, method: str) -> list[RPCACE]:
		return [RPCACE_ALLOW_ALL]

	def _check_role(self, *required_roles: str) -> None:
		return None

	def _get_client_id(self) -> str | None:
		return None


class ProtectedBackend(Backend):
	def __init__(self) -> None:
		super().__init__()
		if not self._acl:
			self._read_acl_file()

	def reload_config(self) -> None:
		super().reload_config()
		self._read_acl_file()

	def _read_acl_file(self) -> None:
		self._acl = {}
		acl = read_acl_file(config.acl_file)
		for method_name in list(self._interface):
			self._acl[method_name] = []
			re_pattern = ""
			for ace in acl:
				if ace.method_re.match(method_name):
					if not re_pattern:
						re_pattern = ace.method_re.pattern
					elif re_pattern != ace.method_re.pattern:
						# Only use first match from acl config
						break
					self._acl[method_name].append(ace)

	def _get_ace(self, method: str) -> list[RPCACE]:
		"""
		Get list of ACEs.
		"""
		if acl_bypassed():
			return []

		if not self._acl:
			return []

		session = contextvar_client_session.get()
		if not session:
			raise BackendPermissionDeniedError("Invalid session")

		if not session.authenticated:
			raise BackendPermissionDeniedError("Not authenticated")

		user_type = session.user_type
		if not user_type:
			raise BackendPermissionDeniedError("Invalid user type")

		ace_list = []
		for ace in self._acl.get(method, []):
			logger.trace("Checking %r for method %r (username=%r, user_type=%r)", ace, method, session.username, user_type)
			if ace.type == "all":
				ace_list.append(ace)
			elif user_type == "user":
				if ace.type == "sys_user":
					if not ace.id or ace.id == session.username:
						ace_list.append(ace)
				elif ace.type == "sys_group" and (not ace.id or ace.id in session.user_groups):
					ace_list.append(ace)
			elif user_type == "agent":
				if ace.type == "opsi_agent" and (not ace.id or ace.id == session.username):
					ace_list.append(ace)
			elif ace.type == "self" and user_type in ("client", "depot"):
				# Create a copy, the ACE is shared between concurrent requests and must not be modified
				ace_list.append(replace(ace, id=session.username))
			elif user_type == "client" and ace.type == "opsi_client" or user_type == "depot" and ace.type == "opsi_depotserver":  # noqa: SIM102
				if not ace.id or ace.id == session.username:
					ace_list.append(ace)

		if ace_list:
			logger.debug("Matching ACEs for method %r (username=%r, user_type=%r): %s", method, session.username, user_type, ace_list)
			return ace_list

		logger.info("No macthing ACEs for method %r (username=%r, acl-file=%r)", method, session.username, config.acl_file)
		raise BackendPermissionDeniedError(f"No permission for method {method!r}")

	def _check_role(self, *required_roles: str) -> None:
		"""Succeed if the session has at least one of the roles `admin` or `agent`."""
		session = contextvar_client_session.get()
		if not session:
			raise BackendPermissionDeniedError("Invalid session")

		for role in required_roles:
			if role not in ("admin", "agent"):
				raise ValueError(f"Invalid role {role!r}")

		if "admin" in required_roles and session.is_admin:
			return
		if "agent" in required_roles and session.user_type == "agent":
			return
		raise BackendPermissionDeniedError("Insufficient permissions")

	def _get_client_id(self) -> str | None:
		session = contextvar_client_session.get()
		if not session:
			raise BackendPermissionDeniedError("Invalid session")

		if session.host_type != "OpsiClient":
			return None

		if not session.host_id:
			raise BackendPermissionDeniedError("Invalid host id")

		return session.host_id
