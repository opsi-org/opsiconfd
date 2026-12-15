# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.backend.rpc.config_state
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any, Protocol

from opsi.exception import BackendPermissionDeniedError
from opsi.opsi.service.model.object import AuditLogEventType, ConfigState, Host, ProductOnDepot
from opsi.opsi.service.model.type import (
	to_bool,
	to_host_id_list,
	to_list,
	to_object_class_list,
	to_object_id_list,
	to_product_id_list,
	to_string_list,
)

from opsiconfd import contextvar_client_session
from opsiconfd.audit_log import audit_log_event_enabled, config_audit_log
from opsiconfd.backend.auth import RPCACE
from opsiconfd.config import get_configserver_id
from opsiconfd.logging import logger

from . import rpc_method

if TYPE_CHECKING:
	from .protocol import BackendProtocol, IdentType


CLIENT_READ_ONLY_CONFIG_IDS = ("monitoring.host_name",)
CLIENT_DEPOT_CONFIG_ID = "clientconfig.depot.id"
DEPOT_HOST_TYPES = ("OpsiDepotserver", "OpsiConfigserver")


class RPCConfigStateMixin(Protocol):
	def _configState_check_client_write_allowed(self: BackendProtocol, config_states: list[ConfigState]) -> None:
		"""
		Raise an error if a client tries to write a config state which only administrators may change.

		Args:
			config_states: The config states to be written.

		Raises:
			BackendPermissionDeniedError: If the caller is a client and a protected config state is affected.
		"""
		if not self._get_client_id():
			return
		for config_state in config_states:
			if config_state.configId in CLIENT_READ_ONLY_CONFIG_IDS:
				raise BackendPermissionDeniedError(f"Clients are not allowed to change config {config_state.configId!r}")

	def _configState_values_supplied(self: BackendProtocol, config_state: dict | ConfigState) -> bool:
		if isinstance(config_state, dict):
			return config_state.get("values") is not None
		return config_state.values is not None

	def _configState_to_objects_with_config_audit_candidates(
		self: BackendProtocol,
		configStates: list[dict] | list[ConfigState] | dict | ConfigState,
	) -> tuple[list[ConfigState], list[ConfigState]]:
		raw_config_states = to_list(configStates)
		values_supplied = [self._configState_values_supplied(config_state) for config_state in raw_config_states]
		config_states = to_object_class_list(raw_config_states, ConfigState)
		self._configState_check_client_write_allowed(config_states)
		return config_states, [config_state for config_state, supplied in zip(config_states, values_supplied) if supplied]

	def _configState_audit_config_value_set(self: BackendProtocol, config_states: list[ConfigState]) -> None:
		if not config_states:
			return

		session = contextvar_client_session.get()
		if not audit_log_event_enabled(AuditLogEventType.CONFIG_VALUE_SET, session.user_type if session else None):
			return

		object_ids = sorted({config_state.objectId for config_state in config_states})
		client_ids = set(self.host_getIdents(returnType="str", type="OpsiClient", id=object_ids))
		depot_ids = set(self.host_getIdents(returnType="str", type="OpsiDepotserver", id=object_ids))

		audit_logs = []
		for config_state in config_states:
			host_id = config_state.objectId
			scope: str | None = None
			if host_id in client_ids:
				scope = "client"
			elif host_id in depot_ids:
				scope = "depot"

			if scope is None:
				continue

			audit_logs.append(
				config_audit_log(
					event_type=AuditLogEventType.CONFIG_VALUE_SET,
					scope=scope,
					config_id=config_state.configId,
					new_value=config_state.values,
					session=session,
					host_id=host_id,
				)
			)

		if not audit_logs:
			return

		try:
			self.auditLog_bulkInsertObjects(audit_logs)
		except Exception as err:
			logger.error("Failed to write Config ConfigState audit log: %s", err, exc_info=True)

	def _configState_audit_config_value_deleted(self: BackendProtocol, config_states: list[ConfigState]) -> None:
		if not config_states:
			return

		session = contextvar_client_session.get()
		if not audit_log_event_enabled(AuditLogEventType.CONFIG_VALUE_DELETED, session.user_type if session else None):
			return

		object_ids = sorted({config_state.objectId for config_state in config_states})
		client_ids = set(self.host_getIdents(returnType="str", type="OpsiClient", id=object_ids))
		depot_ids = set(self.host_getIdents(returnType="str", type="OpsiDepotserver", id=object_ids))

		audit_logs = []
		for config_state in config_states:
			host_id = config_state.objectId
			scope: str | None = None
			if host_id in client_ids:
				scope = "client"
			elif host_id in depot_ids:
				scope = "depot"

			if scope is None:
				continue

			audit_logs.append(
				config_audit_log(
					event_type=AuditLogEventType.CONFIG_VALUE_DELETED,
					scope=scope,
					config_id=config_state.configId,
					new_value=None,
					session=session,
					host_id=host_id,
				)
			)

		if not audit_logs:
			return

		try:
			self.auditLog_bulkInsertObjects(audit_logs)
		except Exception as err:
			logger.error("Failed to write Config ConfigState audit log: %s", err, exc_info=True)

	def _configState_getHostTypes(self: BackendProtocol, **filter: Any) -> dict[str, str]:
		"""Get the types of the hosts matching the filter with a single query. The ACL of host_getObjects is applied."""
		hosts = self._mysql.get_objects(
			table="HOST", object_type=Host, ace=self._get_ace("host_getObjects"), attributes=["type"], filter=filter
		)
		return {host.id: host.getType() for host in hosts}

	def _configState_getValues(
		self: BackendProtocol,
		config_ids: list[str] | str | None = None,
		object_ids: list[str] | str | None = None,
		with_defaults: bool = True,
		host_types: dict[str, str] | None = None,
	) -> dict[str, dict[str, list[Any]]]:
		"""
		Get the config values of the objects.

		With `with_defaults` the default values of the configs are used and
		clients inherit the config states of their depot (or of the configserver).

		:param host_types: The types of the existing hosts of `object_ids` (all hosts if `object_ids` is empty),
		if the caller already knows them. Saves a query.
		"""
		config_ids = to_string_list(config_ids or [])
		# object_ids can contain depot IDs!
		object_ids = to_object_id_list(object_ids or [])

		res: dict[str, dict[str, list[Any]]] = defaultdict(lambda: defaultdict(list))
		# Config states of objects which are only needed to resolve the values of the depots
		depot_only_ids: set[str] = set()
		config_states: list[ConfigState] | None = None
		if with_defaults:
			if host_types is None:
				host_types = self._configState_getHostTypes(id=object_ids)
			all_depot_ids = {host_id for host_id, host_type in host_types.items() if host_type in DEPOT_HOST_TYPES}
			client_ids = [object_id for object_id in object_ids if object_id not in all_depot_ids]
			configserver_id = get_configserver_id()
			defaults = {c.id: c.defaultValues for c in self.config_getObjects(id=config_ids)}
			res = {host_id: defaults.copy() for host_id in host_types}
			if not object_ids or client_ids:
				client_id_to_depot_id = {
					ctd.objectId: (ctd.values or [None])[0]
					for ctd in self._configState_getObjects(objectId=client_ids, configId=CLIENT_DEPOT_CONFIG_ID)
				}
				depot_ids = list(set(client_id_to_depot_id.values()))
				if configserver_id not in depot_ids:
					depot_ids.append(configserver_id)
				# One query for the config states of the depots and of the objects
				depot_only_ids = set(depot_ids) - set(object_ids) if object_ids else set()
				config_states = self._configState_getObjects(configId=config_ids, objectId=[*depot_ids, *object_ids] if object_ids else [])

				depot_values: dict[str, dict[str, list[Any]]] = defaultdict(lambda: defaultdict(list))
				for config_state in config_states:
					if config_state.objectId in depot_ids:
						depot_values[config_state.objectId][config_state.configId] = config_state.values or []

				for host_id, host_type in host_types.items():
					if host_type != "OpsiClient":
						continue
					depot_id = client_id_to_depot_id.get(host_id) or configserver_id
					if depot_id and depot_id in depot_values:
						for cid, value in depot_values[depot_id].items():
							res[host_id][cid] = value

		if config_states is None:
			config_states = self._configState_getObjects(configId=config_ids, objectId=object_ids)
		for config_state in config_states:
			if config_state.objectId in depot_only_ids:
				continue
			res[config_state.objectId][config_state.configId] = config_state.values or []

		return res

	@rpc_method(check_acl=False)
	def configState_getValues(
		self: BackendProtocol,
		config_ids: list[str] | str | None = None,
		object_ids: list[str] | str | None = None,
		with_defaults: bool = True,
	) -> dict[str, dict[str, list[Any]]]:
		if client_id := self._get_client_id():
			object_ids = [client_id]
		return self._configState_getValues(config_ids=config_ids, object_ids=object_ids, with_defaults=with_defaults)

	def configState_bulkInsertObjects(self: BackendProtocol, configStates: list[dict] | list[ConfigState]) -> None:
		self._mysql.bulk_insert_objects(table="CONFIG_STATE", objs=configStates)  # ty: ignore[invalid-argument-type]

	@rpc_method(check_acl=False)
	def configState_insertObject(self: BackendProtocol, configState: dict | ConfigState) -> None:
		ace = self._get_ace("configState_insertObject")
		config_states, audit_candidates = self._configState_to_objects_with_config_audit_candidates(configState)
		configState = config_states[0]
		self._mysql.insert_object(table="CONFIG_STATE", obj=configState, ace=ace, create=True, set_null=True)
		if audit_candidates:
			self._configState_audit_config_value_set(audit_candidates)
		if not self.events_enabled:
			return
		self._send_messagebus_event("configState_created", data=configState.getIdent("dict"))  # ty: ignore[invalid-argument-type]
		self.opsipxeconfd_config_states_updated(configState)
		self.dhcpd_control_config_states_updated(configState)

	@rpc_method(check_acl=False)
	def configState_updateObject(self: BackendProtocol, configState: dict | ConfigState) -> None:
		ace = self._get_ace("configState_updateObject")
		config_states, audit_candidates = self._configState_to_objects_with_config_audit_candidates(configState)
		configState = config_states[0]
		self._mysql.insert_object(table="CONFIG_STATE", obj=configState, ace=ace, create=False, set_null=False)
		if audit_candidates:
			self._configState_audit_config_value_set(audit_candidates)
		if not self.events_enabled:
			return
		self._send_messagebus_event("configState_updated", data=configState.getIdent("dict"))  # ty: ignore[invalid-argument-type]
		self.opsipxeconfd_config_states_updated(configState)
		self.dhcpd_control_config_states_updated(configState)

	@rpc_method(check_acl=False)
	def configState_createObjects(self: BackendProtocol, configStates: list[dict] | list[ConfigState] | dict | ConfigState) -> None:
		ace = self._get_ace("configState_createObjects")

		configStates, audit_candidates = self._configState_to_objects_with_config_audit_candidates(configStates)
		newConfigStates = [configState for configState in configStates if configState.values != [None]]
		if len(newConfigStates) != len(configStates):
			logger.warning("Removed %d [null] values from configStates", len(configStates) - len(newConfigStates))
		configStates = newConfigStates
		audit_candidates = [config_state for config_state in audit_candidates if config_state.values != [None]]
		if not configStates:
			return

		with self._mysql.session() as session:
			for config_state in configStates:
				self._mysql.insert_object(table="CONFIG_STATE", obj=config_state, ace=ace, create=True, set_null=True, session=session)

		if audit_candidates:
			self._configState_audit_config_value_set(audit_candidates)

		if not self.events_enabled:
			return
		for configState in configStates:
			self._send_messagebus_event("configState_created", data=configState.getIdent("dict"))  # ty: ignore[invalid-argument-type]
		self.opsipxeconfd_config_states_updated(configStates)
		self.dhcpd_control_config_states_updated(configStates)

	@rpc_method(check_acl=False)
	def configState_updateObjects(self: BackendProtocol, configStates: list[dict] | list[ConfigState] | dict | ConfigState) -> None:
		ace = self._get_ace("configState_updateObjects")

		configStates, audit_candidates = self._configState_to_objects_with_config_audit_candidates(configStates)
		newConfigStates = [configState for configState in configStates if configState.values != [None]]
		if len(newConfigStates) != len(configStates):
			logger.warning("Removed %d [null] values from configStates", len(configStates) - len(newConfigStates))
		configStates = newConfigStates
		audit_candidates = [config_state for config_state in audit_candidates if config_state.values != [None]]
		if not configStates:
			return

		with self._mysql.session() as session:
			for config_state in configStates:
				self._mysql.insert_object(table="CONFIG_STATE", obj=config_state, ace=ace, create=True, set_null=False, session=session)

		if audit_candidates:
			self._configState_audit_config_value_set(audit_candidates)

		if not self.events_enabled:
			return
		for configState in configStates:
			self._send_messagebus_event("configState_updated", data=configState.getIdent("dict"))  # ty: ignore[invalid-argument-type]
		self.opsipxeconfd_config_states_updated(configStates)
		self.dhcpd_control_config_states_updated(configStates)

	def _configState_getObjects(
		self: BackendProtocol, ace: list[RPCACE] | None = None, attributes: list[str] | None = None, **filter: Any
	) -> list[ConfigState]:
		return self._mysql.get_objects(table="CONFIG_STATE", ace=ace or [], object_type=ConfigState, attributes=attributes, filter=filter)

	@rpc_method(check_acl=False)
	def configState_getObjects(self: BackendProtocol, attributes: list[str] | None = None, **filter: Any) -> list[ConfigState]:
		return self._configState_getObjects(ace=self._get_ace("configState_getObjects"), attributes=attributes, **filter)

	@rpc_method(deprecated=True, alternative_method="configState_getObjects", check_acl=False)
	def configState_getHashes(self: BackendProtocol, attributes: list[str] | None = None, **filter: Any) -> list[dict]:
		ace = self._get_ace("configState_getObjects")
		return self._mysql.get_objects(
			table="CONFIG_STATE", object_type=ConfigState, ace=ace, return_type="dict", attributes=attributes, filter=filter
		)

	@rpc_method(check_acl=False)
	def configState_getIdents(
		self: BackendProtocol,
		returnType: IdentType = "str",
		**filter: Any,
	) -> list[str] | list[dict] | list[list] | list[tuple]:
		ace = self._get_ace("configState_getObjects")
		return self._mysql.get_idents(table="CONFIG_STATE", object_type=ConfigState, ace=ace, ident_type=returnType, filter=filter)

	@rpc_method(check_acl=False)
	def configState_deleteObjects(self: BackendProtocol, configStates: list[dict] | list[ConfigState] | dict | ConfigState) -> None:
		if not configStates:
			return
		ace = self._get_ace("configState_deleteObjects")
		self._mysql.delete_objects(table="CONFIG_STATE", object_type=ConfigState, obj=configStates, ace=ace)
		if not self.events_enabled:
			return
		configStates = to_object_class_list(configStates, ConfigState)
		self._configState_audit_config_value_deleted(configStates)
		for configState in configStates:
			self._send_messagebus_event("configState_deleted", data=configState.getIdent("dict"))  # ty: ignore[invalid-argument-type]
		self.opsipxeconfd_config_states_deleted(configStates)

	@rpc_method(check_acl=False)
	def configState_create(self: BackendProtocol, configId: str, objectId: str, values: list[Any] | None = None) -> None:
		_hash = locals()
		del _hash["self"]
		self.configState_createObjects(ConfigState.fromHash(_hash))

	@rpc_method(check_acl=False)
	def configState_delete(self: BackendProtocol, configId: list[str] | str, objectId: list[str] | str) -> None:
		idents = self.configState_getIdents(returnType="dict", configId=configId, objectId=objectId)
		if idents:
			self.configState_deleteObjects(idents)

	@rpc_method(check_acl=False)
	def configState_getClientToDepotserver(
		self: BackendProtocol,
		depotIds: list[str] | None = None,
		clientIds: list[str] | None = None,
		masterOnly: bool = True,
		productIds: list[str] | None = None,
	) -> list[dict[str, Any]]:
		"""
		Get a mapping of client and depots.

		:param depotIds: Limit the search to the specified depot ids.
		If nothing is given all depots are taken into account.
		:type depotIds: [str, ]
		:param clientIds: Limit the search to the specified client ids.
		If nothing is given all depots are taken into account.
		:type clientIds: [str, ]
		:param masterOnly: If this is set to `True` only master depots are taken into account.
		:type masterOnly: bool
		:param productIds: Limit the data to the specified products if
		alternative depots are to be taken into account.
		:type productIds: [str,]
		:return: A list of dicts containing the keys `depotId` and
		`clientId` that belong to each other. If alternative depots are taken into the IDs of
		these depots are to be found in the list behind `alternativeDepotIds`.
		The key does always exist but may be empty.
		:rtype: [{"depotId": str, "alternativeDepotIds": [str, ], "clientId": str},]
		"""
		depotIds = to_host_id_list(depotIds or [])
		clientIds = to_host_id_list(clientIds or [])
		productIds = to_product_id_list(productIds or [])

		# Depots and the configserver, with a single query
		depot_types = self._configState_getHostTypes(type="OpsiDepotserver")
		config_server_id = [host_id for host_id, host_type in depot_types.items() if host_type == "OpsiConfigserver"][0]  # noqa: RUF015

		selected_depot_ids = {host_id for host_id in depot_types if not depotIds or host_id in depotIds}
		if not selected_depot_ids:
			return []

		client_types = self._configState_getHostTypes(type="OpsiClient", id=clientIds)
		if not client_types:
			return []
		# Insertion ordered set, clients are removed when the depot is known
		remaining_client_ids = dict.fromkeys(client_types)

		# Clients which are not able to read the config states of other clients get the values of their own
		value_client_id = self._get_client_id()
		values = self._configState_getValues(
			config_ids=[CLIENT_DEPOT_CONFIG_ID],
			object_ids=[value_client_id] if value_client_id else list(client_types),
			host_types=None if value_client_id else client_types,
		)

		used_depot_ids = set()
		result = []

		for client_id, configs in values.items():
			try:
				depotId = configs[CLIENT_DEPOT_CONFIG_ID][0]
				if not depotId:
					raise IndexError("Missing value")
			except KeyError, IndexError:
				logger.error("No depot server configured for client %s", client_id)
				continue

			if client_id not in remaining_client_ids:
				raise ValueError(f"Client {client_id!r} is not in the list of clients")
			del remaining_client_ids[client_id]
			if depotId not in selected_depot_ids:
				continue

			used_depot_ids.add(depotId)
			result.append({"depotId": depotId, "clientId": client_id, "alternativeDepotIds": []})

		if remaining_client_ids and config_server_id in selected_depot_ids:
			used_depot_ids.add(config_server_id)
			result += [
				{"depotId": config_server_id, "clientId": client_id, "alternativeDepotIds": []} for client_id in remaining_client_ids
			]

		if to_bool(masterOnly):
			return result

		po_depots_by_depot_id_and_product_id: dict[str, dict[str, ProductOnDepot]] = {}
		for pod in self.productOnDepot_getObjects(productId=productIds):
			try:
				po_depots_by_depot_id_and_product_id[pod.depotId][pod.productId] = pod
			except KeyError:
				po_depots_by_depot_id_and_product_id[pod.depotId] = {pod.productId: pod}

		p_hash = {}
		depot_ids_by_product_string: dict[str, list[str]] = defaultdict(list)
		for depotId, productOnDepotsByProductId in po_depots_by_depot_id_and_product_id.items():
			product_string = [
				f"|{productId};{productOnDepotsByProductId[productId].productVersion};{productOnDepotsByProductId[productId].packageVersion}"
				for productId in sorted(productOnDepotsByProductId.keys())
			]

			p_hash[depotId] = "".join(product_string)
			depot_ids_by_product_string[p_hash[depotId]].append(depotId)

		alternative_depot_ids_by_depot_id = {
			used_depot_id: [
				depot_id for depot_id in depot_ids_by_product_string.get(p_hash.get(used_depot_id, ""), []) if depot_id != used_depot_id
			]
			for used_depot_id in used_depot_ids
		}
		for element in result:
			element["alternativeDepotIds"] = list(alternative_depot_ids_by_depot_id[element["depotId"]])

		return result
