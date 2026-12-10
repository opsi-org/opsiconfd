# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test opsiconfd.backend.rpc.obj_config_state
"""

from collections import defaultdict
from collections.abc import Generator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from opsi.opsi.service.model.object import (
	ConfigState,
	LocalbootProduct,
	OpsiClient,
	OpsiDepotserver,
	ProductOnDepot,
	UnicodeConfig,
)
from opsi.opsi.service.model.type import (
	to_bool,
	to_host_id_list,
	to_object_id_list,
	to_product_id_list,
	to_string_list,
)

from opsiconfd.backend.mysql import MySQLSession
from opsiconfd.backend.rpc.main import ProtectedBackend, UnprotectedBackend
from opsiconfd.config import get_configserver_id
from tests.utils import (  # noqa: F401
	ADMIN_PASS,
	ADMIN_USER,
	OpsiconfdTestClient,
	backend,
	clean_mysql,
	clean_redis,
	get_config,
	test_client,
)


@pytest.fixture()
def acl_file(tmp_path: Path) -> Generator[Path]:
	_acl_file = tmp_path / "acl.conf"
	data = (
		f"config_getObjects       : sys_user({ADMIN_USER}); opsi_depotserver; opsi_client\n"
		f"configState_getObjects  : sys_user({ADMIN_USER}); self; opsi_depotserver\n"
		f".*                      : sys_user({ADMIN_USER}); opsi_client; opsi_depotserver\n"
	)
	_acl_file.write_text(data=data, encoding="utf-8")
	protected_backend = ProtectedBackend()
	try:
		with get_config({"acl_file": str(_acl_file)}):
			protected_backend._read_acl_file()
		yield _acl_file
	finally:
		# Restore original ACL
		protected_backend._read_acl_file()


def _create_clients_and_depot(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> tuple[list[dict[str, str]], dict[str, str]]:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)

	clients = [
		{
			"type": "OpsiClient",
			"id": "test-backend-rpc-host-1.opsi.test",
			"opsiHostKey": "4587dec5913c501a28560d576768924e",
			"description": "description",
			"notes": "notes",
		},
		{
			"type": "OpsiClient",
			"id": "test-backend-rpc-host-2.opsi.test",
			"opsiHostKey": "7dec5913c501a28545860d576768924a",
			"description": "description",
		},
	]

	depot = {
		"type": "OpsiDepotserver",
		"id": "test-backend-rpc-depot.opsi.test",
		"opsiHostKey": "7dec5913c501a28545860d576768924f",
		"description": "description",
	}

	# Create clients
	res = test_client.jsonrpc20(method="host_createObjects", params=[[clients[0], clients[1], depot]])
	assert "error" not in res

	# Assign client 2 to depot
	client_to_depot = {"configId": "clientconfig.depot.id", "objectId": clients[1]["id"], "values": [depot["id"]]}
	res = test_client.jsonrpc20(method="configState_create", params=client_to_depot)
	assert "error" not in res
	print(res)

	return (clients, depot)


def _create_test_server_config(test_client: OpsiconfdTestClient, config_id: str) -> dict[str, Any]:  # noqa: F811
	# create config on configserver
	server_conf = {
		"id": config_id,
		"description": "bootimage append",
		"possibleValues": ["vga=normal", "acpi=off", "reboot=b"],
		"defaultValues": ["vga=normal"],
		"editable": True,
		"multiValue": True,
	}
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "config_create", "params": server_conf}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	return server_conf


def _set_config_state(
	test_client: OpsiconfdTestClient,  # noqa: F811
	object_id: str,
	config_id: str,
	values: list,
) -> dict[str, Any]:
	# Set config state on depot, client 2 should use this config value
	conf = {"configId": config_id, "objectId": object_id, "values": values}
	res = test_client.jsonrpc20(method="configState_create", params=conf)
	assert "error" not in res
	return conf


def test_config_state_get_values(acl_file: Path, test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)

	# client[0]: test-backend-rpc-host-1.opsi.test (assigned to configserver)
	# client[1]: test-backend-rpc-host-2.opsi.test (assigned to depot)
	# depot: test-backend-rpc-depot.opsi.test
	clients, depot = _create_clients_and_depot(test_client)

	# Create config on configserver
	default_conf = _create_test_server_config(test_client, "test-backend-rpc-obj-config")

	# Both clients should use config default values
	for object_ids in ([clients[0]["id"], clients[1]["id"]], []):
		res = test_client.jsonrpc20(
			method="configState_getValues",
			params={"config_ids": "test-backend-rpc-obj-config", "object_ids": object_ids, "with_defaults": True},
		)
		print(res)
		assert "error" not in res
		for client in clients:
			assert res["result"][client["id"]]["test-backend-rpc-obj-config"] == default_conf["defaultValues"]

	# Test again with client permissions
	for client in clients:
		test_client.reset_cookies()
		test_client.auth = (client["id"], client["opsiHostKey"])

		res = test_client.jsonrpc20(
			method="configState_getValues",
			params={"config_ids": "test-backend-rpc-obj-config", "object_ids": client["id"], "with_defaults": True},
		)
		print(res)
		assert "error" not in res
		assert res["result"][client["id"]]["test-backend-rpc-obj-config"] == default_conf["defaultValues"]

	test_client.reset_cookies()
	test_client.auth = (ADMIN_USER, ADMIN_PASS)

	# Depot should use config default values
	res = test_client.jsonrpc20(
		method="configState_getValues",
		params={"config_ids": "test-backend-rpc-obj-config", "object_ids": [depot["id"]], "with_defaults": True},
	)
	print(res)
	assert "error" not in res
	assert res["result"][depot["id"]]["test-backend-rpc-obj-config"] == default_conf["defaultValues"]

	# Set config state on configserver, client 1 should use this value, client 2 should still use the default value
	server_conf = _set_config_state(test_client, get_configserver_id(), "test-backend-rpc-obj-config", ["acpi=on"])

	res = test_client.jsonrpc20(method="configState_getObjects", params=[[]])
	print(res)

	res = test_client.jsonrpc20(
		method="configState_getValues",
		params={"config_ids": "test-backend-rpc-obj-config", "object_ids": [clients[0]["id"], clients[1]["id"]], "with_defaults": True},
	)
	print(res)
	assert "error" not in res
	assert res["result"][clients[0]["id"]]["test-backend-rpc-obj-config"] == server_conf["values"]
	assert res["result"][clients[1]["id"]]["test-backend-rpc-obj-config"] == default_conf["defaultValues"]

	# Test without filter
	res = test_client.jsonrpc20(
		method="configState_getValues",
		params={"with_defaults": True},
	)
	print(res)
	assert "error" not in res
	assert res["result"][clients[0]["id"]]["test-backend-rpc-obj-config"] == server_conf["values"]
	assert res["result"][clients[1]["id"]]["test-backend-rpc-obj-config"] == default_conf["defaultValues"]
	assert res["result"][depot["id"]]["test-backend-rpc-obj-config"] == default_conf["defaultValues"]
	assert res["result"][get_configserver_id()]["test-backend-rpc-obj-config"] == server_conf["values"]

	# Test again with single object_id and client permissions
	for permission in ("admin", "client"):
		for client in clients:
			print(f"permission={permission}, client={client['id']}")
			test_client.reset_cookies()
			if permission == "admin":
				test_client.auth = (ADMIN_USER, ADMIN_PASS)
			else:
				test_client.auth = (client["id"], client["opsiHostKey"])

			res = test_client.jsonrpc20(
				method="configState_getValues",
				params={"config_ids": "test-backend-rpc-obj-config", "object_ids": client["id"], "with_defaults": True},
			)
			print(res)
			assert "error" not in res
			if client["id"] == clients[0]["id"]:
				assert res["result"][client["id"]]["test-backend-rpc-obj-config"] == server_conf["values"]
			else:
				assert res["result"][client["id"]]["test-backend-rpc-obj-config"] == default_conf["defaultValues"]

	test_client.reset_cookies()
	test_client.auth = (ADMIN_USER, ADMIN_PASS)

	# Depot should still use the default value, because depots do not inherit config state from configserver
	res = test_client.jsonrpc20(
		method="configState_getValues",
		params={"config_ids": "test-backend-rpc-obj-config", "object_ids": [depot["id"]], "with_defaults": True},
	)
	print(res)
	assert "error" not in res
	assert res["result"][depot["id"]]["test-backend-rpc-obj-config"] == default_conf["defaultValues"]

	# Set config state on depot, client 2 should use this config value
	depot_conf = _set_config_state(test_client, depot["id"], "test-backend-rpc-obj-config", ["acpi=off"])
	default_conf2 = _create_test_server_config(test_client, "test-backend-rpc-obj-config2")

	res = test_client.jsonrpc20(
		method="configState_getValues",
		params={"config_ids": "test-backend-rpc-obj-config", "object_ids": [clients[0]["id"], clients[1]["id"]], "with_defaults": True},
	)
	print(res)
	assert "error" not in res
	assert res["result"][clients[0]["id"]]["test-backend-rpc-obj-config"] == server_conf["values"]
	assert res["result"][clients[1]["id"]]["test-backend-rpc-obj-config"] == depot_conf["values"]

	res = test_client.jsonrpc20(
		method="configState_getValues", params={"config_ids": [], "object_ids": [clients[0]["id"], clients[1]["id"]], "with_defaults": True}
	)
	print(res)
	assert "error" not in res
	assert res["result"][clients[0]["id"]]["test-backend-rpc-obj-config"] == server_conf["values"]
	assert res["result"][clients[0]["id"]]["test-backend-rpc-obj-config2"] == default_conf2["defaultValues"]
	assert res["result"][clients[1]["id"]]["test-backend-rpc-obj-config"] == depot_conf["values"]
	assert res["result"][clients[1]["id"]]["test-backend-rpc-obj-config2"] == default_conf2["defaultValues"]

	# Test again with single object_id and client permissions
	for permission in ("admin", "client"):
		for client in clients:
			print(f"permission={permission}, client={client['id']}")
			test_client.reset_cookies()
			if permission == "admin":
				test_client.auth = (ADMIN_USER, ADMIN_PASS)
			else:
				test_client.auth = (client["id"], client["opsiHostKey"])

			res = test_client.jsonrpc20(
				method="configState_getValues",
				params={
					"config_ids": ["test-backend-rpc-obj-config*"],
					"object_ids": [clients[0]["id"], clients[1]["id"]],
					"with_defaults": True,
				},
			)
			print(res)
			assert "error" not in res
			if client["id"] == clients[0]["id"]:
				assert res["result"][clients[0]["id"]]["test-backend-rpc-obj-config"] == server_conf["values"]
				assert res["result"][clients[0]["id"]]["test-backend-rpc-obj-config2"] == default_conf2["defaultValues"]
				# Client should only have access to self config state
				if permission == "admin":
					assert clients[1]["id"] in res["result"]
				else:
					assert clients[1]["id"] not in res["result"]
			else:
				assert res["result"][clients[1]["id"]]["test-backend-rpc-obj-config"] == depot_conf["values"]
				assert res["result"][clients[1]["id"]]["test-backend-rpc-obj-config2"] == default_conf2["defaultValues"]
				# Client should only have access to self config state
				if permission == "admin":
					assert clients[0]["id"] in res["result"]
				else:
					assert clients[0]["id"] not in res["result"]

	# Set config values for clients, clients should use this value
	test_client.reset_cookies()
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	client_conf1 = {"configId": "test-backend-rpc-obj-config", "objectId": clients[0]["id"], "values": ["reboot=b"]}
	res = test_client.jsonrpc20(method="configState_create", params=client_conf1)
	print(res)
	assert "error" not in res

	client_conf2 = {"configId": "test-backend-rpc-obj-config", "objectId": clients[1]["id"], "values": ["reboot=b"]}
	res = test_client.jsonrpc20(method="configState_create", params=client_conf2)
	print(res)
	assert "error" not in res

	res = test_client.jsonrpc20(
		method="configState_getValues",
		params={"config_ids": "test-backend-rpc-obj-config", "object_ids": [clients[0]["id"], clients[1]["id"]], "with_defaults": True},
	)
	print(res)
	assert "error" not in res
	assert res["result"][clients[0]["id"]]["test-backend-rpc-obj-config"] == client_conf2["values"]
	assert res["result"][clients[1]["id"]]["test-backend-rpc-obj-config"] == client_conf2["values"]

	# delete all config states client should use server default again
	res = test_client.jsonrpc20(method="configState_deleteObjects", params=[[depot_conf, client_conf1, client_conf2, server_conf]])
	print(res)
	assert "error" not in res

	res = test_client.jsonrpc20(
		method="configState_getValues",
		params={"config_ids": "test-backend-rpc-obj-config", "object_ids": [clients[0]["id"], clients[1]["id"]], "with_defaults": True},
	)
	print(res)
	assert "error" not in res
	for client in clients:
		assert res["result"][client["id"]]["test-backend-rpc-obj-config"] == default_conf["defaultValues"]


def test_cs_get_values_rename_depot(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)

	clients, depot = _create_clients_and_depot(test_client)

	_create_test_server_config(test_client, "test-backend-rpc-obj-config")

	# Set config state on depot, client 2 should use this config value
	depot_conf = _set_config_state(test_client, depot["id"], "test-backend-rpc-obj-config", ["acpi=off"])

	# renmame depot, new config state should exist, client 2 should use value from depot
	new_depot_id = "new-depot-id.opsi.test"
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "host_renameOpsiDepotserver", "params": [depot["id"], new_depot_id]}
	res = test_client.post("/rpc", json=rpc).json()
	print(res)
	assert "error" not in res

	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "configState_getObjects",
		"params": [[], {"objectId": new_depot_id, "configId": depot_conf["configId"]}],
	}
	res = test_client.post("/rpc", json=rpc).json()
	print(res)
	assert "error" not in res
	assert res["result"][0]["configId"] == depot_conf["configId"]
	assert res["result"][0]["values"] == depot_conf["values"]

	params = {"config_ids": "test-backend-rpc-obj-config", "object_ids": [clients[0]["id"], clients[1]["id"]], "with_defaults": True}
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "configState_getValues", "params": params}
	res = test_client.post("/rpc", json=rpc).json()
	print(res)
	assert "error" not in res
	assert res["result"][clients[0]["id"]]["test-backend-rpc-obj-config"] == ["vga=normal"]
	assert res["result"][clients[1]["id"]]["test-backend-rpc-obj-config"] == ["acpi=off"]


def test_configState_getClientToDepotserver(backend: UnprotectedBackend) -> None:  # noqa: F811
	depot1 = OpsiDepotserver(id="test-config-state-depot-1.opsi.test")
	client1 = OpsiClient(id="test-config-state-client-1.opsi.test")
	client2 = OpsiClient(id="test-config-state-client-2.opsi.test")

	server_id = backend.host_getIdents(type="OpsiConfigserver")[0]

	backend.host_createObjects([depot1, client1, client2])

	for depot_ids in server_id, [server_id], [], None:
		client_to_depots = backend.configState_getClientToDepotserver(depotIds=depot_ids)
		assert len(client_to_depots) == 2
		for client_to_depot in client_to_depots:
			assert client_to_depot["depotId"] == server_id
			assert client_to_depot["clientId"] in (client1.id, client2.id)

	client_to_depots = backend.configState_getClientToDepotserver(clientIds=client1.id)
	assert len(client_to_depots) == 1
	assert client_to_depots[0]["depotId"] == server_id
	assert client_to_depots[0]["clientId"] == client1.id

	client_to_depots = backend.configState_getClientToDepotserver(depotIds=server_id, clientIds=[client1.id])
	assert len(client_to_depots) == 1
	assert client_to_depots[0]["depotId"] == server_id
	assert client_to_depots[0]["clientId"] == client1.id

	client_to_depots = backend.configState_getClientToDepotserver(depotIds=depot1.id)
	assert len(client_to_depots) == 0

	config_state = ConfigState(configId="clientconfig.depot.id", objectId=client1.id, values=[depot1.id])
	backend.configState_createObjects([config_state])

	client_to_depots = backend.configState_getClientToDepotserver(depotIds=depot1.id)
	assert len(client_to_depots) == 1
	assert client_to_depots[0]["depotId"] == depot1.id
	assert client_to_depots[0]["clientId"] == client1.id

	client_to_depots = backend.configState_getClientToDepotserver(depotIds=server_id, clientIds=[client1.id])
	assert len(client_to_depots) == 0

	client_to_depots = backend.configState_getClientToDepotserver(depotIds=server_id, clientIds=[])
	assert len(client_to_depots) == 1
	assert client_to_depots[0]["depotId"] == server_id
	assert client_to_depots[0]["clientId"] == client2.id


def _legacy_configState_getValues(
	backend: Any,  # noqa: F811
	config_ids: list[str] | str | None = None,
	object_ids: list[str] | str | None = None,
	with_defaults: bool = True,
) -> dict[str, dict[str, list[Any]]]:
	"""Reference implementation (before the number of queries was reduced)."""
	config_ids = to_string_list(config_ids or [])
	object_ids = to_object_id_list(object_ids or [])

	res: dict[str, dict[str, list[Any]]] = defaultdict(lambda: defaultdict(list))
	if with_defaults:
		all_depot_ids = backend.host_getIdents(returnType="str", type="OpsiDepotserver")
		client_ids = [object_id for object_id in object_ids if object_id not in all_depot_ids]
		configserver_id = get_configserver_id()
		defaults = {c.id: c.defaultValues for c in backend.config_getObjects(id=config_ids)}
		res = {h: defaults.copy() for h in backend.host_getIdents(returnType="str", id=object_ids)}
		if not object_ids or client_ids:
			client_id_to_depot_id = {
				ctd.objectId: (ctd.values or [None])[0]
				for ctd in backend._configState_getObjects(objectId=client_ids, configId="clientconfig.depot.id")
			}
			depot_values: dict[str, dict[str, list[Any]]] = defaultdict(lambda: defaultdict(list))
			depot_ids = list(set(client_id_to_depot_id.values()))
			if configserver_id not in depot_ids:
				depot_ids.append(configserver_id)
			if depot_ids:
				for config_state in backend._configState_getObjects(configId=config_ids, objectId=depot_ids):
					depot_values[config_state.objectId][config_state.configId] = config_state.values or []

			for host_id in backend.host_getIdents(returnType="str", type="OpsiClient", id=client_ids):
				depot_id = client_id_to_depot_id.get(host_id) or configserver_id
				if depot_id and depot_id in depot_values:
					for cid, value in depot_values[depot_id].items():
						res[host_id][cid] = value

	for config_state in backend._configState_getObjects(configId=config_ids, objectId=object_ids):
		res[config_state.objectId][config_state.configId] = config_state.values or []

	return res


def _legacy_configState_getClientToDepotserver(
	backend: Any,  # noqa: F811
	depotIds: Any = None,
	clientIds: Any = None,
	masterOnly: bool = True,
	productIds: Any = None,
) -> list[dict[str, Any]]:
	"""Reference implementation (before the number of queries was reduced)."""
	depotIds = to_host_id_list(depotIds or [])
	productIds = to_product_id_list(productIds or [])
	config_server_id = backend.host_getIdents(type="OpsiConfigserver")[0]
	depotIds = backend.host_getIdents(type="OpsiDepotserver", id=depotIds)
	if not depotIds:
		return []
	depotIds = set(depotIds)
	clientIds = to_host_id_list(clientIds or [])
	clientIds = backend.host_getIdents(type="OpsiClient", id=clientIds)
	if not clientIds:
		return []

	used_depot_ids = set()
	result = []
	for client_id, configs in _legacy_configState_getValues(backend, config_ids=["clientconfig.depot.id"], object_ids=clientIds).items():
		try:
			depotId = configs["clientconfig.depot.id"][0]
			if not depotId:
				raise IndexError("Missing value")
		except KeyError, IndexError:
			continue
		clientIds.remove(client_id)
		if depotId not in depotIds:
			continue
		used_depot_ids.add(depotId)
		result.append({"depotId": depotId, "clientId": client_id, "alternativeDepotIds": []})

	if clientIds and (not depotIds or config_server_id in depotIds):
		used_depot_ids.add(config_server_id)
		result += [{"depotId": config_server_id, "clientId": client_id, "alternativeDepotIds": []} for client_id in clientIds]

	if to_bool(masterOnly):
		return result

	po_depots_by_depot_id_and_product_id: dict[str, dict[str, ProductOnDepot]] = {}
	for pod in backend.productOnDepot_getObjects(productId=productIds):
		po_depots_by_depot_id_and_product_id.setdefault(pod.depotId, {})[pod.productId] = pod

	p_hash = {}
	for depotId, products in po_depots_by_depot_id_and_product_id.items():
		p_hash[depotId] = "".join(f"|{pid};{products[pid].productVersion};{products[pid].packageVersion}" for pid in sorted(products))

	for used_depot_id in used_depot_ids:
		p_string = p_hash.get(used_depot_id, "")
		alternative_depot_ids = [depotId for (depotId, ps) in p_hash.items() if depotId != used_depot_id and p_string == ps]
		for i, element in enumerate(result):
			if element["depotId"] == used_depot_id:
				result[i]["alternativeDepotIds"] = alternative_depot_ids
	return result


@pytest.fixture()
def depot_assignments(backend: UnprotectedBackend) -> Generator[dict[str, Any]]:  # noqa: F811
	"""Configserver, depots and clients with different kinds of depot assignments, config defaults and config states."""
	server_id = backend.host_getIdents(type="OpsiConfigserver")[0]
	depots = [OpsiDepotserver(id=f"test-c2d-depot-{num}.opsi.test") for num in range(1, 4)]
	clients = [OpsiClient(id=f"test-c2d-client-{num}.opsi.test") for num in range(1, 8)]
	backend.host_createObjects([*depots, *clients])
	backend.config_createObjects(
		[
			UnicodeConfig(id="test.c2d.config", defaultValues=["default"], possibleValues=["default", "a", "b", "c"], editable=True),
			UnicodeConfig(id="test.c2d.other", defaultValues=["other-default"], possibleValues=["other-default", "x"], editable=True),
		]
	)
	depot_config = "clientconfig.depot.id"
	backend.configState_createObjects(
		[
			# Own depot
			ConfigState(configId=depot_config, objectId=clients[0].id, values=[depots[0].id]),
			ConfigState(configId=depot_config, objectId=clients[1].id, values=[depots[1].id]),
			ConfigState(configId=depot_config, objectId=clients[2].id, values=[depots[1].id]),
			# Configserver as explicit depot
			ConfigState(configId=depot_config, objectId=clients[3].id, values=[server_id]),
			# Empty value, falls back to the configserver
			ConfigState(configId=depot_config, objectId=clients[4].id, values=[]),
			# client 6 and 7 have no depot assigned
			# Values of depots and of the configserver are inherited by their clients
			ConfigState(configId="test.c2d.config", objectId=depots[0].id, values=["a"]),
			ConfigState(configId="test.c2d.config", objectId=depots[1].id, values=["b"]),
			ConfigState(configId="test.c2d.config", objectId=server_id, values=["c"]),
			ConfigState(configId="test.c2d.other", objectId=depots[1].id, values=["x"]),
			ConfigState(configId="test.c2d.config", objectId=clients[2].id, values=["own"]),
			ConfigState(configId="test.c2d.other", objectId=clients[6].id, values=[]),
		]
	)
	products = [
		LocalbootProduct(id="test-c2d-product-1", productVersion="1.0", packageVersion="1"),
		LocalbootProduct(id="test-c2d-product-2", productVersion="2.0", packageVersion="1"),
	]
	backend.product_createObjects(products)
	pod = [
		ProductOnDepot(
			productId=product.id, productType="localboot", productVersion=product.productVersion, packageVersion="1", depotId=depot_id
		)
		for depot_id in (depots[0].id, depots[1].id, server_id)
		for product in products
	]
	# depot 3 has a different set of products
	pod.append(
		ProductOnDepot(productId=products[0].id, productType="localboot", productVersion="1.0", packageVersion="1", depotId=depots[2].id)
	)
	backend.productOnDepot_createObjects(pod)
	try:
		yield {"server_id": server_id, "depots": depots, "clients": clients, "products": products}
	finally:
		backend.productOnDepot_deleteObjects(pod)
		backend.product_deleteObjects(products)
		backend.configState_delete(configId=["test.c2d.config", "test.c2d.other", depot_config], objectId="*")
		backend.config_delete(id=["test.c2d.config", "test.c2d.other"])
		backend.host_deleteObjects([*depots, *clients])


def _object_id_combinations(data: dict[str, Any]) -> list[list[str]]:
	depots, clients = data["depots"], data["clients"]
	return [
		[],
		[clients[0].id],
		[clients[5].id],
		[clients[2].id, clients[4].id, clients[5].id],
		[client.id for client in clients],
		[depots[0].id],
		[depots[0].id, data["server_id"]],
		[depots[1].id, clients[1].id, clients[5].id],
		[clients[0].id, "test-c2d-unknown.opsi.test"],
		["test-c2d-unknown.opsi.test"],
	]


@pytest.mark.parametrize(
	"config_ids", [[], ["clientconfig.depot.id"], ["test.c2d.config"], ["test.c2d.*"], ["test.c2d.config", "unknown.config"]]
)
@pytest.mark.parametrize("with_defaults", [True, False])
def test_configState_getValues_same_as_before(
	backend: UnprotectedBackend,  # noqa: F811
	depot_assignments: dict[str, Any],
	config_ids: list[str],
	with_defaults: bool,
) -> None:
	for object_ids in _object_id_combinations(depot_assignments):
		expected = _legacy_configState_getValues(backend, config_ids=config_ids, object_ids=object_ids, with_defaults=with_defaults)
		assert backend._configState_getValues(config_ids=config_ids, object_ids=object_ids, with_defaults=with_defaults) == expected  # ty: ignore[invalid-argument-type]
		assert backend.configState_getValues(config_ids=config_ids, object_ids=object_ids, with_defaults=with_defaults) == expected


@pytest.mark.parametrize("master_only", [True, False])
def test_configState_getClientToDepotserver_same_as_before(
	backend: UnprotectedBackend,  # noqa: F811
	depot_assignments: dict[str, Any],
	master_only: bool,
) -> None:
	depots, clients, server_id = depot_assignments["depots"], depot_assignments["clients"], depot_assignments["server_id"]
	product_ids = [product.id for product in depot_assignments["products"]]
	unknown = "test-c2d-unknown.opsi.test"
	depot_id_combinations = [
		None,
		[],
		[server_id],
		depots[0].id,
		[depots[0].id, depots[1].id],
		[depots[0].id, server_id],
		[unknown],
		[depots[2].id],
	]
	for depot_ids in depot_id_combinations:
		for client_ids in (
			None,
			[],
			clients[0].id,
			[clients[5].id],
			[clients[2].id, clients[4].id, clients[5].id],
			[client.id for client in clients],
			[unknown],
			[clients[0].id, unknown],
		):
			for products in (None, product_ids, product_ids[:1]):
				kwargs = {"depotIds": depot_ids, "clientIds": client_ids, "masterOnly": master_only, "productIds": products}
				expected = _legacy_configState_getClientToDepotserver(backend, **kwargs)
				result = backend.configState_getClientToDepotserver(**kwargs)
				assert result == expected, kwargs
				assert [entry["clientId"] for entry in result] == [entry["clientId"] for entry in expected]


def test_configState_getClientToDepotserver_alternative_depots(
	backend: UnprotectedBackend,  # noqa: F811
	depot_assignments: dict[str, Any],
) -> None:
	depots, clients, server_id = depot_assignments["depots"], depot_assignments["clients"], depot_assignments["server_id"]
	result = backend.configState_getClientToDepotserver(clientIds=[clients[0].id, clients[1].id, clients[5].id], masterOnly=False)
	alternatives = {entry["clientId"]: (entry["depotId"], sorted(entry["alternativeDepotIds"])) for entry in result}
	# depot 1, depot 2 and the configserver have the same products
	assert alternatives == {
		clients[0].id: (depots[0].id, sorted([depots[1].id, server_id])),
		clients[1].id: (depots[1].id, sorted([depots[0].id, server_id])),
		clients[5].id: (server_id, sorted([depots[0].id, depots[1].id])),
	}


def test_configState_getClientToDepotserver_as_client(
	test_client: OpsiconfdTestClient,  # noqa: F811
	depot_assignments: dict[str, Any],
	backend: UnprotectedBackend,  # noqa: F811
) -> None:
	depots, clients = depot_assignments["depots"], depot_assignments["clients"]
	server_id = depot_assignments["server_id"]
	client, other = clients[0], clients[5]
	backend.host_updateObjects([OpsiClient(id=client.id, opsiHostKey="4587dec5913c501a28560d576768924e")])
	test_client.auth = (client.id, "4587dec5913c501a28560d576768924e")

	def get_client_to_depotserver(client_ids: list[str]) -> dict[str, Any]:
		test_client.reset_cookies()
		return test_client.post(
			"/rpc", json={"id": 1, "method": "configState_getClientToDepotserver", "params": {"clientIds": client_ids}}
		).json()

	res = get_client_to_depotserver([client.id])
	assert res["result"] == [{"depotId": depots[0].id, "clientId": client.id, "alternativeDepotIds": []}]
	# A client only reads the config states of its own, other clients get the configserver
	res = get_client_to_depotserver([client.id, other.id])
	assert res["result"] == [
		{"depotId": depots[0].id, "clientId": client.id, "alternativeDepotIds": []},
		{"depotId": server_id, "clientId": other.id, "alternativeDepotIds": []},
	]
	res = get_client_to_depotserver([other.id])
	assert res["error"]["class"] == "ValueError"


@pytest.mark.parametrize("with_defaults", [True, False])
def test_configState_getValues_wildcard_with_many_config_ids(
	backend: UnprotectedBackend,  # noqa: F811
	depot_assignments: dict[str, Any],
	with_defaults: bool,
) -> None:
	object_ids = [depot_assignments["clients"][2].id]
	expected = backend.configState_getValues(config_ids=["test.c2d.*"], object_ids=object_ids, with_defaults=with_defaults)
	assert expected[object_ids[0]]
	# More than 10 config IDs must not disable the wildcard handling
	config_ids = [f"test.c2d.unknown{idx}" for idx in range(11)] + ["test.c2d.*"]
	result = backend.configState_getValues(config_ids=config_ids, object_ids=object_ids, with_defaults=with_defaults)
	assert result == expected


def test_configState_getValues_number_of_queries(
	backend: UnprotectedBackend,  # noqa: F811
	depot_assignments: dict[str, Any],
) -> None:
	client = depot_assignments["clients"][0]
	original_execute = MySQLSession.execute
	statements: list[str] = []

	def execute(self: MySQLSession, statement: str, params: Any | None = None) -> Any:
		statements.append(statement)
		return original_execute(self, statement, params)

	with patch.object(MySQLSession, "execute", execute):
		assert backend.configState_getClientToDepotserver(clientIds=[client.id])[0]["clientId"] == client.id
		# before: 10 queries
		assert len(statements) <= 5

		statements.clear()
		backend.configState_getValues(config_ids=["test.c2d.config"], object_ids=[client.id])
		# before: 7 queries
		assert len(statements) <= 4

		statements.clear()
		backend.configState_getValues(config_ids=["test.c2d.config"], object_ids=[depot_assignments["depots"][0].id])
		# before: 5 queries
		assert len(statements) <= 3


def test_configState_getObjects(
	acl_file: Path,
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	client1 = OpsiClient(id="test-backend-rpc-obj-config-state-1.opsi.test", opsiHostKey="c68857de49124e5860d3c501a2675795")
	client2 = OpsiClient(id="test-backend-rpc-obj-config-state-2.opsi.test", opsiHostKey="63c5d9127de4a24086510e5c79688575")
	config1 = UnicodeConfig(
		id="test-backend-rpc-obj-config-state-1",
		description="test desc",
		possibleValues=["a", "b", "c"],
		defaultValues=["a", "b"],
		editable=True,
		multiValue=True,
	)
	config_state1 = ConfigState(configId=config1.id, objectId=client1.id, values=["a", "b"])
	config_state2 = ConfigState(configId=config1.id, objectId=client2.id, values=["b", "c"])

	res = test_client.jsonrpc20(method="host_createObjects", params=[[client1, client2]])
	assert "error" not in res
	res = test_client.jsonrpc20(method="config_createObjects", params=[[config1]])
	assert "error" not in res
	res = test_client.jsonrpc20(method="configState_createObjects", params=[[config_state1, config_state2]])
	assert "error" not in res

	for filter in ({}, {"configId": config1.id}, {"objectId": [client1.id, client2.id]}):
		res = test_client.jsonrpc20(method="configState_getObjects", params=[[], filter])
		assert "error" not in res
		assert len(res["result"]) == 2

	# Test client permissions
	test_client.reset_cookies()
	assert client1.opsiHostKey
	test_client.auth = (client1.id, client1.opsiHostKey)

	for filter in ({}, {"configId": config1.id}, {"objectId": [client1.id, client2.id]}):
		res = test_client.jsonrpc20(method="configState_getObjects", params=[[], filter])
		print(res)
		assert "error" not in res
		assert len(res["result"]) == 1
		assert res["result"][0].configId == config1.id
		assert res["result"][0].objectId == client1.id
