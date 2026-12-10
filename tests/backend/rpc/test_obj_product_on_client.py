# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test opsiconfd.backend.rpc.obj_product
"""

from pprint import pprint
from typing import Any

import pytest
from opsi.opsi.messagebus import Message
from opsi.opsi.service.model.object import (
	AuditLog,
	AuditLogEventType,
	AuditLogProductActionRequest,
	ConfigState,
	LocalbootProduct,
	OpsiClient,
	OpsiDepotserver,
	ProductDependency,
	ProductOnClient,
	ProductOnDepot,
)

from opsiconfd.backend.mysql import MySQLSession
from opsiconfd.config import config, get_depotserver_id
from opsiconfd.redis import redis_client
from tests.utils import (  # noqa: F401
	ADMIN_PASS,
	ADMIN_USER,
	OpsiconfdTestClient,
	UnprotectedBackend,
	backend,
	clean_mysql,
	clean_redis,
	get_config,
	test_client,
)

from .test_obj_product_on_depot import create_test_pods


def test_product_on_client_update_objects_audits_explicit_action_request(backend: UnprotectedBackend) -> None:  # noqa: F811
	client1 = OpsiClient(id="test-audit-action-request-client-1.opsi.test")
	client2 = OpsiClient(id="test-audit-action-request-client-2.opsi.test")
	backend.host_createObjects([client1, client2])
	product_on_clients = [
		ProductOnClient(productId="test-audit-product", productType="LocalbootProduct", clientId=client1.id, actionRequest="setup"),
		ProductOnClient(productId="test-audit-product", productType="LocalbootProduct", clientId=client2.id, actionRequest="uninstall"),
	]
	insert_counts = {"AUDIT_LOG": 0, "AUDIT_PRODUCT_ACTION_REQUEST": 0}

	def query_log(*args: object) -> None:
		statement = str(args[2])
		for table in insert_counts:
			if f"INSERT INTO `{table}`" in statement:
				insert_counts[table] += 1

	old_query_log = MySQLSession.query_log
	MySQLSession.query_log = query_log
	try:
		with get_config({"audit_log_enabled": True}):
			backend.productOnClient_updateObjects(product_on_clients)
	finally:
		MySQLSession.query_log = old_query_log

	assert insert_counts == {"AUDIT_LOG": 1, "AUDIT_PRODUCT_ACTION_REQUEST": 1}
	audit_logs: list[AuditLog] = backend.auditLog_getObjects(filter={"eventType": AuditLogEventType.CLIENT_PRODUCT_ACTION_REQUEST})
	assert len(audit_logs) == 2
	assert sorted(
		(
			audit_log.productActionRequest.productId,
			audit_log.hostId,
			audit_log.productActionRequest.actionRequest,
		)
		for audit_log in audit_logs
		if audit_log.productActionRequest
	) == [
		("test-audit-product", client1.id, "setup"),
		("test-audit-product", client2.id, "uninstall"),
	]


def test_product_on_client_update_objects_sends_events(backend: UnprotectedBackend, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
	monkeypatch.setattr(backend, "_messagebus_user_id", "service:worker:test")
	client = OpsiClient(id="test-events-client-1.opsi.test")
	backend.host_createObjects([client])
	product_on_clients = [
		ProductOnClient(
			productId=f"test-events-product-{num}",
			productType="LocalbootProduct",
			clientId=client.id,
			installationStatus="installed" if num % 2 else "not_installed",
			actionRequest="setup" if num % 2 else None,
			actionResult="successful" if num % 3 else None,
		)
		for num in range(1, 6)
	]
	redis = redis_client()
	stream_key = f"{config.redis_key('messagebus')}:channels:event:productOnClient_updated"
	redis.delete(stream_key)

	def read_events() -> list[Message]:
		return [Message.from_msgpack(fields[b"message"]) for _, fields in redis.xrange(stream_key)]

	try:
		backend.productOnClient_updateObjects(product_on_clients)
		# One event per object, in the order of the objects
		events = read_events()
		assert [event.event for event in events] == ["productOnClient_updated"] * 5  # ty: ignore[missing-attribute]
		assert all(event.channel == "event:productOnClient_updated" for event in events)
		assert [event.data for event in events] == [  # ty: ignore[missing-attribute]
			{
				"productId": poc.productId,
				"productType": poc.productType,
				"clientId": poc.clientId,
				"installationStatus": poc.installationStatus,
				"actionRequest": poc.actionRequest,
				"actionResult": poc.actionResult,
			}
			for poc in product_on_clients
		]

		# No events if events are disabled
		redis.delete(stream_key)
		with backend.events_disabled():
			backend.productOnClient_updateObjects(product_on_clients)
		assert not read_events()

		# An empty update sends nothing
		backend.productOnClient_updateObjects([])
		assert not read_events()
	finally:
		redis.delete(stream_key)


def test_product_on_client_update_objects_does_not_audit_omitted_action_request(backend: UnprotectedBackend) -> None:  # noqa: F811
	client = OpsiClient(id="test-audit-omitted-action-request-client.opsi.test")
	backend.host_createObjects([client])

	with get_config({"audit_log_enabled": True}):
		backend.productOnClient_updateObjects(
			ProductOnClient(productId="test-audit-product", productType="LocalbootProduct", clientId=client.id)
		)

	assert backend.auditLog_getObjects(filter={"eventType": AuditLogEventType.CLIENT_PRODUCT_ACTION_REQUEST}) == []


def test_product_on_client_update_objects_audits_explicit_none_action_request(backend: UnprotectedBackend) -> None:  # noqa: F811
	client = OpsiClient(id="test-audit-none-action-request-client.opsi.test")
	backend.host_createObjects([client])

	with get_config({"audit_log_enabled": True}):
		backend.productOnClient_updateObjects(
			ProductOnClient(productId="test-audit-product", productType="LocalbootProduct", clientId=client.id, actionRequest="none")
		)

	audit_logs = backend.auditLog_getObjects(filter={"eventType": AuditLogEventType.CLIENT_PRODUCT_ACTION_REQUEST})
	assert len(audit_logs) == 1
	assert audit_logs[0].hostId == client.id
	assert audit_logs[0].productActionRequest == AuditLogProductActionRequest(productId="test-audit-product", actionRequest="none")


def create_test_pocs(test_client: OpsiconfdTestClient) -> tuple:  # noqa: F811
	pod1, pod2 = create_test_pods(test_client)

	client1 = {
		"type": "OpsiClient",
		"id": "test-backend-rpc-host-1.opsi.test",
		"opsiHostKey": "4587dec5913c501a28560d576768924e",
		"description": "description",
		"notes": "notes",
		"oneTimePassword": "secret",
	}
	# Create client 1
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "host_insertObject", "params": [client1]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	poc1 = {
		"productId": pod1["productId"],
		"productVersion": pod1["productVersion"],
		"packageVersion": pod1["packageVersion"],
		"productType": pod1["productType"],
		"clientId": client1["id"],
		"actionRequest": "none",
		"actionProgress": "none",
		"actionResult": "none",
		"installationStatus": "not_installed",
	}
	poc2 = {
		"productId": pod2["productId"],
		"productVersion": pod1["productVersion"],
		"packageVersion": pod1["packageVersion"],
		"productType": pod1["productType"],
		"clientId": client1["id"],
		"actionRequest": "none",
		"actionProgress": "none",
		"actionResult": "none",
		"installationStatus": "not_installed",
	}
	# Create poc 1
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_insertObject", "params": [poc1]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	# Create poc 2
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_insertObject", "params": [poc2]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	return (poc1, poc2)


def check_products_on_client(test_client: OpsiconfdTestClient, pocs: list, ignore_version: bool = False) -> None:  # noqa: F811
	for product_on_client in pocs:
		rpc = {
			"jsonrpc": "2.0",
			"id": 1,
			"method": "productOnClient_getObjects",
			"params": [[], {"productId": product_on_client["productId"]}],
		}
		res = test_client.post("/rpc", json=rpc).json()
		assert "error" not in res
		print(res)
		poc = res["result"][0]
		for attr, val in product_on_client.items():
			if ignore_version and attr in ["productVersion", "packageVersion"]:
				continue
			assert val == poc[attr]


def test_product_on_client_insertObject(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	poc1, poc2 = create_test_pocs(test_client)

	check_products_on_client(test_client, [poc1, poc2])


def test_product_on_client_create_objects(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	pod1, pod2 = create_test_pods(test_client)

	client1 = {
		"type": "OpsiClient",
		"id": "test-backend-rpc-host-1.opsi.test",
		"opsiHostKey": "4587dec5913c501a28560d576768924e",
		"description": "description",
		"notes": "notes",
		"oneTimePassword": "secret",
	}
	# Create client 1
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "host_insertObject", "params": [client1]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	poc1 = {
		"productId": pod1["productId"],
		"productVersion": pod1["productVersion"],
		"packageVersion": pod1["packageVersion"],
		"productType": pod1["productType"],
		"clientId": client1["id"],
		"actionRequest": "none",
		"actionProgress": "none",
		"actionResult": "none",
		"installationStatus": "not_installed",
	}
	poc2 = {
		"productId": pod2["productId"],
		"productVersion": pod2["productVersion"],
		"packageVersion": pod2["packageVersion"],
		"productType": pod2["productType"],
		"clientId": client1["id"],
		"actionRequest": "none",
		"actionProgress": "none",
		"actionResult": "none",
		"installationStatus": "not_installed",
	}
	# Create poc 1 and 2
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_createObjects", "params": [[poc1, poc2]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	check_products_on_client(test_client, [poc1, poc2])


def test_product_on_client_create(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	pod1, pod2 = create_test_pods(test_client)

	client1 = {
		"type": "OpsiClient",
		"id": "test-backend-rpc-host-1.opsi.test",
		"opsiHostKey": "4587dec5913c501a28560d576768924e",
		"description": "description",
		"notes": "notes",
		"oneTimePassword": "secret",
	}
	# Create client 1
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "host_insertObject", "params": [client1]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	poc1 = {
		"productId": pod1["productId"],
		"productType": pod1["productType"],
		"clientId": client1["id"],
		"installationStatus": "not_installed",
		"actionRequest": "none",
		"lastAction": "none",
		"actionProgress": "none",
		"actionResult": "none",
		"productVersion": pod1["productVersion"],
		"packageVersion": pod1["packageVersion"],
	}
	poc2 = {
		"productId": pod2["productId"],
		"productType": pod2["productType"],
		"clientId": client1["id"],
		"installationStatus": "not_installed",
		"actionRequest": "none",
		"lastAction": "none",
		"actionProgress": "none",
		"actionResult": "none",
		"productVersion": pod2["productVersion"],
		"packageVersion": pod2["packageVersion"],
	}
	# Create poc 1 and 2
	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnClient_create",
		"params": list(poc1.values()),
	}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res
	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnClient_create",
		"params": list(poc2.values()),
	}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	check_products_on_client(test_client, [poc1, poc2])


def test_product_on_client_updateObject(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	poc1, poc2 = create_test_pocs(test_client)

	# product on client 1 should be created
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getObjects", "params": [[], {"productId": poc1["productId"]}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res
	print(res)
	poc = res["result"][0]
	for attr, val in poc1.items():
		assert val == poc[attr]

	# Update product on depot 1
	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnClient_updateObject",
		"params": [
			{
				"productId": poc1["productId"],
				"productVersion": poc1["productVersion"],
				"packageVersion": poc1["packageVersion"],
				"productType": poc1["productType"],
				"clientId": poc1["clientId"],
				"actionRequest": "setup",
			}
		],
	}
	print(rpc)
	res = test_client.post("/rpc", json=rpc).json()
	print(res)
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getObjects", "params": [[], {"productId": "test-backend-rpc-product*"}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res
	print(res)
	poc = res["result"][0]
	for attr, val in poc1.items():
		if attr == "actionRequest":
			assert poc[attr] == "setup"
		else:
			assert poc[attr] == val

	# No new product on client should be created.
	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnClient_updateObject",
		"params": [
			{
				"productId": "test-prod",
				"productVersion": poc1["productVersion"],
				"packageVersion": poc1["packageVersion"],
				"productType": poc1["productType"],
				"clientId": poc1["clientId"],
			}
		],
	}

	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getObjects", "params": [[], {"productId": "test-prod"}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert len(res["result"]) == 0

	# update 2 poc objects
	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnClient_updateObjects",
		"params": [
			[
				{
					"productId": poc1["productId"],
					"productVersion": poc1["productVersion"],
					"packageVersion": poc1["packageVersion"],
					"productType": poc1["productType"],
					"clientId": poc1["clientId"],
					"actionRequest": "uninstall",
				},
				{
					"productId": poc2["productId"],
					"productVersion": poc2["productVersion"],
					"packageVersion": poc2["packageVersion"],
					"productType": poc2["productType"],
					"clientId": poc2["clientId"],
					"actionRequest": "uninstall",
				},
			]
		],
	}
	print(rpc)
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getObjects", "params": [[], {"productId": poc1["productId"]}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res
	print(res)

	for poc in res["result"]:
		for attr, val in poc1.items():
			if attr == "actionRequest":
				assert poc[attr] == "uninstall"
			else:
				assert poc[attr] == val


def test_product_on_client_getIdents(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	poc1, poc2 = create_test_pocs(test_client)

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getIdents", "params": [[], {"productId": "test-backend-rpc-product*"}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	assert res["result"] == [
		f"{poc1['productId']};{poc1['productType']};{poc1['clientId']}",
		f"{poc2['productId']};{poc2['productType']};{poc2['clientId']}",
	]


def test_product_on_client_delete(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	poc1, poc2 = create_test_pocs(test_client)

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getObjects", "params": [[], {}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert len(res["result"]) == 2

	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnClient_delete",
		"params": [poc1["productId"], poc1["clientId"], poc1["productType"]],
	}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getObjects", "params": [[], {"productId": "test-backend-rpc-product*"}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert len(res["result"]) == 1

	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnClient_delete",
		"params": [poc2["productId"], poc2["clientId"], poc1["productType"]],
	}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getObjects", "params": [[], {"productId": "test-backend-rpc-product*"}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert len(res["result"]) == 0


@pytest.mark.filterwarnings("ignore:.*calling deprecated method.*")
def test_product_on_client_get_hashes(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	poc1, poc2 = create_test_pocs(test_client)

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getHashes", "params": [[], {"productId": poc1["productId"]}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res
	print(res)
	poc = res["result"][0]
	for attr, val in poc1.items():
		assert val == poc[attr]

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getHashes", "params": [[], {"productId": poc2["productId"]}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res
	print(res)
	poc = res["result"][0]
	for attr, val in poc2.items():
		assert val == poc[attr]


def _prepare_product_on_client_sequence_dependencies(
	test_client: OpsiconfdTestClient,  # noqa: F811
	poc_status: list[tuple[str, str, str]],
	# productAction, requiredAction, requiredInstallationStatus, requirementType
	requirement: tuple[str | None, str | None, str | None, str | None],
) -> list[ProductOnClient]:
	depot1 = OpsiDepotserver(id="test-backend-rpc-depot-1.opsi.test")
	client1 = OpsiClient(id="test-backend-rpc-host-1.opsi.test")
	product1 = LocalbootProduct(
		id="test-backend-rpc-product1",
		productVersion="1",
		packageVersion="1",
		priority=100,
		setupScript="setup.opsiscript",
		uninstallScript="uninstall.opsiscript",
		alwaysScript="always.opsiscript",
		onceScript="once.opsiscript",
	)
	product2 = LocalbootProduct(
		id="test-backend-rpc-product2",
		productVersion="1",
		packageVersion="1",
		priority=0,
		setupScript="setup.opsiscript",
		uninstallScript="uninstall.opsiscript",
		alwaysScript="always.opsiscript",
		onceScript="once.opsiscript",
	)
	product3 = LocalbootProduct(
		id="test-backend-rpc-product3",
		productVersion="1",
		packageVersion="1",
		priority=-100,
		setupScript="setup.opsiscript",
		uninstallScript="uninstall.opsiscript",
		alwaysScript="always.opsiscript",
		onceScript="once.opsiscript",
	)
	product_dependency = None
	if requirement[0]:
		product_dependency = ProductDependency(
			productId=product2.id,
			productVersion=product2.productVersion,
			packageVersion=product2.packageVersion,
			productAction=requirement[0],
			requiredProductId=product3.id,
			requiredProductVersion=product3.productVersion,
			requiredPackageVersion=product3.packageVersion,
			requiredAction=requirement[1],
			requiredInstallationStatus=requirement[2],
			requirementType=requirement[3],
		)
	product_on_depot1 = ProductOnDepot(
		productId=product1.id,
		productType=product1.getType(),
		productVersion=product1.productVersion,
		packageVersion=product1.packageVersion,
		depotId=depot1.id,
	)
	product_on_depot2 = ProductOnDepot(
		productId=product2.id,
		productType=product2.getType(),
		productVersion=product2.productVersion,
		packageVersion=product2.packageVersion,
		depotId=depot1.id,
	)
	product_on_depot3 = ProductOnDepot(
		productId=product3.id,
		productType=product3.getType(),
		productVersion=product3.productVersion,
		packageVersion=product3.packageVersion,
		depotId=depot1.id,
	)
	config_state = ConfigState(configId="clientconfig.depot.id", objectId=client1.id, values=[depot1.id])

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "host_createObjects", "params": [[depot1.to_hash(), client1.to_hash()]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "product_createObjects",
		"params": [[product1.to_hash(), product2.to_hash(), product3.to_hash()]],
	}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	if product_dependency:
		rpc = {"jsonrpc": "2.0", "id": 1, "method": "productDependency_createObjects", "params": [[product_dependency.to_hash()]]}
		res = test_client.post("/rpc", json=rpc).json()

	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnDepot_createObjects",
		"params": [[product_on_depot1.to_hash(), product_on_depot2.to_hash(), product_on_depot3.to_hash()]],
	}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "configState_createObjects", "params": [[config_state.to_hash()]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	product_on_clients = [
		ProductOnClient(
			productId=f"test-backend-rpc-{poc[0]}",
			productType="LocalbootProduct",
			clientId=client1.id,
			installationStatus=poc[1],
			actionRequest=poc[2],
		)
		for poc in poc_status
	]
	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnClient_createObjects",
		"params": [[poc.to_hash() for poc in product_on_clients]],
	}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	return product_on_clients


# priorities: product1=100, product2=0, product3=-100
# product2 depends on product3
@pytest.mark.parametrize(
	"poc_status, requirement, expected_actions",
	(
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "not_installed", "setup")],
			# productAction, requiredAction, requiredInstallationStatus, requirementType
			(None, None, None, None),
			# No product dependencies, order must be based on priority only
			[("product1", "setup"), ("product2", "setup"), ("product3", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "not_installed", "none")],
			# productAction "setup" requires installationStatus "installed" before
			("setup", None, "installed", "before"),
			[("product1", "setup"), ("product3", "setup"), ("product2", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup")],
			# productAction "setup" requires installationStatus "installed" before
			("setup", None, "installed", "before"),
			[("product1", "setup"), ("product3", "setup"), ("product2", "setup")],
		),
		(
			[("product2", "not_installed", "setup")],
			# productAction "setup" requires installationStatus "installed" before
			("setup", None, "installed", "before"),
			[("product3", "setup"), ("product2", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "installed", "none")],
			# productAction "setup" requires installationStatus "installed" before (fulfilled)
			("setup", None, "installed", "before"),
			[("product1", "setup"), ("product2", "setup"), ("product3", "none")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "not_installed", "none")],
			# productAction "setup" requires installationStatus "installed"
			# requirementType None => after
			("setup", None, "installed", None),
			[("product1", "setup"), ("product2", "setup"), ("product3", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "not_installed", "none")],
			# productAction "setup" requires installationStatus "installed" after
			("setup", None, "installed", "after"),
			[("product1", "setup"), ("product2", "setup"), ("product3", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "not_installed", "none")],
			# productAction "setup" requires actionRequest "setup" before
			("setup", "setup", None, "before"),
			[("product1", "setup"), ("product3", "setup"), ("product2", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "installed", "none")],
			# productAction "setup" requires actionRequest "setup" before
			("setup", "setup", None, "before"),
			[("product1", "setup"), ("product3", "setup"), ("product2", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "installed", "none")],
			# productAction "setup" requires actionRequest "setup" after
			("setup", "setup", None, "after"),
			[("product1", "setup"), ("product2", "setup"), ("product3", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "installed", "none")],
			# productAction "setup" requires installationStatus "not_installed" before
			("setup", None, "not_installed", "before"),
			[("product1", "setup"), ("product3", "uninstall"), ("product2", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "not_installed", "none")],
			# productAction "setup" requires installationStatus "not_installed" before (fulfilled)
			("setup", None, "not_installed", "before"),
			[("product1", "setup"), ("product3", "none"), ("product2", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "installed", "none")],
			# productAction "setup" requires installationStatus "not_installed" after
			("setup", None, "not_installed", "after"),
			[("product1", "setup"), ("product2", "setup"), ("product3", "uninstall")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "not_installed", "none")],
			# productAction "setup" requires actionRequest "uninstall" before
			("setup", "uninstall", None, "before"),
			[("product1", "setup"), ("product3", "uninstall"), ("product2", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "not_installed", "none")],
			# productAction "setup" requires actionRequest "uninstall" after
			("setup", "uninstall", None, "after"),
			[("product1", "setup"), ("product2", "setup"), ("product3", "uninstall")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "uninstall"), ("product3", "not_installed", "none")],
			# productAction "uninstall" requires actionRequest "uninstall" before
			("uninstall", "uninstall", None, "before"),
			[("product1", "setup"), ("product3", "uninstall"), ("product2", "uninstall")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "not_installed", "none")],
			# productAction "setup" requires actionRequest "once" before
			("setup", "once", None, "before"),
			[("product1", "setup"), ("product3", "once"), ("product2", "setup")],
		),
		(
			[("product1", "not_installed", "setup"), ("product2", "not_installed", "setup"), ("product3", "not_installed", "none")],
			# productAction "setup" requires actionRequest "always"
			("setup", "always", None, None),
			[("product1", "setup"), ("product2", "setup"), ("product3", "always")],
		),
	),
)
def test_productOnClient_sequence_dependencies(
	test_client: OpsiconfdTestClient,  # noqa: F811
	poc_status: list[tuple[str, str, str]],
	requirement: tuple[str | None, str | None, str | None, str | None],
	expected_actions: list[tuple[str, str]],
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	product_on_clients = _prepare_product_on_client_sequence_dependencies(
		test_client=test_client, poc_status=poc_status, requirement=requirement
	)
	# print("-------------------------------------------------------------------")
	# print(poc_status)
	# print(requirement)
	# print(expected_actions)
	# print("-------------------------------------------------------------------")
	# pprint([poc.to_hash() for poc in product_on_clients])
	# print("-------------------------------------------------------------------")

	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnClient_addDependencies",
		"params": [[poc.to_hash() for poc in product_on_clients]],
	}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	pocs = res["result"]
	pprint(pocs)
	assert len(pocs) == len(expected_actions)
	for idx, expected in enumerate(expected_actions):
		assert pocs[idx]["productId"] == f"test-backend-rpc-{expected[0]}"
		assert pocs[idx]["actionRequest"] == expected[1]


def test_setProductActionRequestWithDependencies(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)

	client_id = "test-client.opsi.org"
	depot_id = get_depotserver_id()
	product1 = {
		"name": "citrixworkspaceapp",
		"licenseRequired": False,
		"setupScript": "setup.opsiscript",
		"uninstallScript": "uninstall.opsiscript",
		"updateScript": "update.opsiscript",
		"priority": 0,
		"id": "citrixworkspaceapp",
		"productVersion": "22.12.0.48or22.3.2000.2105",
		"packageVersion": "8",
		"type": "LocalbootProduct",
	}
	product2 = {
		"name": "citrix",
		"licenseRequired": False,
		"setupScript": "setup.opsiscript",
		"uninstallScript": "uninstall.opsiscript",
		"updateScript": "update.opsiscript",
		"priority": 0,
		"id": "citrix",
		"productVersion": "14.12.0.18020",
		"packageVersion": "35",
		"type": "LocalbootProduct",
	}
	product_dependency1 = {
		"productId": "citrixworkspaceapp",
		"productType": "LocalbootProduct",
		"productVersion": "22.12.0.48or22.3.2000.2105",
		"packageVersion": "8",
		"productAction": "setup",
		"requiredProductId": "citrix",
		"requiredInstallationStatus": "not_installed",
		"requirementType": "before",
	}
	product_dependency2 = {
		"productId": "citrix",
		"productType": "LocalbootProduct",
		"productVersion": "14.12.0.18020",
		"packageVersion": "35",
		"productAction": "setup",
		"requiredProductId": "citrixworkspaceapp",
		"requiredInstallationStatus": "not_installed",
		"requirementType": "before",
	}
	product_on_depot1 = {
		"productId": "citrixworkspaceapp",
		"productType": "LocalbootProduct",
		"productVersion": "22.12.0.48or22.3.2000.2105",
		"packageVersion": "8",
		"depotId": depot_id,
	}
	product_on_depot2 = {
		"productId": "citrix",
		"productType": "LocalbootProduct",
		"productVersion": "14.12.0.18020",
		"packageVersion": "35",
		"depotId": depot_id,
	}

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "host_createOpsiClient", "params": [client_id]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "product_createObjects", "params": [[product1, product2]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productDependency_createObjects", "params": [[product_dependency1, product_dependency2]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnDepot_createObjects", "params": [[product_on_depot1, product_on_depot2]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "setProductActionRequestWithDependencies", "params": [product1["id"], client_id, "setup"]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res


def test_productOnClients_removed_product(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)

	depot1 = OpsiDepotserver(id="test-backend-rpc-depot-1.opsi.test")
	client1 = OpsiClient(id="test-backend-rpc-host-1.opsi.test")
	product1 = LocalbootProduct(
		id="test-backend-rpc-product1",
		productVersion="1",
		packageVersion="1",
		priority=100,
		setupScript="setup.opsiscript",
		uninstallScript="uninstall.opsiscript",
		alwaysScript="always.opsiscript",
		onceScript="once.opsiscript",
	)
	product2 = LocalbootProduct(
		id="test-backend-rpc-product2",
		productVersion="1",
		packageVersion="1",
		priority=0,
		setupScript="setup.opsiscript",
		uninstallScript="uninstall.opsiscript",
		alwaysScript="always.opsiscript",
		onceScript="once.opsiscript",
	)
	product_on_depot1 = ProductOnDepot(
		productId=product1.id,
		productType=product1.getType(),
		productVersion=product1.productVersion,
		packageVersion=product1.packageVersion,
		depotId=depot1.id,
	)
	product_on_client1 = ProductOnClient(
		productId=product1.id,
		productType=product1.getType(),
		productVersion=product1.productVersion,
		packageVersion=product1.packageVersion,
		clientId=client1.id,
		installationStatus="installed",
		actionRequest="setup",
	)
	product_on_client2 = ProductOnClient(
		productId=product2.id,
		productType=product2.getType(),
		productVersion=product2.productVersion,
		packageVersion=product2.packageVersion,
		clientId=client1.id,
		installationStatus="installed",
		actionRequest="setup",
	)
	config_state = ConfigState(configId="clientconfig.depot.id", objectId=client1.id, values=[depot1.id])

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "host_createObjects", "params": [[depot1.to_hash(), client1.to_hash()]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "configState_createObjects", "params": [[config_state.to_hash()]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "product_createObjects", "params": [[product1.to_hash(), product2.to_hash()]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnDepot_createObjects", "params": [[product_on_depot1.to_hash()]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {
		"jsonrpc": "2.0",
		"id": 1,
		"method": "productOnClient_createObjects",
		"params": [[product_on_client1.to_hash(), product_on_client2.to_hash()]],
	}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	# product2 is not installed on depot, actionRequest must not be returned
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getObjectsWithSequence", "params": [[], {"clientId": client1.id}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res
	assert len(res["result"]) == 1
	assert res["result"][0]["productId"] == product1.id

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_getObjectsWithSequence", "params": [[], {"clientId": client1.id}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res
	assert len(res["result"]) == 1
	assert res["result"][0]["productId"] == product1.id


# client1 is assigned to depot1 (product1 installed), client2 is assigned to the configserver (product2 installed)
@pytest.mark.parametrize(
	"product_id, expected_remaining",
	(
		(None, [("client1", "product1"), ("client2", "product2")]),
		([], [("client1", "product1"), ("client2", "product2")]),
		("product2", [("client1", "product1"), ("client2", "product1"), ("client2", "product2")]),
		(["product1"], [("client1", "product1"), ("client1", "product2"), ("client2", "product2")]),
		(["product1", "product2"], [("client1", "product1"), ("client2", "product2")]),
		("product3", [("client1", "product1"), ("client1", "product2"), ("client2", "product1"), ("client2", "product2")]),
	),
)
def test_product_on_client_purge_not_on_depot(
	backend: UnprotectedBackend,  # noqa: F811
	product_id: list[str] | str | None,
	expected_remaining: list[tuple[str, str]],
) -> None:
	"""Test that only ProductOnClients of products missing on the depot of the client are purged."""
	prefix = "test-backend-rpc-purge-"
	depot1 = OpsiDepotserver(id=f"{prefix}depot1.opsi.test")
	client1 = OpsiClient(id=f"{prefix}client1.opsi.test")
	client2 = OpsiClient(id=f"{prefix}client2.opsi.test")
	product1 = LocalbootProduct(id=f"{prefix}product1", productVersion="1", packageVersion="1")
	product2 = LocalbootProduct(id=f"{prefix}product2", productVersion="1", packageVersion="1")

	backend.host_createObjects([depot1, client1, client2])
	backend.configState_createObjects([ConfigState(configId="clientconfig.depot.id", objectId=client1.id, values=[depot1.id])])
	backend.product_createObjects([product1, product2])
	backend.productOnDepot_createObjects(
		[
			ProductOnDepot(
				productId=product.id,
				productType=product.getType(),
				productVersion=product.productVersion,
				packageVersion=product.packageVersion,
				depotId=depot_id,
			)
			for product, depot_id in ((product1, depot1.id), (product2, get_depotserver_id()))
		]
	)
	backend.productOnClient_createObjects(
		[
			ProductOnClient(
				productId=product.id,
				productType=product.getType(),
				clientId=client.id,
				installationStatus="installed",
				actionRequest="setup",
			)
			for client in (client1, client2)
			for product in (product1, product2)
		]
	)

	if isinstance(product_id, str):
		product_id = f"{prefix}{product_id}"
	elif product_id is not None:
		product_id = [f"{prefix}{pid}" for pid in product_id]
	backend.productOnClient_purgeNotOnDepot(product_id)

	remaining = sorted(
		(poc.clientId.removeprefix(prefix).removesuffix(".opsi.test"), poc.productId.removeprefix(prefix))
		for poc in backend.productOnClient_getObjects()
	)
	assert remaining == expected_remaining


def test_product_on_client_purge_not_on_depot_admin_only(
	test_client: OpsiconfdTestClient,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
) -> None:
	"""Test that purging ProductOnClients is denied for non-admin users."""
	client = OpsiClient(id="test-backend-rpc-purge-client.opsi.test", opsiHostKey="4587dec5913c501a28560d576768924e")
	backend.host_createObjects([client])
	backend.productOnClient_createObjects(
		[ProductOnClient(productId="test-backend-rpc-purge-product", productType="LocalbootProduct", clientId=client.id)]
	)
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productOnClient_purgeNotOnDepot", "params": []}

	test_client.auth = (client.id, client.opsiHostKey or "")
	res = test_client.post("/rpc", json=rpc).json()
	assert "Insufficient permissions" in res["error"]["message"]
	assert len(backend.productOnClient_getObjects(clientId=client.id)) == 1

	test_client.reset_cookies()
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res
	assert backend.productOnClient_getObjects(clientId=client.id) == []


def test_product_on_client_cache_attributes(backend: UnprotectedBackend) -> None:  # noqa: F811
	client = OpsiClient(id="test-cache-attributes-client.opsi.test")
	backend.host_createObjects([client])

	def product_on_client(**attributes: Any) -> ProductOnClient:
		return ProductOnClient(productId="test-cache-product", productType="LocalbootProduct", clientId=client.id, **attributes)

	backend.productOnClient_createObjects(
		[product_on_client(actionProgress="keep", cacheRequest="cache", cacheStatus="caching", cacheVersion="1.0-1", cacheInfo="info")]
	)

	def get() -> ProductOnClient:
		product_on_clients = backend.productOnClient_getObjects(clientId=client.id)
		assert len(product_on_clients) == 1
		return product_on_clients[0]

	poc = get()
	assert (poc.cacheRequest, poc.cacheStatus, poc.cacheVersion, poc.cacheInfo) == ("cache", "caching", "1.0-1", "info")

	# Attributes that are not given or None stay unchanged
	backend.productOnClient_updateObjects([product_on_client(actionProgress="changed")])
	poc = get()
	assert poc.actionProgress == "changed"
	assert (poc.cacheRequest, poc.cacheStatus, poc.cacheVersion, poc.cacheInfo) == ("cache", "caching", "1.0-1", "info")

	backend.productOnClient_updateObjects([product_on_client(cacheStatus="cached", cacheInfo="other info")])
	poc = get()
	assert (poc.cacheRequest, poc.cacheStatus, poc.cacheVersion, poc.cacheInfo) == ("cache", "cached", "1.0-1", "other info")
	assert poc.actionProgress == "changed"

	# An empty string resets an attribute to NULL
	backend.productOnClient_updateObjects([product_on_client(cacheVersion="", cacheInfo="")])
	poc = get()
	assert (poc.cacheRequest, poc.cacheStatus, poc.cacheVersion, poc.cacheInfo) == ("cache", "cached", None, None)
	backend.productOnClient_updateObjects([product_on_client(cacheRequest="", cacheStatus="", cacheVersion="1.0-1")])
	poc = get()
	assert (poc.cacheRequest, poc.cacheStatus, poc.cacheVersion, poc.cacheInfo) == (None, None, "1.0-1", None)
	backend.productOnClient_updateObjects([product_on_client(cacheRequest="cache", cacheStatus="cached", cacheInfo="")])
	poc = get()
	assert (poc.cacheRequest, poc.cacheStatus, poc.cacheVersion, poc.cacheInfo) == ("cache", "cached", "1.0-1", None)

	assert [p.clientId for p in backend.productOnClient_getObjects(cacheRequest="cache")] == [client.id]
	assert backend.productOnClient_getObjects(cacheRequest="none") == []
	poc = backend.productOnClient_getObjects(attributes=["cacheStatus"], clientId=client.id)[0]
	assert poc.cacheStatus == "cached"
	assert poc.cacheVersion is None

	# The object is replaced, attributes that are not given are reset
	backend.productOnClient_insertObject(product_on_client(cacheStatus="failed"))
	poc = get()
	assert (poc.cacheRequest, poc.cacheStatus, poc.cacheVersion, poc.cacheInfo) == (None, "failed", None, None)


def test_product_on_client_cache_attributes_empty_string_is_stored_as_null_when_inserting(backend: UnprotectedBackend) -> None:  # noqa: F811
	client = OpsiClient(id="test-cache-attributes-empty-client.opsi.test")
	backend.host_createObjects([client])
	attributes: dict[str, Any] = {"cacheRequest": "", "cacheStatus": "", "cacheVersion": "", "cacheInfo": ""}
	product_on_client = ProductOnClient(productId="test-cache-product-1", productType="LocalbootProduct", clientId=client.id, **attributes)
	# The bulk insert does not set defaults
	product_on_client.setDefaults()
	product_on_client.cacheRequest = product_on_client.cacheStatus = product_on_client.cacheVersion = product_on_client.cacheInfo = ""
	backend.productOnClient_bulkInsertObjects([product_on_client])  # ty: ignore[invalid-argument-type]
	backend.productOnClient_createObjects(
		[ProductOnClient(productId="test-cache-product-2", productType="LocalbootProduct", clientId=client.id, **attributes)]
	)

	product_on_clients = backend.productOnClient_getObjects(clientId=client.id)
	assert len(product_on_clients) == 2
	for poc in product_on_clients:
		assert (poc.cacheRequest, poc.cacheStatus, poc.cacheVersion, poc.cacheInfo) == (None, None, None, None)


def test_product_on_client_cache_attributes_are_not_required(backend: UnprotectedBackend) -> None:  # noqa: F811
	# Data of a client that does not know the cache attributes
	client = OpsiClient(id="test-cache-attributes-old-client.opsi.test")
	backend.host_createObjects([client])
	backend.productOnClient_createObjects(
		[{"type": "ProductOnClient", "productId": "test-cache-product", "productType": "LocalbootProduct", "clientId": client.id}]
	)
	poc = backend.productOnClient_getObjects(clientId=client.id)[0]
	assert (poc.cacheRequest, poc.cacheStatus, poc.cacheVersion, poc.cacheInfo) == (None, None, None, None)
