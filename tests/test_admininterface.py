# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test admininterface
"""

import json
import os
import sys
import tempfile
from collections.abc import Callable
from types import ModuleType
from typing import Any
from unittest.mock import patch

import pytest
from _pytest.fixtures import FixtureFunction
from opsi.opsi.service.model.object import AuditLog, AuditLogAuthentication, AuditLogAuthenticationFailureReason, AuditLogEventType
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.requests import Request

from opsiconfd.addon.manager import AddonManager
from opsiconfd.audit_log import audit_log_event_enabled
from opsiconfd.config import FQDN
from opsiconfd.redis import ip_address_to_redis_key, redis_client

from .test_addon_manager import cleanup  # noqa: F401
from .utils import (  # noqa: F401
	ADMIN_PASS,
	ADMIN_USER,
	Config,
	OpsiconfdTestClient,
	UnprotectedBackend,
	backend,
	clean_mysql,
	clean_redis,
	config,
	create_client_via_jsonrpc,
	database_connection,
	depot_jsonrpc,
	get_config,
	products_jsonrpc,
	test_client,
)


def set_failed_auth_and_blocked(conf: Config, ip_address: str) -> None:
	redis = redis_client()
	ip_address_redis = ip_address_to_redis_key(ip_address)
	redis.execute_command(
		f"ts.create {conf.redis_key('stats')}:client:failed_auth:{ip_address_redis} RETENTION 86400000 LABELS client_addr {ip_address}"
	)
	redis.execute_command(
		f"ts.add {conf.redis_key('stats')}:client:failed_auth:{ip_address_redis} * 11 RETENTION 86400000 LABELS client_addr {ip_address}"
	)
	redis.set(f"{conf.redis_key('stats')}:client:blocked:{ip_address_redis}", 1)


def call_rpc(client: OpsiconfdTestClient, rpc_request_data: list, expect_error: list) -> None:
	for idx, data in enumerate(rpc_request_data):
		result = client.post("/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=data)
		assert result.status_code == 200
		result_json = result.json()
		if expect_error[idx]:
			assert result_json.get("result") is None
		else:
			assert result_json.get("result") is not None
			assert result_json.get("error") is None


@pytest.fixture(name="admininterface")
def fixture_admininterface(monkeypatch: Any) -> ModuleType:
	monkeypatch.setattr(sys, "argv", ["opsiconfd"])
	import opsiconfd.application.admininterface as ai

	return ai


def test_unblock_all_request(
	test_client: OpsiconfdTestClient,  # noqa: F811
	config: Config,  # noqa: F811
) -> None:
	redis = redis_client()
	addresses = ("10.10.1.1", "192.168.1.2", "2001:4860:4860:0000:0000:0000:0000:8888")
	for test_ip in addresses:
		set_failed_auth_and_blocked(config, test_ip)

	res = test_client.post("/admin/unblock-all", auth=(ADMIN_USER, ADMIN_PASS))
	assert res.status_code == 200

	for test_ip in addresses:
		val = redis.get(f"{config.redis_key('stats')}:client:blocked:{ip_address_to_redis_key(test_ip)}")
		assert not val


async def test_unblock_all(config: Config, admininterface: ModuleType) -> None:  # noqa: F811
	redis = redis_client()
	addresses = ("10.10.1.1", "192.168.1.2", "2001:4860:4860:0000:0000:0000:0000:8888")

	for test_ip in addresses:
		set_failed_auth_and_blocked(config, test_ip)

	response = await admininterface.unblock_all_clients()
	print(response)
	print(response.__dict__)
	assert response.status_code == 200
	response_body = json.loads(response.body)
	assert response_body.get("error") is None
	assert sorted(response_body["clients"]) == sorted(addresses)

	for test_ip in addresses:
		val = redis.get(f"{config.redis_key('stats')}:client:blocked:{ip_address_to_redis_key(test_ip)}")
		assert not val


def test_unblock_client_request(
	config: Config,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	redis = redis_client()
	test_ip = "192.168.1.2"
	set_failed_auth_and_blocked(config, test_ip)
	res = test_client.post("/admin/unblock-client", auth=(ADMIN_USER, ADMIN_PASS), json={"client_addr": test_ip})
	assert res.status_code == 200

	val = redis.get(f"{config.redis_key('stats')}:client:blocked:{ip_address_to_redis_key(test_ip)}")
	assert not val


async def test_unblock_client(config: Config, admininterface: ModuleType) -> None:  # noqa: F811
	redis = redis_client()
	test_ip = "192.168.1.2"
	set_failed_auth_and_blocked(config, test_ip)

	headers = Headers()
	scope = {"method": "GET", "type": "http", "headers": headers}
	test_request = Request(scope=scope)
	test_request._json = {"client_addr": test_ip}
	body = f'{{"client_addr":"{config.external_url}"}}'
	test_request._body = body.encode()

	response = await admininterface.unblock_client(test_request)
	response_dict = json.loads(response.body)
	assert response.status_code == 200
	assert response_dict.get("error") is None

	val = redis.get(f"{config.redis_key('stats')}:client:blocked:{ip_address_to_redis_key(test_ip)}")
	assert not val


def test_unblock_client_exception(
	config: Config,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_ip = "192.168.1.2"
	set_failed_auth_and_blocked(config, test_ip)
	res = test_client.post("/admin/unblock-client", auth=(ADMIN_USER, ADMIN_PASS), json={"client_addr": None})
	assert res.status_code == 500

	val = redis_client().get(f"{config.redis_key('stats')}:client:blocked:{ip_address_to_redis_key(test_ip)}")
	assert val


def test_unblock_all_exception(
	config: Config,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	addresses = ("10.10.1.1", "192.168.1.2", "2001:4860:4860:0000:0000:0000:0000:8888")
	for test_ip in addresses:
		set_failed_auth_and_blocked(config, test_ip)

	with patch("redis.asyncio.client.Redis.get", side_effect=Exception("ERROR")):
		res = test_client.post("/admin/unblock-all", auth=(ADMIN_USER, ADMIN_PASS))
		assert res.status_code == 500


def test_get_rpc_list_request(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	with patch("opsiconfd.application.jsonrpc.AWAIT_STORE_RPC_INFO", True):
		for _ in range(3):
			call_rpc(test_client, [{"id": 1, "method": "host_getIdents", "params": [None]}], [False])
	response = test_client.get("/admin/rpc-list", auth=(ADMIN_USER, ADMIN_PASS))
	assert response.status_code == 200
	result = response.json()
	for idx in range(3):
		assert result[idx].get("rpc_num") == 3 - idx
		assert result[idx].get("error") is False
		assert result[idx].get("params") == 1


def test_get_blocked_clients_request(
	config: Config,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	addresses = ("10.10.1.1", "192.168.1.2", "2001:4860:4860:0000:0000:0000:0000:8888")
	for test_ip in addresses:
		set_failed_auth_and_blocked(config, test_ip)

	res = test_client.get("/admin/blocked-clients", auth=(ADMIN_USER, ADMIN_PASS))
	assert res.status_code == 200
	assert sorted(res.json()) == sorted(addresses)


async def test_get_blocked_clients(
	config: Config,  # noqa: F811
	admininterface: ModuleType,
) -> None:
	addresses = ("10.10.1.1", "192.168.1.2", "2001:4860:4860:0000:0000:0000:0000:8888")
	for test_ip in addresses:
		set_failed_auth_and_blocked(config, test_ip)

	result = await admininterface.get_blocked_clients()
	assert sorted(json.loads(result.body)) == sorted(addresses)


@pytest.mark.parametrize("num_rpcs", [1, 3, 5])
async def test_get_rpc_list(
	test_client: OpsiconfdTestClient,  # noqa: F811
	admininterface: ModuleType,
	num_rpcs: int,
) -> None:
	with patch("opsiconfd.application.jsonrpc.AWAIT_STORE_RPC_INFO", True):
		for _ in range(num_rpcs):
			await run_in_threadpool(
				call_rpc,
				test_client,
				[{"id": 1, "method": "host_getIdents", "params": [None]}],
				[False],
			)

	rpc_list_response = await admininterface.get_rpc_list()
	rpc_list = json.loads(rpc_list_response.body)
	rpc_nums = []
	for rpc in rpc_list:
		rpc_nums.append(rpc.get("rpc_num"))
		assert rpc.get("error") is False
		assert rpc.get("params") == 1
	assert sorted(rpc_nums) == list(range(1, num_rpcs + 1))


def test_get_audit_log_list(test_client: OpsiconfdTestClient, backend: UnprotectedBackend) -> None:  # noqa: F811
	with patch("opsiconfd.audit_log.audit_log_event_enabled", return_value=False), test_client:
		backend.auditLog_createObjects(  # ty: ignore[invalid-argument-type]
			AuditLog(
				eventType=AuditLogEventType.AUTHENTICATION_LOGIN_FAILED,
				username="adminuser",
				actorType="user",
				actorId="adminuser",
				clientAddress="192.0.2.10",
				authentication=AuditLogAuthentication(
					authMethods=["username", "password_pam"],
					failureReason=AuditLogAuthenticationFailureReason.INVALID_CREDENTIALS,
				),
			)
		)

		response = test_client.post("/admin/audit-log", auth=(ADMIN_USER, ADMIN_PASS))
		assert response.status_code == 200
		audit_log_list = response.json()

		assert len(audit_log_list) == 1
		assert audit_log_list[0]["eventType"] == AuditLogEventType.AUTHENTICATION_LOGIN_FAILED
		assert audit_log_list[0]["username"] == "adminuser"
		assert audit_log_list[0]["actorType"] == "user"
		assert audit_log_list[0]["actorId"] == "adminuser"
		assert audit_log_list[0]["clientAddress"] == "192.0.2.10"
		assert audit_log_list[0]["authMethods"] == "username, password_pam"
		assert audit_log_list[0]["failureReason"] == AuditLogAuthenticationFailureReason.INVALID_CREDENTIALS


def test_get_audit_log_list_includes_config_scope(test_client: OpsiconfdTestClient, backend: UnprotectedBackend) -> None:  # noqa: F811
	with patch("opsiconfd.audit_log.audit_log_event_enabled", return_value=False), test_client:
		backend.auditLog_createObjects(  # ty: ignore[invalid-argument-type]
			AuditLog(
				eventType=AuditLogEventType.CONFIG_VALUE_SET,
				hostId="client-one.example.test",
				message="clientconfig.depot.id was changed to 'depot1.example.test' by opsiconfd for client-one.example.test.",
				config={
					"configId": "clientconfig.depot.id",
					"scope": "client",
					"newValue": ["depot1.example.test"],
				},
			)
		)

		response = test_client.post("/admin/audit-log", auth=(ADMIN_USER, ADMIN_PASS))
		assert response.status_code == 200
		audit_log_list = response.json()

		assert len(audit_log_list) == 1
		assert audit_log_list[0]["eventType"] == AuditLogEventType.CONFIG_VALUE_SET
		assert audit_log_list[0]["configId"] == "clientconfig.depot.id"
		assert audit_log_list[0]["scope"] == "client"
		assert audit_log_list[0]["newValue"] == "depot1.example.test"


def test_get_audit_log_list_filtering(test_client: OpsiconfdTestClient, backend: UnprotectedBackend) -> None:  # noqa: F811
	with patch("opsiconfd.audit_log.audit_log_event_enabled", return_value=False), test_client:
		backend.auditLog_createObjects(  # ty: ignore[invalid-argument-type]
			[
				AuditLog(
					eventType=AuditLogEventType.AUTHENTICATION_LOGIN_FAILED,
					username="adminuser",
					actorType="user",
					actorId="adminuser",
					hostId="client-one.example.test",
				),
				AuditLog(
					eventType=AuditLogEventType.AUTHENTICATION_LOGIN_SUCCEEDED,
					username="adminuser",
					actorType="user",
					actorId="adminuser",
					hostId="client-two.example.test",
				),
				AuditLog(
					eventType=AuditLogEventType.AUTHENTICATION_LOGOUT,
					username="otheruser",
					actorType="user",
					actorId="otheruser",
					hostId="client-three.example.test",
				),
				AuditLog(
					eventType=AuditLogEventType.AUTHENTICATION_LOGOUT,
					username="depot.example.test",
					actorType="depot",
					actorId="depot.example.test",
					hostId="depot.example.test",
				),
			]
		)

		response = test_client.post(
			"/admin/audit-log",
			auth=(ADMIN_USER, ADMIN_PASS),
			json={"filter": {"eventType": AuditLogEventType.AUTHENTICATION_LOGIN_SUCCEEDED}},
		)
		assert response.status_code == 200
		entries = response.json()
		assert len(entries) == 1
		assert entries[0]["eventType"] == AuditLogEventType.AUTHENTICATION_LOGIN_SUCCEEDED
		assert entries[0]["username"] == "adminuser"

		response = test_client.post(
			"/admin/audit-log",
			auth=(ADMIN_USER, ADMIN_PASS),
			json={
				"filter": {
					"eventType": [
						AuditLogEventType.AUTHENTICATION_LOGIN_FAILED,
						AuditLogEventType.AUTHENTICATION_LOGIN_SUCCEEDED,
					]
				}
			},
		)
		assert response.status_code == 200
		entries = response.json()
		assert len(entries) == 2
		assert {entry["eventType"] for entry in entries} == {
			AuditLogEventType.AUTHENTICATION_LOGIN_FAILED,
			AuditLogEventType.AUTHENTICATION_LOGIN_SUCCEEDED,
		}

		response = test_client.post("/admin/audit-log", auth=(ADMIN_USER, ADMIN_PASS), json={"filter": {"username": "*other*"}})
		entries = response.json()
		assert len(entries) == 1
		assert entries[0]["username"] == "otheruser"

		response = test_client.post("/admin/audit-log", auth=(ADMIN_USER, ADMIN_PASS), json={"filter": {"username": "*user*"}})
		entries = response.json()
		assert {entry["username"] for entry in entries} == {"adminuser", "otheruser"}

		response = test_client.post("/admin/audit-log", auth=(ADMIN_USER, ADMIN_PASS), json={"filter": {"hostId": "client-*"}})
		entries = response.json()
		assert len(entries) == 3
		assert {entry["hostId"] for entry in entries} == {
			"client-one.example.test",
			"client-two.example.test",
			"client-three.example.test",
		}

		response = test_client.post(
			"/admin/audit-log",
			auth=(ADMIN_USER, ADMIN_PASS),
			json={"filter": {"eventType": AuditLogEventType.AUTHENTICATION_LOGIN_SUCCEEDED, "username": "*admin*"}},
		)
		entries = response.json()
		assert len(entries) == 1
		assert entries[0]["eventType"] == AuditLogEventType.AUTHENTICATION_LOGIN_SUCCEEDED
		assert entries[0]["username"] == "adminuser"

		response = test_client.post(
			"/admin/audit-log",
			auth=(ADMIN_USER, ADMIN_PASS),
			json={"filter": {"eventType": AuditLogEventType.AUTHENTICATION_LOGIN_FAILED, "username": "*other*"}},
		)
		entries = response.json()
		assert len(entries) == 0

		response = test_client.post("/admin/audit-log", auth=(ADMIN_USER, ADMIN_PASS), json={"filter": {"actorType": "depot"}})
		entries = response.json()
		assert len(entries) == 1
		assert entries[0]["actorType"] == "depot"
		assert entries[0]["username"] == "depot.example.test"

		response = test_client.post("/admin/audit-log", auth=(ADMIN_USER, ADMIN_PASS), json={"filter": {"actorType": "user"}})
		entries = response.json()
		assert len(entries) == 3
		assert {entry["actorType"] for entry in entries} == {"user"}

		response = test_client.post("/admin/audit-log", auth=(ADMIN_USER, ADMIN_PASS), json={"filter": {"actorType": ["user", "depot"]}})
		entries = response.json()
		assert len(entries) == 4
		assert {entry["actorType"] for entry in entries} == {"user", "depot"}

		response = test_client.post(
			"/admin/audit-log",
			auth=(ADMIN_USER, ADMIN_PASS),
			json={"filter": {"actorType": "depot", "eventType": AuditLogEventType.AUTHENTICATION_LOGOUT}},
		)
		entries = response.json()
		assert len(entries) == 1
		assert entries[0]["actorType"] == "depot"


async def test_get_audit_log_list_uses_database_sorting_and_limit(admininterface: ModuleType) -> None:
	class Backend:
		method = ""
		kwargs: dict[str, Any] = {}  # noqa: RUF012

		async def async_call(self, method: str, **kwargs: Any) -> list:
			self.method = method
			self.kwargs = kwargs
			return []

	recording_backend = Backend()
	with patch.object(admininterface, "get_unprotected_backend", lambda: recording_backend):
		response = await admininterface.get_audit_log_list(
			filter={
				"eventType": AuditLogEventType.AUTHENTICATION_LOGIN_SUCCEEDED,
				"username": "*admin*",
				"actorType": "user",
			},
			orderBy={"authMethods": "asc"},
			limit=500,
		)

	assert json.loads(response.body) == []
	assert recording_backend.method == "auditLog_getObjects"
	assert recording_backend.kwargs == {
		"filter": {
			"eventType": AuditLogEventType.AUTHENTICATION_LOGIN_SUCCEEDED,
			"username": "*admin*",
			"actorType": "user",
		},
		"orderBy": {"authMethods": "asc"},
		"limit": 500,
	}


def test_get_audit_log_list_post_uses_body_sorting_and_limit(admininterface: ModuleType, test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	audit_log_event_enabled.cache_clear()

	class Backend:
		method = ""
		kwargs: dict[str, Any] = {}  # noqa: RUF012

		async def async_call(self, method: str, **kwargs: Any) -> list:
			self.method = method
			self.kwargs = kwargs
			return []

	recording_backend = Backend()
	with patch.object(admininterface, "get_unprotected_backend", lambda: recording_backend):
		response = test_client.post(
			"/admin/audit-log",
			auth=(ADMIN_USER, ADMIN_PASS),
			headers={"Content-Type": "application/json"},
			content=json.dumps(
				{
					"filter": {"username": "*admin*"},
					"orderBy": {"created": "asc"},
					"limit": 500,
				}
			),
		)

	assert response.status_code == 200
	assert response.json() == []
	assert recording_backend.method == "auditLog_getObjects"
	assert recording_backend.kwargs == {
		"filter": {"username": "*admin*"},
		"orderBy": {"created": "asc"},
		"limit": 500,
	}


def test_admin_interface_renders_audit_log_event_type_filter_from_enum(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	response = test_client.get("/admin/", auth=(ADMIN_USER, ADMIN_PASS))
	assert response.status_code == 200

	html = response.text
	assert html.count('class="audit-log-event-type-checkbox"') == len(AuditLogEventType)
	for event_type in AuditLogEventType:
		assert f'value="{event_type.value}"' in html


@pytest.mark.parametrize(
	"rpc_request_data, expected_response",
	[
		({"client_addr": "<local_ip>"}, [200, None, "<local_ip>", 1]),
		({"client_addr": "192.168.2.1"}, [200, None, "192.168.2.1", 0]),
		(None, [500, {"message": "client_addr missing"}, None, 1]),
	],
)
async def test_delete_client_sessions(
	config: Config,  # noqa: F811
	admininterface: ModuleType,
	test_client: OpsiconfdTestClient,  # noqa: F811
	rpc_request_data: Any,
	expected_response: Any,
) -> None:
	res = test_client.get("/admin/", auth=(ADMIN_USER, ADMIN_PASS))
	assert res.status_code == 200
	redis = redis_client()
	session = dict(res.cookies.items()).get("opsiconfd-session")
	sessions = []
	local_ip = None
	for key in redis.scan_iter(f"{config.redis_key('session')}:*", count=1000):
		sess = key.decode("utf8").rsplit(":", 1)[-1]
		sessions.append(sess)
		if sess == session:
			val = redis.hget(key, "client_addr")
			assert val
			local_ip = val.decode("utf8")

	rpc_request_data = json.loads(json.dumps(rpc_request_data).replace("<local_ip>", local_ip or ""))
	expected_response = json.loads(json.dumps(expected_response).replace("<local_ip>", local_ip or ""))

	assert session in sessions

	headers = Headers()
	scope = {"method": "GET", "type": "http", "headers": headers}
	test_request = Request(scope=scope)
	test_request._json = rpc_request_data
	body = f"{rpc_request_data}"
	test_request._body = body.encode()

	response = await admininterface.delete_client_sessions(test_request)

	response_dict = json.loads(response.body)
	assert response.status_code == expected_response[0]

	if expected_response[1]:
		assert response_dict.get("message", None) == expected_response[1].get("message")

	if response_dict.get("message") is None:
		assert response_dict.get("client") == expected_response[2]

	if response.status_code == 200 and response_dict.get("client") == local_ip:
		assert response_dict.get("sessions") == [session]
		assert len(response_dict.get("redis-keys")) == expected_response[3]


def test_open_grafana(test_client: OpsiconfdTestClient, config: Config) -> None:  # noqa: F811  # noqa: F811
	async def create_dashboard_user() -> tuple[str, str]:
		return "", ""

	with patch("opsiconfd.application.admininterface.create_dashboard_user", create_dashboard_user):
		test_client.auth = (ADMIN_USER, ADMIN_PASS)

		with get_config({"grafana_external_url": "https://grafana.test/"}):
			# External grafana server
			response = test_client.get(f"https://127.0.0.1:{config.port}/admin/grafana", follow_redirects=False)
			assert response.status_code == 307
			assert response.headers.get("location") == "https://grafana.test/d/opsiconfd_main/opsiconfd-main-dashboard?kiosk=tv"

		with get_config({"grafana_external_url": f"https://{FQDN}:3000"}):
			# Same server, different port
			response = test_client.get(f"https://{FQDN}:{config.port}/admin/grafana", follow_redirects=False)
			assert response.status_code == 307
			assert response.headers.get("location") == f"https://{FQDN}:3000/d/opsiconfd_main/opsiconfd-main-dashboard?kiosk=tv"

			# Same server, different port, request to different address (first redirect to fqdn)
			response = test_client.get(f"https://127.0.0.1:{config.port}/admin/grafana", follow_redirects=False)
			assert response.status_code == 307
			assert response.headers.get("location") == f"https://{FQDN}:{config.port}/admin/grafana"

		with get_config({"grafana_external_url": "/grafana-proxy"}):
			# opsiconfd as reverse proxy for grafana
			response = test_client.get(f"https://127.0.0.1:{config.port}/admin/grafana", follow_redirects=False)
			assert response.status_code == 307
			assert response.headers.get("location") == "/grafana-proxy/d/opsiconfd_main/opsiconfd-main-dashboard?kiosk=tv"


def test_get_num_servers(admininterface: ModuleType, test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	assert admininterface.get_num_servers() == 1
	with depot_jsonrpc(test_client, "", "test-depot.uib.local"):
		assert admininterface.get_num_servers() == 2
	assert admininterface.get_num_servers() == 1


def test_get_num_clients(admininterface: ModuleType, test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	assert admininterface.get_num_clients() == 0
	with (
		create_client_via_jsonrpc(test_client, "", "test-client1.uib.local"),
		create_client_via_jsonrpc(test_client, "", "test-client2.uib.local"),
		create_client_via_jsonrpc(test_client, "", "test-client3.uib.local"),
	):
		assert admininterface.get_num_clients() == 3
	assert admininterface.get_num_clients() == 0


async def test_get_rpc_count(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	with patch("opsiconfd.application.jsonrpc.AWAIT_STORE_RPC_INFO", True):
		for _ in range(10):
			await run_in_threadpool(
				call_rpc,
				test_client,
				[{"id": 1, "method": "host_getIdents", "params": [None]}],
				[False],
			)
		res = await run_in_threadpool(test_client.get, "/admin/rpc-count", auth=(ADMIN_USER, ADMIN_PASS))
		assert res.status_code == 200
		assert res.json() == {"rpc_count": 10}


def test_get_session_list(test_client: OpsiconfdTestClient, config: Config) -> None:  # noqa: F811  # noqa: F811
	addr = test_client.get_client_address()
	res = test_client.get("/admin/session-list", auth=(ADMIN_USER, ADMIN_PASS))
	assert res.status_code == 200
	body = res.json()
	assert len(body) == 1

	for idx in range(10):
		test_client.reset_cookies()
		test_client.set_client_address("192.168.36." + str(idx), idx * 1000)
		call_rpc(test_client, [{"id": 1, "method": "host_getIdents", "params": [None]}], [False])

	test_client.set_client_address(addr[0], addr[1])
	test_client.reset_cookies()
	res = test_client.get("/admin/session-list", auth=(ADMIN_USER, ADMIN_PASS))
	assert res.status_code == 200
	body = res.json()
	assert len(body) == 12

	for _idx in range(2, 12):
		assert body[_idx].get("address") == "192.168.36." + str(_idx - 2)
		assert body[_idx].get("user_agent") == "testclient"
		assert body[_idx].get("max_age") == config.session_lifetime


def test_unlock_product(test_client: OpsiconfdTestClient, backend: UnprotectedBackend) -> None:  # noqa: F811  # noqa: F811
	test_products = [
		{"id": "test_product01", "name": "Test Product 01", "productVersion": "1.0", "packageVersion": "1", "priority": 80},
		{"id": "test_product02", "name": "Test Product 02", "productVersion": "1.0", "packageVersion": "1", "priority": 81},
		{"id": "test_product03", "name": "Test Product 03", "productVersion": "1.0", "packageVersion": "1", "priority": 70},
	]
	test_depots = ["test-depot.uib.local", "test2-depot.uib.local"]
	products = ["test_product01", "test_product02"]

	with (
		depot_jsonrpc(test_client, "", test_depots[0]),
		depot_jsonrpc(test_client, "", test_depots[1]),
		products_jsonrpc(test_client, "", test_products, test_depots),
	):
		locked_products = backend.productOnDepot_getObjects(locked=True)
		# check that no products are locked
		assert locked_products == []
		# lock 2 products and check that the products are locked
		for product in products:
			backend.lockProduct(product)
		locked_products = backend.productOnDepot_getObjects(depotId=test_depots[0], locked=True)
		assert len(locked_products) == 2
		for product in products:
			assert product in [p.productId for p in locked_products]
		locked_products = backend.productOnDepot_getObjects(depotId=test_depots[1], locked=True)
		assert len(locked_products) == 2
		for product in products:
			assert product in [p.productId for p in locked_products]
		# unlock product 1 on one depot and check that product 1 is unlocked on depot 1 and product 2 is still locked
		result = test_client.post(f"/admin/products/{products[0]}/unlock", auth=(ADMIN_USER, ADMIN_PASS), json={"depots": [test_depots[0]]})
		assert result.status_code == 200
		locked_products = backend.productOnDepot_getObjects(locked=True)
		assert len(locked_products) == 3
		locked_products = backend.productOnDepot_getObjects(depotId=test_depots[0], locked=True)
		assert len(locked_products) == 1
		assert locked_products[0].productId == products[1]
		locked_products = backend.productOnDepot_getObjects(depotId=test_depots[1], locked=True)
		assert len(locked_products) == 2
		for product in products:
			assert product in [p.productId for p in locked_products]
		# unlock product 1 on all depots
		result = test_client.post(f"/admin/products/{products[0]}/unlock", auth=(ADMIN_USER, ADMIN_PASS), json={"depots": test_depots})
		assert result.status_code == 200
		locked_products = backend.productOnDepot_getObjects(productId=products[0], locked=True)
		assert locked_products == []


def test_unlock_all_products(test_client: OpsiconfdTestClient, backend: UnprotectedBackend) -> None:  # noqa: F811  # noqa: F811
	test_products = [
		{"id": "test_product01", "name": "Test Product 01", "productVersion": "1.0", "packageVersion": "1", "priority": 80},
		{"id": "test_product02", "name": "Test Product 02", "productVersion": "1.0", "packageVersion": "1", "priority": 81},
		{"id": "test_product03", "name": "Test Product 03", "productVersion": "1.0", "packageVersion": "1", "priority": 70},
	]
	test_depots = ["test-depot.uib.local", "test2-depot.uib.local"]
	product = "test_product03"

	with (
		depot_jsonrpc(test_client, "", test_depots[0]),
		depot_jsonrpc(test_client, "", test_depots[1]),
		products_jsonrpc(test_client, "", test_products, test_depots),
	):
		# check that no products are locked
		locked_products = backend.productOnDepot_getObjects(locked=True)
		assert locked_products == []
		# lock product on all depots and check lock status
		backend.lockProduct(product)
		locked_products = backend.productOnDepot_getObjects(locked=True)
		assert len(locked_products) == 2
		# unlock all products on all depots and check that all products are unlocked
		result = test_client.post("/admin/products/unlock", auth=(ADMIN_USER, ADMIN_PASS))
		assert result.status_code == 200
		locked_products = backend.productOnDepot_getObjects(locked=True)
		assert locked_products == []


def test_get_locked_products_list(
	test_client: OpsiconfdTestClient,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
) -> None:
	test_products = [
		{"id": "test_product01", "name": "Test Product 01", "productVersion": "1.0", "packageVersion": "1", "priority": 80},
		{"id": "test_product02", "name": "Test Product 02", "productVersion": "1.0", "packageVersion": "1", "priority": 81},
		{"id": "test_product03", "name": "Test Product 03", "productVersion": "1.0", "packageVersion": "1", "priority": 70},
	]
	test_depots = ["test-depot.uib.local", "test2-depot.uib.local"]
	products = ["test_product01", "test_product02"]

	with (
		depot_jsonrpc(test_client, "", test_depots[0]),
		depot_jsonrpc(test_client, "", test_depots[1]),
		products_jsonrpc(test_client, "", test_products, test_depots),
	):
		# lock products on depots
		for product in products:
			backend.lockProduct(product, test_depots)

		result = test_client.get("/admin/locked-products-list", auth=(ADMIN_USER, ADMIN_PASS))
		assert result.status_code == 200
		assert result.json() == {products[0]: test_depots, products[1]: test_depots}


def test_get_addon_list(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	response = test_client.get("/admin/addons", auth=(ADMIN_USER, ADMIN_PASS))
	assert response.status_code == 200
	print(response.json())
	addons = AddonManager().addons
	print(addons)
	assert len(response.json()) == len(addons)


def test_get_failed_addons(test_client: OpsiconfdTestClient, config: Config, cleanup: FixtureFunction) -> None:  # noqa: F811
	config.addon_dirs = [os.path.abspath("tests/data/addons")]

	addon_manager = AddonManager()
	addon_manager.load_addons()

	response = test_client.get("/admin/addons/failed", auth=(ADMIN_USER, ADMIN_PASS))
	assert response.status_code == 200
	assert len(response.json()) == 1
	print(response.json())
	assert response.json()[0].get("name") == "test3"
	assert response.json()[0].get("error") == "name 'error' is not defined"


def test_get_routes(
	config: Config,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
	cleanup: Callable,  # noqa: F811
) -> None:
	# uses clean up from addon manager test (auto run is true)
	response = test_client.get("/admin/routes", auth=(ADMIN_USER, ADMIN_PASS))
	assert response.status_code == 200

	routes_to_test = {
		"/": "opsiconfd.application.main.index_head",
		"/admin/": "opsiconfd.application.admininterface.admin_interface_index",
		"/admin/audit-log": "opsiconfd.application.admininterface.get_audit_log_list",
		"/admin/addons": "opsiconfd.application.admininterface.get_addon_list",
		"/admin/addons/install": "opsiconfd.application.admininterface.install_addon",
		"/admin/blocked-clients": "opsiconfd.application.admininterface.get_blocked_clients",
		"/admin/config": "opsiconfd.application.admininterface.get_confd_conf",
		"/admin/delete-client-sessions": "opsiconfd.application.admininterface.delete_client_sessions",
		"/admin/grafana": "opsiconfd.application.admininterface.open_grafana",
		"/admin/locked-products-list": "opsiconfd.application.admininterface.get_locked_products_list",
		"/admin/products/unlock": "opsiconfd.application.admininterface.unlock_all_products",
		"/admin/products/{product}/unlock": "opsiconfd.application.admininterface.unlock_product",
		"/admin/reload": "opsiconfd.application.admininterface.reload",
		"/admin/routes": "opsiconfd.application.admininterface.get_routes",
		"/admin/rpc-count": "opsiconfd.application.admininterface.get_rpc_count",
		"/admin/rpc-list": "opsiconfd.application.admininterface.get_rpc_list",
		"/admin/session-list": "opsiconfd.application.admininterface.get_session_list",
		"/admin/unblock-all": "opsiconfd.application.admininterface.unblock_all_clients",
		"/admin/unblock-client": "opsiconfd.application.admininterface.unblock_client",
	}
	# test if default routes are in the list
	response_body = json.loads(response.content)
	print(response_body)
	for key in routes_to_test:
		assert key in response_body
		assert routes_to_test.get(key) == response_body.get(key)

	# load addon
	config.addon_dirs = [os.path.abspath("tests/data/addons")]
	os.path.join(tempfile.gettempdir(), "opsiconfd_test_addon", "test1_on_load")
	addon_manager = AddonManager()
	addon_manager.load_addons()

	response = test_client.get("/admin/routes", auth=(ADMIN_USER, ADMIN_PASS))
	assert response.status_code == 200

	addon_routes = {
		"/addons/test1": "opsiconfd.addon.test1.index",
		"/addons/test1/api/{any:path}": "opsiconfd.addon.test1.rest.route_get",
		"/addons/test1/login": "opsiconfd.addon.test1.login",
		"/addons/test1/logout": "opsiconfd.addon.test1.logout",
		"/addons/test1/public": "opsiconfd.addon.test1.public",
		"/addons/test1/static": "starlette.staticfiles",
	}

	# test if appon routes are in the list
	response_body = json.loads(response.content)
	for key in addon_routes:
		assert key in response_body
		assert addon_routes.get(key) == response_body.get(key)

	addon_manager.unload_addon("test1")


def test_licensing_info(test_client: OpsiconfdTestClient, backend: UnprotectedBackend) -> None:  # noqa: F811
	obsolet_modules = backend.backend_getLicensingInfo(True, True).get("obsolete_modules", [])
	print(obsolet_modules)
	response = test_client.get("/admin/licensing_info", auth=(ADMIN_USER, ADMIN_PASS))
	assert response.status_code == 200
	lic_data = response.json()
	print(response.json())
	assert isinstance(lic_data.get("info"), dict)
	assert lic_data.get("info").get("customer_name") is not None
	for module in obsolet_modules:
		assert module not in lic_data.get("info").get("module_dates", {})

	for clients in ("macos_clients", "linux_clients", "windows_clients", "all_clients"):
		assert isinstance(lic_data.get("info").get(clients), int)


def test_welcome_page(config: Config, test_client: OpsiconfdTestClient) -> None:  # noqa: F811  # noqa: F811
	res = test_client.get("/welcome", auth=(ADMIN_USER, ADMIN_PASS))
	assert res.status_code == 200
	assert "<h1>Welcome to opsi!</h1>" in res.content.decode("utf8")


def test_create_depot(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	res = test_client.post("/admin/depot-create", auth=(ADMIN_USER, ADMIN_PASS), json={"id": "test-depot.uib.local"})
	assert res.status_code == 200

	data = [{"id": 1, "method": "host_getObjects", "params": [[], {"id": "test-depot.uib.local"}]}]
	result = test_client.post("/rpc", auth=(ADMIN_USER, ADMIN_PASS), json=data)
	assert result.status_code == 200
	assert len(result.json().get("result")) == 1
	depot = result.json().get("result")[0]
	assert depot.get("id") == "test-depot.uib.local"
	assert depot.get("depotRemoteUrl") == "smb://test-depot.uib.local/opsi_depot"

	res = test_client.post("/admin/depot-create", auth=(ADMIN_USER, ADMIN_PASS), json={})
	assert res.status_code == 422
	assert res.json()["message"] == "Depot ID missing"

	res = test_client.post("/admin/depot-create", auth=(ADMIN_USER, ADMIN_PASS), json={"id": "test-depot.uib.local"})
	assert res.status_code == 422
	assert res.json()["message"] == "Depot already exists"


def test_create_agent_user(
	backend: UnprotectedBackend,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	password = "Secret123!"
	res = test_client.post(
		"/admin/create-user", auth=(ADMIN_USER, ADMIN_PASS), json={"user_id": "agent-user1", "password": password, "agent": True}
	)
	assert res.status_code == 200
	user = backend.user_getObjects(id="agent-user1")[0]
	assert user.groups == ["{agent}"]
	assert user.passwordHash

	res = test_client.get("/admin/user-list", auth=(ADMIN_USER, ADMIN_PASS))
	assert res.status_code == 200
	entries = {entry["id"]: entry for entry in res.json()}
	assert entries["agent-user1"]["groups"] == ["{agent}"]
	assert entries["agent-user1"]["internal_auth"] is True
	for secret in ("otpSecret", "tokenHash", "passwordHash", "encryptedPassword"):
		assert secret not in entries["agent-user1"]


@pytest.mark.parametrize("other", ("admin", "readonly"))
def test_create_agent_user_with_admin_or_readonly_is_rejected(
	backend: UnprotectedBackend,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
	other: str,
) -> None:
	res = test_client.post(
		"/admin/create-user",
		auth=(ADMIN_USER, ADMIN_PASS),
		json={"user_id": "agent-user2", "password": "Secret123!", "agent": True, other: True},
	)
	assert res.status_code == 400
	assert res.json()["message"] == "An agent cannot be admin or readonly"
	assert not backend.user_getObjects(id="agent-user2")


def test_messagebus_connected_clients_agent_ids(config: Config, test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	redis = redis_client()
	prefix = f"{config.redis_key('messagebus')}:connections"
	redis.hincrby(f"{prefix}:agents:agent-user3", "websocket_count", 1)
	redis.sadd(f"{prefix}:index:agents", "agent-user3")
	redis.hincrby(f"{prefix}:users:admin-user3", "websocket_count", 1)
	redis.sadd(f"{prefix}:index:users", "admin-user3")

	res = test_client.get("/admin/messagebus-connected-clients", auth=(ADMIN_USER, ADMIN_PASS))
	assert res.status_code == 200
	data = res.json()
	assert data["agent_ids"] == ["agent-user3"]
	assert data["user_ids"] == ["admin-user3"]
	assert data["client_ids"] == []
	assert data["depot_ids"] == []


@pytest.mark.parametrize("params, expected_groups", (({"admin": True}, ["{admingroup}"]), ({"readonly": True}, ["{readonly}"]), ({}, [])))
def test_create_user_without_agent(
	backend: UnprotectedBackend,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
	params: dict[str, bool],
	expected_groups: list[str],
) -> None:
	res = test_client.post(
		"/admin/create-user", auth=(ADMIN_USER, ADMIN_PASS), json={"user_id": "normal-user1", "password": "Secret123!", **params}
	)
	assert res.status_code == 200
	assert backend.user_getObjects(id="normal-user1")[0].groups == expected_groups


@pytest.mark.parametrize(
	"params, expected",
	(
		({"description": "Build server agent"}, "Build server agent"),
		({"description": ""}, None),
		({}, None),
		({"description": "x" * 255}, "x" * 255),
		({"description": "Build server agent", "agent": True}, "Build server agent"),
	),
)
def test_create_user_description(
	backend: UnprotectedBackend,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
	params: dict[str, Any],
	expected: str | None,
) -> None:
	res = test_client.post(
		"/admin/create-user", auth=(ADMIN_USER, ADMIN_PASS), json={"user_id": "description-user1", "password": "Secret123!", **params}
	)
	assert res.status_code == 200
	assert backend.user_getObjects(id="description-user1")[0].description == expected

	res = test_client.get("/admin/user-list", auth=(ADMIN_USER, ADMIN_PASS))
	assert res.status_code == 200
	entry = {entry["id"]: entry for entry in res.json()}["description-user1"]
	assert entry["description"] == expected
	for secret in ("otpSecret", "tokenHash", "passwordHash", "encryptedPassword"):
		assert secret not in entry


@pytest.mark.parametrize(
	"description, http_status",
	(("x" * 256, 422), (123, 400), (["a"], 400)),
)
def test_create_user_invalid_description(
	backend: UnprotectedBackend,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
	description: Any,
	http_status: int,
) -> None:
	res = test_client.post(
		"/admin/create-user",
		auth=(ADMIN_USER, ADMIN_PASS),
		json={"user_id": "description-user2", "password": "Secret123!", "description": description},
	)
	assert res.status_code == http_status
	assert not backend.user_getObjects(id="description-user2")


def test_messagebus_channel_info_filter(config: Config, test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	redis = redis_client()
	prefix = f"{config.redis_key('messagebus')}:channels:event:test-channel-info"
	keys = []
	try:
		for num in range(750):
			key = f"{prefix}-{num}"
			keys.append(key)
			redis.xadd(key, {"a": "1"})
			redis.hset(f"{key}:info", mapping={"owner-id": "owner-a" if num % 3 else "owner-b", "reader-count": num})
		redis.xadd(f"{prefix}-without-info", {"a": "1"})
		keys.append(f"{prefix}-without-info")

		res = test_client.post(
			"/admin/messagebus-channel-info", auth=(ADMIN_USER, ADMIN_PASS), json={"filter": {"channel": "test-channel-info"}}
		)
		assert res.status_code == 200
		channels = res.json()["channels"]["event"]
		assert len(channels) == 751
		assert channels["test-channel-info-0"] == {"owner-id": "owner-b", "reader-count": "0"}
		assert channels["test-channel-info-without-info"] == {}

		res = test_client.post(
			"/admin/messagebus-channel-info",
			auth=(ADMIN_USER, ADMIN_PASS),
			json={"filter": {"channel": "test-channel-info", "owner-id": "owner-b"}},
		)
		channels = res.json()["channels"]["event"]
		assert len(channels) == 250
		assert all(info["owner-id"] == "owner-b" for info in channels.values())
	finally:
		redis.unlink(*keys, *(f"{key}:info" for key in keys))
