# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
session tests
"""

import time
import uuid
from asyncio import sleep
from collections.abc import Generator
from typing import Any, cast
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI, HTTPException
from opsi.crypt.hash import hash_password
from opsi.opsi.service.model.object import (
	AuditLog,
	AuditLogAuthentication,
	AuditLogAuthenticationLogoutReason,
	AuditLogEventType,
	OpsiClient,
	OpsiDepotserver,
	User,
)
from opsi.time import unix_timestamp
from starlette.datastructures import Headers

from opsiconfd import session as session_module
from opsiconfd.application import app
from opsiconfd.auth.const import AuthenticationMethod
from opsiconfd.auth.shares import resolve_share_path
from opsiconfd.redis import async_redis_client, ip_address_to_redis_key
from opsiconfd.session import (
	AccessRole,
	OPSISession,
	SessionManager,
	SessionMiddleware,
	add_public_paths,
	check_blocked,
	get_required_access_role,
)
from opsiconfd.utils import asyncio_create_task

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
	get_config,
	get_opsi_config,
	test_client,
)

ACCESS_TEST_PASSWORD = "Secret123!"
ACCESS_CALLERS = ("anonymous", "client", "agent", "user", "depot", "admin")
# Method, path, callers with access and the status code they get. All other callers get 401.
ACCESS_TABLE: tuple[tuple[str, str, tuple[str, ...], int], ...] = (
	("GET", "/login", ACCESS_CALLERS, 200),
	("GET", "/auth/authenticated", ACCESS_CALLERS[1:], 200),
	("PROPFIND", "/dav", ACCESS_CALLERS[1:], 207),
	("GET", "/admin/addons", ("depot", "admin"), 200),
	("GET", "/no-such-path", ("depot", "admin"), 404),
)


@pytest.mark.parametrize(
	"path, expected",
	(
		("/", AccessRole.PUBLIC),
		("/auth/login", AccessRole.PUBLIC),
		("/auth/login/x", AccessRole.PUBLIC),
		("/static/x.css", AccessRole.PUBLIC),
		# Public paths match whole path segments only
		("/auth/loginx", AccessRole.AUTHENTICATED),
		("/staticx", AccessRole.ADMIN),
		("/auth/authenticated", AccessRole.AUTHENTICATED),
		("/rpc", AccessRole.AUTHENTICATED),
		("/messagebus/v1", AccessRole.AUTHENTICATED),
		("/file-transfer/x", AccessRole.AUTHENTICATED),
		("/admin", AccessRole.ADMIN),
		("/addons/test1", AccessRole.ADMIN),
		("/no-such-path", AccessRole.ADMIN),
		("", AccessRole.ADMIN),
		# Shares
		("/public/x", AccessRole.PUBLIC),
		("/dav/public/x", AccessRole.PUBLIC),
		("/depot/x", AccessRole.AUTHENTICATED),
		("/dav/repository/x", AccessRole.AUTHENTICATED),
		("/dav", AccessRole.AUTHENTICATED),
		("/dav/no-such-share", AccessRole.ADMIN),
	),
)
def test_get_required_access_role(path: str, expected: AccessRole) -> None:
	assert get_required_access_role(path, ["/auth/login", "/static"], resolve_share_path(path)) == expected


def test_get_required_access_role_share_overrides_public_path() -> None:
	assert get_required_access_role("/depot/x", ["/depot"], resolve_share_path("/depot/x")) == AccessRole.AUTHENTICATED


@pytest.mark.parametrize(
	"name, expected",
	(
		("ACCESS_ROLE_PUBLIC", AccessRole.PUBLIC),
		("ACCESS_ROLE_AUTHENTICATED", AccessRole.AUTHENTICATED),
		("ACCESS_ROLE_ADMIN", AccessRole.ADMIN),
	),
)
def test_deprecated_access_role_constants(name: str, expected: AccessRole) -> None:
	with pytest.warns(DeprecationWarning, match=f"{name} is deprecated, use AccessRole.{expected.name} instead"):
		assert getattr(session_module, name) is expected


@pytest.fixture
def access_callers(backend: UnprotectedBackend) -> Generator[dict[str, tuple[str, str] | None]]:  # noqa: F811
	client = OpsiClient(id="access-client.opsi.test", opsiHostKey="af521906af3c4666bed30a1774639ff8")
	depot = OpsiDepotserver(id="access-depot.opsi.test", opsiHostKey="3d58924c50167a2ec547de0976855861")
	backend.host_createObjects([client, depot])
	users = {"agent": ["{agent}"], "user": ["other-group"]}
	backend.user_createObjects(
		[User(id=f"access_{name}", passwordHash=hash_password(ACCESS_TEST_PASSWORD), groups=groups) for name, groups in users.items()]
	)
	assert client.opsiHostKey and depot.opsiHostKey
	# Allow users that are neither in the admin nor in the read-only group to connect
	with get_config({"auth_allowed_groups": []}):
		yield {
			"anonymous": None,
			"client": (client.id, client.opsiHostKey),
			"agent": ("access_agent", ACCESS_TEST_PASSWORD),
			"user": ("access_user", ACCESS_TEST_PASSWORD),
			"depot": (depot.id, depot.opsiHostKey),
			"admin": (ADMIN_USER, ADMIN_PASS),
		}


@pytest.mark.parametrize("caller", ACCESS_CALLERS)
def test_access_by_caller(
	test_client: OpsiconfdTestClient,  # noqa: F811
	access_callers: dict[str, tuple[str, str] | None],
	caller: str,
) -> None:
	test_client.reset_cookies()
	test_client.auth = access_callers[caller] or ("", "")
	for method, path, allowed_callers, status_code in ACCESS_TABLE:
		res = test_client.request(method=method, url=path)
		assert res.status_code == (status_code if caller in allowed_callers else 401), f"{method} {path}"


def test_session_set_identity_replaces_previous_identity() -> None:
	with get_opsi_config(
		[
			{"category": "groups", "config": "admingroup", "value": "opsi-admin-group"},
			{"category": "groups", "config": "readonly", "value": "opsi-readonly-group"},
		]
	):
		session = OPSISession(client_addr="172.10.11.12")

		session.set_user_identity(username="user1", groups={"opsi-admin-group", "opsi-readonly-group", "other"})
		assert session.authenticated
		assert (session.username, session.user_type) == ("user1", "user")
		assert (session.is_admin, session.is_read_only, session.is_agent) == (True, True, False)

		session.set_host_identity(host_id="client1.opsi.test", host_type="OpsiClient")
		assert session.authenticated
		assert (session.username, session.user_type) == ("client1.opsi.test", "client")
		assert (session.is_admin, session.is_read_only, session.is_agent) == (False, False, False)
		assert session.user_groups == set()

		session.set_host_identity(host_id="depot1.opsi.test", host_type="OpsiDepotserver")
		assert (session.user_type, session.is_admin) == ("depot", True)

		session.set_user_identity(username="agent1", groups={"other"}, is_agent=True)
		assert (session.username, session.user_type) == ("agent1", "agent")
		assert (session.host_id, session.host_type) == (None, None)
		assert (session.is_admin, session.is_read_only, session.is_agent) == (False, False, True)


def test_add_public_paths_registers_paths_idempotently() -> None:
	app = FastAPI()
	public_paths = ["/existing"]
	app.add_middleware(cast(Any, SessionMiddleware), public_path=public_paths)

	add_public_paths(app, ("/addons/example/app", "/addons/example/api"))
	add_public_paths(app, ("/addons/example/app",))

	assert public_paths == ["/existing", "/addons/example/app", "/addons/example/api"]


def test_add_public_paths_rejects_root_and_missing_middleware() -> None:
	with pytest.raises(ValueError, match="non-root absolute"):
		add_public_paths(FastAPI(), ("/",))

	app = FastAPI()
	with pytest.raises(RuntimeError, match="SessionMiddleware"):
		add_public_paths(app, ("/addons/example/app",))


def test_session_serialize() -> None:
	client_addr = "172.10.11.12"
	session = OPSISession(client_addr=client_addr)
	data = session.serialize()
	session2 = OPSISession.from_serialized(data)
	assert session.serialize() == session2.serialize()


async def test_session_store_and_load() -> None:
	redis = await async_redis_client()
	client_addr = "172.10.11.12"

	sess1 = OPSISession(client_addr=client_addr)
	sess1.is_read_only = False
	sess1.is_admin = True
	sess1.username = "test"
	sess1.user_groups = {"group1", "group2", "group3"}
	sess1.max_age = 123
	sess1.auth_methods = {AuthenticationMethod.PASSWORD_LDAP, AuthenticationMethod.TOTP}

	await sess1.init()

	assert not sess1.expired
	assert not sess1.deleted
	assert sess1.persistent

	await sess1.store()

	assert not sess1.modifications

	# Load the same session in a new object
	sess2 = OPSISession(client_addr=client_addr, session_id=sess1.session_id)
	await sess2.load()
	assert not sess2.modifications
	assert sess2.is_read_only == sess1.is_read_only
	assert sess2.is_admin == sess1.is_admin
	assert sess2.username == sess1.username
	assert sess2.user_groups == sess1.user_groups
	assert sess2.max_age == sess1.max_age
	assert sess2.last_used == sess1.last_used
	assert sess2.messagebus_last_used == sess1.messagebus_last_used
	assert sess2.auth_methods == sess1.auth_methods

	# Delete session in redis, full data should be written to redis despite modifications_only is True
	await redis.delete(sess2.redis_key)
	await sleep(1)
	await sess2.update_last_used()
	assert list(sess2.modifications) == ["last_used"]
	await sess2.store(wait=True, modifications_only=True)

	sess3 = OPSISession(client_addr=client_addr, session_id=sess1.session_id)
	await sess3.load()
	assert not sess3.modifications
	assert sess3.is_read_only == sess2.is_read_only
	assert sess3.is_admin == sess2.is_admin
	assert sess3.username == sess2.username
	assert sess3.user_groups == sess2.user_groups
	assert sess3.max_age == sess2.max_age
	assert sess3.last_used == sess2.last_used
	assert sess3.messagebus_last_used == sess2.messagebus_last_used


async def test_session_manager_max_age() -> None:
	with get_config({"session_lifetime": 10}):
		manager = SessionManager(session_check_interval=1)
		asyncio_create_task(manager.manager_task())

		headers = Headers({"User-Agent": "test-agent"})
		sess = await manager.get_session("172.10.11.12", headers=headers)
		assert sess.max_age == 10

		await sess.store()
		await sess.load()
		assert sess.max_age == 10

		headers = Headers({"User-Agent": "test-agent", "x-opsi-session-lifetime": "5"})
		sess = await manager.get_session("172.10.11.12", headers=headers)
		assert sess.max_age == 5

		await sess.store()
		await sess.load()
		assert sess.max_age == 5

		await sess.update_messagebus_last_used()
		assert sess.max_age == 5
		cookie = sess.get_cookie()
		assert cookie
		# Session cookie
		assert "Max-Age" not in cookie

		await sess.store()
		await sess.load()
		assert sess.max_age == 5
		cookie = sess.get_cookie()
		assert cookie
		# Session cookie
		assert "Max-Age" not in cookie

		sess._messagebus_last_used = int(unix_timestamp()) - 60
		assert sess.max_age == 5
		cookie = sess.get_cookie()
		assert cookie
		assert cookie.endswith("Max-Age=5")

		await manager.stop(wait=True)


async def test_session_refresh() -> None:
	redis = await async_redis_client()
	manager = SessionManager(session_check_interval=1)
	asyncio_create_task(manager.manager_task())

	sess = await manager.get_session("172.10.11.12", headers=Headers({"User-Agent": "test-agent"}))
	sess.username = "testuser"
	await sess.store()
	assert sess.version
	res = await redis.hgetall(sess.redis_key)
	assert res[b"version"] == sess.version.encode("utf-8")

	# Change an attribute to see if session is loaded
	await redis.hset(sess.redis_key, "username", "changed-in-redis")

	# Should return True, but session should not be loaded from redis (username unchanged)
	assert await sess.refresh()
	assert sess.username == "testuser"

	await redis.hset(sess.redis_key, "version", str(uuid.uuid4()))
	# Should return True, and session should not be loaded from redis
	assert await sess.refresh()
	assert sess.username == "changed-in-redis"

	# Change an attribute to see if session is loaded
	await redis.hset(sess.redis_key, "username", "changed-in-redis-again")
	# Should return True, but session should not be loaded from redis (username unchanged)
	assert await sess.refresh()
	assert sess.username == "changed-in-redis"

	# Now delete session in redis
	await redis.delete(sess.redis_key)
	# Should return False, session not loaded
	assert not await sess.refresh()

	await manager.stop(wait=True)


async def test_session_manager_store_session() -> None:
	redis = await async_redis_client()
	manager = SessionManager(session_check_interval=1, session_store_interval_min=60)
	asyncio_create_task(manager.manager_task())

	sess1 = await manager.get_session("172.10.11.11", headers=Headers({"User-Agent": "test-agent"}))
	await sess1.store()

	await sleep(2)
	res = await redis.hgetall(sess1.redis_key)
	assert res[b"authenticated"] == b"0"

	sess1.authenticated = True
	await sleep(2)
	res = await redis.hgetall(sess1.redis_key)
	assert res
	assert res[b"authenticated"] == b"1"

	await manager.stop(wait=True)


async def test_session_manager_remove_expired_session() -> None:
	redis = await async_redis_client()
	manager = SessionManager(session_check_interval=1)
	asyncio_create_task(manager.manager_task())

	headers = Headers({"User-Agent": "test-agent", "x-opsi-session-lifetime": "5"})
	sess = await manager.get_session("172.10.11.12", headers=headers)
	sess.authenticated = True
	await sess.store()
	await sleep(3)
	assert sess.session_id in manager.sessions
	res = await redis.hgetall(sess.redis_key)
	assert res
	await sleep(8)
	assert sess.session_id not in manager.sessions
	res = await redis.hgetall(sess.redis_key)
	assert not res
	await manager.stop(wait=True)


async def test_session_manager_expired_session_audit_log(
	backend: UnprotectedBackend,  # noqa: F811
	clean_mysql: None,  # noqa: F811
) -> None:
	with get_config({"audit_log_enabled": True}):
		redis = await async_redis_client()
		manager = SessionManager(session_check_interval=1)
		asyncio_create_task(manager.manager_task())

		headers = Headers({"User-Agent": "test-agent", "x-opsi-session-lifetime": "5"})
		sess = await manager.get_session("172.10.11.12", headers=headers)
		sess.username = ADMIN_USER
		sess.authenticated = True
		await sess.store()

		# Let session expire and get removed by the manager task
		await sleep(8)
		assert sess.session_id not in manager.sessions
		res = await redis.hgetall(sess.redis_key)
		assert not res

		await manager.stop(wait=True)

	audit_logs: list[AuditLog] = []
	for _attempt in range(20):
		audit_logs = backend.auditLog_getObjects(filter={"eventType": AuditLogEventType.AUTHENTICATION_LOGOUT})
		if audit_logs:
			break
		await sleep(0.5)

	assert len(audit_logs) == 1
	audit_log = audit_logs[0]
	assert audit_log.username == ADMIN_USER
	assert audit_log.clientAddress == "172.10.11.12"
	assert audit_log.userAgent == "test-agent"
	assert audit_log.authentication == AuditLogAuthentication(
		authMethods=None, logoutReason=AuditLogAuthenticationLogoutReason.SESSION_EXPIRED
	)

	redis = await async_redis_client()
	manager1 = SessionManager(session_check_interval=1)
	manager2 = SessionManager(session_check_interval=1)
	asyncio_create_task(manager1.manager_task())
	asyncio_create_task(manager2.manager_task())

	headers = Headers({"User-Agent": "test-agent", "x-opsi-session-lifetime": "5"})
	sess1 = await manager1.get_session("172.10.11.12", headers=headers)
	sess1.authenticated = True
	await sess1.store()

	sess2 = await manager2.get_session("172.10.11.12", headers=headers, session_id=sess1.session_id)
	assert sess2.session_id == sess1.session_id

	assert sess1.session_id in manager1.sessions
	assert manager1.sessions[sess1.session_id].authenticated
	assert sess2.session_id in manager2.sessions
	assert manager2.sessions[sess2.session_id].authenticated

	for _ in range(7):
		# Update session usage only in manager1
		await sess1.update_last_used()
		await sleep(1)

	# Session should be removed from manager2 but not from manager1 nor redis
	assert sess1.session_id in manager1.sessions
	assert sess1.session_id not in manager2.sessions
	assert await redis.exists(sess1.redis_key)

	# Reread session from redis
	sess3 = await manager2.get_session("172.10.11.12", headers=headers, session_id=sess1.session_id)
	assert sess3.session_id == sess1.session_id


async def test_session_manager_remove_deleted_session() -> None:
	redis = await async_redis_client()
	manager = SessionManager(session_check_interval=1, session_store_interval_min=1)
	asyncio_create_task(manager.manager_task())

	sess = await manager.get_session("172.10.11.12", headers=Headers({"User-Agent": "test-agent"}))
	sess.authenticated = True
	await sess.store()

	await sleep(3)
	assert sess.session_id in manager.sessions

	await redis.delete(sess.redis_key)
	await sess.update_last_used()
	await sleep(3)
	assert sess.deleted


async def test_session_manager_changed_client_addr() -> None:
	manager = SessionManager(session_check_interval=1)
	asyncio_create_task(manager.manager_task())

	sess1 = await manager.get_session("172.10.11.12", headers=Headers({"User-Agent": "test-agent"}))
	assert sess1
	sess2 = await manager.get_session("172.10.11.13", headers=Headers({"User-Agent": "test-agent"}), session_id=sess1.session_id)
	assert sess2
	assert sess1.session_id != sess2.session_id
	await manager.stop(wait=True)


async def test_session_manager_concurrent() -> None:
	redis = await async_redis_client()
	manager1 = SessionManager(session_check_interval=1)
	manager2 = SessionManager(session_check_interval=1)

	asyncio_create_task(manager1.manager_task())
	asyncio_create_task(manager2.manager_task())

	headers = Headers({"User-Agent": "test-agent", "x-opsi-session-lifetime": "5"})
	sess1 = await manager1.get_session("172.10.11.12", headers=headers)
	await sess1.store()

	res = await redis.hgetall(sess1.redis_key)
	assert res

	headers = Headers({"User-Agent": "test-agent", "x-opsi-session-lifetime": "10"})
	sess2 = await manager2.get_session("172.10.11.12", headers=headers, session_id=sess1.session_id)
	assert sess2.session_id == sess1.session_id
	assert sess2.created == sess1.created
	assert sess2.max_age == 10

	sess2.max_age = 1
	await sleep(2)

	assert sess2.deleted

	res = await redis.hgetall(sess1.redis_key)
	assert not res

	sess1 = await manager1.get_session(
		"172.10.11.12",
		headers=Headers({"User-Agent": "test-agent"}),
		session_id=sess1.session_id,
	)
	# New session
	assert sess1.session_id != sess2.session_id

	await manager1.stop(wait=True)
	await manager2.stop(wait=True)


def test_server_overload(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	with test_client as client:
		session_middleware = None
		middleware = app.middleware_stack
		while True:
			middleware = middleware.app  # ty: ignore[missing-union-attribute]
			if isinstance(middleware, SessionMiddleware):
				session_middleware = middleware
				break

		response = client.get("/session/authenticated")
		assert response.status_code == 200

		# Set overload state for 5 seconds
		session_middleware.set_overload(5)

		# Localhost is not affected by overload
		response = client.get("/session/authenticated")
		assert response.status_code == 200

		# Set client address to be affected by overload
		test_client.set_client_address("4.3.2.1", 12345)
		response = client.get("/session/authenticated")
		assert response.status_code == 503
		assert response.text == "Server overload"
		assert int(response.headers["Retry-After"]) > 1

		# Wait for overload sate to end
		time.sleep(5)
		response = client.get("/session/authenticated")
		assert response.status_code == 200


async def test_ip_address_in_networks_stays_in_event_loop() -> None:
	session_module.reset_networks_cache()
	networks = ("10.0.0.0/8", "192.168.1.5", "2001:db8::/32")
	# Networks are checked without a thread pool hop and without DNS lookup
	with (
		patch("opsiconfd.session.run_in_threadpool", AsyncMock(side_effect=AssertionError("thread pool used"))),
		patch("opsiconfd.session.getaddrinfo", side_effect=AssertionError("DNS lookup")),
	):
		assert await session_module._ip_address_in_networks_or_domains("10.1.2.3", networks)
		assert await session_module._ip_address_in_networks_or_domains("192.168.1.5", networks)
		assert await session_module._ip_address_in_networks_or_domains("2001:db8::1", networks)
		assert await session_module._ip_address_in_networks_or_domains("::ffff:10.1.2.3", networks)
		assert not await session_module._ip_address_in_networks_or_domains("192.168.1.6", networks)
		assert not await session_module._ip_address_in_networks_or_domains("11.0.0.1", networks)


async def test_ip_address_in_domains_cached() -> None:
	session_module.reset_networks_cache()
	lookups: list[str] = []

	def getaddrinfo(host: str, port: int | None) -> list[tuple[int, int, int, str, tuple[str, int]]]:
		lookups.append(host)
		if host == "resolves.example.corp":
			return [(2, 1, 6, "", ("1.2.3.4", 0))]
		raise OSError("Name or service not known")

	domains = ("fails.example.corp", "resolves.example.corp")
	with patch("opsiconfd.session.getaddrinfo", getaddrinfo):
		for _ in range(3):
			assert await session_module._ip_address_in_networks_or_domains("1.2.3.4", domains)
			assert not await session_module._ip_address_in_networks_or_domains("1.2.3.5", domains)
		# Every domain is resolved once, including the failed one
		assert sorted(lookups) == sorted(domains)

		# A matching network is found without any DNS lookup
		lookups.clear()
		assert await session_module._ip_address_in_networks_or_domains("10.0.0.1", ("10.0.0.0/8", "other.example.corp"))
		assert not lookups

		session_module.reset_networks_cache()
		assert await session_module._ip_address_in_networks_or_domains("1.2.3.4", domains)
		assert sorted(lookups) == sorted(domains)


async def test_init_new_session_counts_valid_sessions_of_address(config: Config) -> None:  # noqa: F811
	redis = await async_redis_client()
	client_addr = "10.9.8.7"
	ip_key = f"{config.redis_key('address_to_session')}:{ip_address_to_redis_key(client_addr)}"
	now = int(unix_timestamp())
	sessions = {
		"valid1": {"max_age": 3600, "last_used": now - 10},
		"valid2": {"max_age": 60, "last_used": now - 30},
		"expired": {"max_age": 60, "last_used": now - 120},
		"just-expired": {"max_age": 60, "last_used": now - 60},
		"invalid-values": {"max_age": "abc", "last_used": now},
		"no-last-used": {"max_age": 3600},
	}
	try:
		for session_id, data in sessions.items():
			await redis.hset(f"{config.redis_key('session')}:{session_id}", mapping=data)  # ty: ignore[invalid-argument-type]
		await redis.sadd(ip_key, *sessions, "missing")

		# Two valid sessions, the limit is reached
		with get_config({"max_session_per_ip": 2, "max_sessions_excludes": []}):
			with pytest.raises(HTTPException) as exc_info:
				await OPSISession(client_addr=client_addr).init_new_session()
		assert exc_info.value.status_code == 403
		# Expired and invalid sessions were removed from the set
		assert {sid.decode() for sid in await redis.smembers(ip_key)} == {"valid1", "valid2"}

		with get_config({"max_session_per_ip": 3, "max_sessions_excludes": []}):
			session = OPSISession(client_addr=client_addr)
			await session.init_new_session()
			assert session.session_id
		# Limit disabled
		with get_config({"max_session_per_ip": 0, "max_sessions_excludes": []}):
			await OPSISession(client_addr=client_addr).init_new_session()
	finally:
		await redis.unlink(ip_key, *[f"{config.redis_key('session')}:{session_id}" for session_id in sessions])


async def test_session_store_modifications_only_writes_modified_attributes(config: Config) -> None:  # noqa: F811
	redis = await async_redis_client()
	client_addr = "172.10.11.13"
	session = OPSISession(client_addr=client_addr)
	session.username = "test"
	await session.init()
	ip_key = f"{config.redis_key('address_to_session')}:{ip_address_to_redis_key(client_addr)}"
	try:
		await session.store()
		# First store: session id is registered for the address
		assert await redis.sismember(ip_key, str(session.session_id))
		assert 0 < await redis.ttl(session.redis_key) <= 3600
		assert 0 < await redis.ttl(ip_key) <= 604800

		# Attributes which are not modified are not written
		await redis.hset(session.redis_key, "username", b"changed-in-redis")
		await sleep(1)
		await session.update_last_used()
		assert list(session.modifications) == ["last_used"]
		await redis.expire(session.redis_key, 100)
		await session.store(modifications_only=True)
		data = await redis.hgetall(session.redis_key)
		assert data[b"username"] == b"changed-in-redis"
		assert int(data[b"last_used"]) == session.last_used
		assert data[b"version"] == str(session.version).encode()
		assert await redis.ttl(session.redis_key) > 100
		assert not session.modifications

		# Nothing to store
		await session.store(modifications_only=True)
		assert (await redis.hgetall(session.redis_key)) == data
	finally:
		await redis.unlink(ip_key, session.redis_key)


async def test_check_blocked(config: Config) -> None:  # noqa: F811
	redis = await async_redis_client()
	address = "10.20.30.40"
	ip_key = ip_address_to_redis_key(address)
	blocked_key = f"{config.redis_key('stats')}:client:blocked:{ip_key}"
	failed_key = f"{config.redis_key('stats')}:client:failed_auth:{ip_key}"
	with get_config({"max_auth_failures": 3, "auth_failures_interval": 120, "client_block_time": 60}):
		try:
			# No statistics
			await check_blocked(address)
			assert not await redis.exists(blocked_key)

			# Failed authentications below the limit
			now = int(unix_timestamp(millis=True))
			for num in range(2):
				await redis.execute_command(f"TS.ADD {failed_key} {now - 1000 * (num + 1)} 1")
			await check_blocked(address)
			assert not await redis.exists(blocked_key)

			# Limit reached: client gets blocked
			await redis.execute_command(f"TS.ADD {failed_key} {now - 100} 1")
			await check_blocked(address)
			assert 0 < await redis.ttl(blocked_key) <= 60

			# Blocked
			with pytest.raises(ConnectionRefusedError, match="is blocked"):
				await check_blocked(address)
		finally:
			await redis.unlink(blocked_key, failed_key)
