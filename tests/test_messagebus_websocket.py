# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.messagebus tests
"""

from __future__ import annotations

import random
from random import randbytes
from time import sleep, time
from typing import Literal
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from opsi.compression import compress, decompress
from opsi.logging import get_logger
from opsi.opsi.messagebus import (
	CONNECTION_SESSION_CHANNEL,
	CONNECTION_USER_CHANNEL,
	ChannelSubscriptionEventMessage,
	ChannelSubscriptionRequestMessage,
	EventMessage,
	FileDownloadRequestMessage,
	FileTransferErrorMessage,
	GeneralErrorMessage,
	JSONRPCRequestMessage,
	JSONRPCResponseMessage,
	Message,
	ProcessStartEventMessage,
	ProcessStartRequestMessage,
	TerminalDataReadMessage,
	TerminalDataWriteMessage,
	TerminalOpenEventMessage,
	TerminalOpenRequestMessage,
	TerminalResizeEventMessage,
	TerminalResizeRequestMessage,
	TraceRequestMessage,
	TraceResponseMessage,
	messagebus_timestamp,
)
from opsi.opsi.service.client import Messagebus, MessagebusListener, ServiceClient, ServiceVerificationFlags
from opsi.opsi.service.client._service_client import WebSocket
from opsi.opsi.service.model.object import OpsiClient, UnicodeConfig
from starlette.testclient import WebSocketTestSession
from starlette.websockets import WebSocket as StarletteWebSocket
from starlette.websockets import WebSocketDisconnect

from opsiconfd.backend.auth import RPCACE
from opsiconfd.backend.rpc.main import Backend
from opsiconfd.config import get_configserver_id
from opsiconfd.messagebus.websocket import MessagebusWebsocket, _check_message_type_access
from opsiconfd.redis import Redis, async_redis_client, get_redis_connections, redis_client
from opsiconfd.session import OPSISession, module_available, session_manager

from .utils import (  # noqa: F401
	ADMIN_PASS,
	ADMIN_USER,
	Config,
	OpsiconfdTestClient,
	UnprotectedBackend,
	WebSocketMessageReader,
	backend,
	clean_mysql,
	clean_redis,
	config,
	create_client_via_jsonrpc,
	default_acl,
	get_config,
	opsiconfd_server,
	test_client,
)

logger = get_logger()


@pytest.mark.parametrize("compression", ("", "lz4", "gzip"))
def test_messagebus_compression(test_client: OpsiconfdTestClient, compression: Literal["lz4", "gzip", ""]) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	# "with test_client" will run startup and shutdown event handler
	# https://fastapi.tiangolo.com/advanced/testing-events/
	with test_client, test_client.websocket_connect(f"/messagebus/v1?compression={compression}") as websocket:
		with WebSocketMessageReader(websocket, decode=False) as reader:
			reader.wait_for_message()
			next(reader.get_raw_messages())
			jsonrpc_request_message = JSONRPCRequestMessage(
				sender=CONNECTION_USER_CHANNEL, channel="service:config:jsonrpc", rpc_id="1", method="accessControl_userIsAdmin"
			)
			data = jsonrpc_request_message.to_msgpack()
			if compression:
				data = compress(data, compression)
			websocket.send_bytes(data)

			reader.wait_for_message()
			raw_data = next(reader.get_raw_messages())
			if compression:
				raw_data = decompress(raw_data, compression)
			jsonrpc_response_message = Message.from_msgpack(raw_data)

			assert isinstance(jsonrpc_response_message, JSONRPCResponseMessage)
			assert jsonrpc_response_message.rpc_id == jsonrpc_request_message.rpc_id
			assert jsonrpc_response_message.result is True
			assert jsonrpc_response_message.error is None


def test_session_channel_subscription(
	config: Config,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	connections = get_redis_connections()
	redis = redis_client()
	channel_prefix = f"{config.redis_key('messagebus')}:channels"
	with test_client as client, client.websocket_connect("/messagebus/v1") as websocket:
		with WebSocketMessageReader(websocket, decode=False) as reader:
			reader.wait_for_message(count=1)
			message = Message.from_msgpack(next(reader.get_raw_messages()))
			assert isinstance(message, ChannelSubscriptionEventMessage)
			assert len(message.subscribed_channels) == 2
			print(message.subscribed_channels)
			user_channel = None
			session_channel = None
			for channel in message.subscribed_channels:
				if channel.startswith("session:"):
					session_channel = channel
				else:
					user_channel = channel
			assert user_channel == f"user:{ADMIN_USER}"
			assert session_channel

			sleep(1)
			message = Message(
				type="test", sender=CONNECTION_USER_CHANNEL, channel=session_channel, id="00000000-0000-4000-8000-000000000001"
			)
			websocket.send_bytes(message.to_msgpack())
			sleep(1)
			message = Message(type="test", sender=CONNECTION_USER_CHANNEL, channel=user_channel, id="00000000-0000-4000-8000-000000000002")
			websocket.send_bytes(message.to_msgpack())

			reader.wait_for_message(count=2)
			messages = [Message.from_msgpack(msg) for msg in list(reader.get_raw_messages())]
			assert len(messages) == 2

			assert sorted([msg.id for msg in messages]) == [
				"00000000-0000-4000-8000-000000000001",
				"00000000-0000-4000-8000-000000000002",
			]

			keys = [c.decode("utf-8") for c in redis.scan_iter(f"{channel_prefix}:session:*")]
			assert len(keys) == 2
			assert f"{channel_prefix}:{session_channel}" in keys
			assert f"{channel_prefix}:{session_channel}:info" in keys
			info = {k.decode("utf-8"): v.decode("utf-8") for k, v in redis.hgetall(f"{channel_prefix}:{session_channel}:info").items()}
			assert info == {"owner-id": "user:adminuser", "purpose": "connection session", "reader-count": "1"}

			info = {k.decode("utf-8"): v.decode("utf-8") for k, v in redis.hgetall(f"{channel_prefix}:{user_channel}:info").items()}
			assert info["reader-count"] == "1"

			# Subscribe for 2 new session channels
			other_channel1 = "session:11111111-1111-1111-1111-111111111111"
			other_channel2 = "session:22222222-2222-2222-2222-222222222222"

			message = ChannelSubscriptionRequestMessage(
				sender=CONNECTION_USER_CHANNEL, channel="service:messagebus", channels=[other_channel1, other_channel2], operation="add"
			)
			websocket.send_bytes(message.to_msgpack())

			start = time()
			reader.wait_for_message(count=1)
			diff = time() - start
			print(f"Channel subscription took {diff:0.3f} seconds")
			assert diff < 1

			keys = [c.decode("utf-8") for c in redis.scan_iter(f"{channel_prefix}:session:*")]
			assert len(keys) == 6
			assert f"{channel_prefix}:{other_channel1}" in keys
			assert f"{channel_prefix}:{other_channel1}:info" in keys
			assert f"{channel_prefix}:{other_channel2}" in keys
			assert f"{channel_prefix}:{other_channel2}:info" in keys
			assert f"{channel_prefix}:{session_channel}" in keys
			assert f"{channel_prefix}:{session_channel}:info" in keys
			for chan in (session_channel, other_channel1, other_channel2):
				info = {k.decode("utf-8"): v.decode("utf-8") for k, v in redis.hgetall(f"{channel_prefix}:{chan}:info").items()}
				assert info == {
					"owner-id": "user:adminuser",
					"purpose": "connection session" if chan == session_channel else "temporary",
					"reader-count": "1",
				}

			message = Message.from_msgpack(next(reader.get_raw_messages()))
			assert isinstance(message, ChannelSubscriptionEventMessage)
			assert len(message.subscribed_channels) == 4

			assert user_channel in message.subscribed_channels
			assert session_channel in message.subscribed_channels
			assert other_channel1 in message.subscribed_channels
			assert other_channel2 in message.subscribed_channels

			message = Message(
				type="test", sender=CONNECTION_USER_CHANNEL, channel=session_channel, id="00000000-0000-4000-8000-000000000003"
			)
			websocket.send_bytes(message.to_msgpack())
			message = Message(type="test", sender=CONNECTION_USER_CHANNEL, channel=user_channel, id="00000000-0000-4000-8000-000000000004")
			websocket.send_bytes(message.to_msgpack())
			message = Message(
				type="test", sender=CONNECTION_USER_CHANNEL, channel=other_channel1, id="00000000-0000-4000-8000-000000000005"
			)
			websocket.send_bytes(message.to_msgpack())
			message = Message(
				type="test", sender=CONNECTION_USER_CHANNEL, channel=other_channel2, id="00000000-0000-4000-8000-000000000006"
			)
			websocket.send_bytes(message.to_msgpack())

			reader.wait_for_message(count=4)
			messages = [Message.from_msgpack(msg) for msg in list(reader.get_raw_messages())]
			assert len(messages) == 4
			assert sorted([msg.id for msg in messages]) == [
				"00000000-0000-4000-8000-000000000003",
				"00000000-0000-4000-8000-000000000004",
				"00000000-0000-4000-8000-000000000005",
				"00000000-0000-4000-8000-000000000006",
			]

			# Unsubscribe from a session channels
			message = ChannelSubscriptionRequestMessage(
				sender=CONNECTION_USER_CHANNEL, channel="service:messagebus", channels=[other_channel2], operation="remove"
			)
			websocket.send_bytes(message.to_msgpack())

			start = time()
			reader.wait_for_message(count=1)
			diff = time() - start
			print(f"Channel subscription took {diff:0.3f} seconds")
			assert diff < 1

			keys = [c.decode("utf-8") for c in redis.scan_iter(f"{channel_prefix}:session:*")]
			assert len(keys) == 6
			assert f"{channel_prefix}:{other_channel1}" in keys
			assert f"{channel_prefix}:{other_channel1}:info" in keys
			assert f"{channel_prefix}:{other_channel2}" in keys
			assert f"{channel_prefix}:{other_channel2}:info" in keys
			assert f"{channel_prefix}:{session_channel}" in keys
			assert f"{channel_prefix}:{session_channel}:info" in keys
			for chan in (session_channel, other_channel1, other_channel2):
				info = {k.decode("utf-8"): v.decode("utf-8") for k, v in redis.hgetall(f"{channel_prefix}:{chan}:info").items()}
				assert info == {
					"owner-id": "user:adminuser",
					"purpose": "connection session" if chan == session_channel else "temporary",
					"reader-count": "0" if chan == other_channel2 else "1",
				}

			websocket.close()
			sleep(2)
			# Websocket disconnected, session channel should be removed, reader counts should be 0
			keys = [c.decode("utf-8") for c in redis.scan_iter(f"{channel_prefix}:session:*")]
			assert len(keys) == 4
			assert f"{channel_prefix}:{other_channel1}" in keys
			assert f"{channel_prefix}:{other_channel1}:info" in keys
			assert f"{channel_prefix}:{other_channel2}" in keys
			assert f"{channel_prefix}:{other_channel2}:info" in keys
			for chan in (other_channel1, other_channel2):
				info = {k.decode("utf-8"): v.decode("utf-8") for k, v in redis.hgetall(f"{channel_prefix}:{chan}:info").items()}
				assert info == {
					"owner-id": "user:adminuser",
					"purpose": "connection session" if chan == session_channel else "temporary",
					"reader-count": "0",
				}

	# All redis connections should be closed
	assert connections == get_redis_connections()


def test_messagebus_multi_client_session_and_user_channel(
	config: Config,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	host_id = "msgbus-test-client.opsi.test"
	host_key = "92aa768a259dec1856013c4e458507d5"
	channel = f"host:{host_id}"

	def wait_for_reader_count(redis: Redis, channel: str, count: int, timeout: int = 5) -> None:
		print(f"Wait for reader count: {count}, timeout: {timeout}")
		reader_count = 0
		for _ in range(timeout):
			reader_count = int(redis.hget(f"{config.redis_key('messagebus')}:channels:{channel}:info", "reader-count") or 0)
			print("Reader count:", reader_count)
			if reader_count == count:
				return
			sleep(1)
		raise RuntimeError(f"Timeout while waiting for reader count {count}")

	with test_client as client:
		redis = redis_client()
		assert redis.hget(f"{config.redis_key('messagebus')}:channels:{channel}:info", "reader-count") is None

		with create_client_via_jsonrpc(client, "", host_id=host_id, host_key=host_key):
			client.auth = (host_id, host_key)
			with (
				client.websocket_connect("/messagebus/v1") as websocket1,
				client.websocket_connect("/messagebus/v1") as websocket2,
			):
				with WebSocketMessageReader(websocket1) as reader1, WebSocketMessageReader(websocket2) as reader2:
					for reader, _websocket in ((reader1, websocket1), (reader2, websocket2)):
						reader.wait_for_message(count=1)
						messages = list(reader.get_messages())
						assert messages[0]["type"] == "channel_subscription_event"
						assert len(messages[0]["subscribed_channels"]) == 2
						assert channel in messages[0]["subscribed_channels"]

					wait_for_reader_count(redis, channel, 2)
					message = Message(
						type="test_multi_client", sender=CONNECTION_USER_CHANNEL, channel=channel, id="00000000-0000-4000-8000-000000000001"
					)
					websocket1.send_bytes(message.to_msgpack())
					for reader in (reader1, reader2):
						reader.wait_for_message(count=1)
						messages = list(reader.get_messages())
						# print(messages)
						assert len(messages) == 1
						assert messages[0]["type"] == "test_multi_client"
						assert messages[0]["id"] == "00000000-0000-4000-8000-000000000001"

					sleep(1)
					# print(list(reader2.get_messages()))
					with test_client.websocket_connect("/messagebus/v1") as websocket3:
						with WebSocketMessageReader(websocket3) as reader3:
							reader3.wait_for_message(count=1)
							messages = list(reader3.get_messages())
							assert messages[0]["type"] == "channel_subscription_event"
							assert len(messages[0]["subscribed_channels"]) == 2
							assert channel in messages[0]["subscribed_channels"]

							wait_for_reader_count(redis, channel, 3)
							message = Message(
								type="test_multi_client",
								sender=CONNECTION_USER_CHANNEL,
								channel=channel,
								id="00000000-0000-4000-8000-000000000002",
							)
							websocket1.send_bytes(message.to_msgpack())
							for reader in (reader1, reader2, reader3):
								reader.wait_for_message(count=1)
								messages = list(reader.get_messages())
								assert len(messages) == 1
								assert messages[0]["type"] == "test_multi_client"
								assert messages[0]["id"] == "00000000-0000-4000-8000-000000000002"

					wait_for_reader_count(redis, channel, 2)

			wait_for_reader_count(redis, channel, 0)


def test_messagebus_multi_client_service_channel(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	with test_client as client:
		with (
			client.websocket_connect("/messagebus/v1") as websocket1,
			client.websocket_connect("/messagebus/v1") as websocket2,
			client.websocket_connect("/messagebus/v1") as websocket3,
			WebSocketMessageReader(websocket1, print_raw_data=256) as reader1,
			WebSocketMessageReader(websocket2, print_raw_data=256) as reader2,
			WebSocketMessageReader(websocket3, print_raw_data=256) as reader3,
		):
			for reader, websocket in ((reader1, websocket1), (reader2, websocket2), (reader3, websocket3)):
				reader.wait_for_message(count=1)
				messages = list(reader.get_messages())
				assert messages[0]["type"] == "channel_subscription_event"
				assert len(messages[0]["subscribed_channels"]) == 2

				message = ChannelSubscriptionRequestMessage(
					sender=CONNECTION_USER_CHANNEL, channel="service:messagebus", channels=["service:config:jsonrpc"], operation="add"
				)
				websocket.send_bytes(message.to_msgpack())

				reader.wait_for_message(count=1)
				messages = list(reader.get_messages())
				assert messages[0]["type"] == "channel_subscription_event"
				assert len(messages[0]["subscribed_channels"]) == 3

			print("Initialization completed, sending messages")

			count = 50
			for rpc_id in range(count):
				jsonrpc_request_message = JSONRPCRequestMessage(
					sender=CONNECTION_USER_CHANNEL,
					channel="service:config:jsonrpc",
					rpc_id=str(rpc_id),
					method="accessControl_userIsAdmin",
				)
				websocket = random.choice((websocket1, websocket2, websocket3))
				websocket.send_bytes(jsonrpc_request_message.to_msgpack())

			print("Receiving messages")
			all_messages = []
			for reader, websocket in ((reader1, websocket1), (reader2, websocket2), (reader3, websocket3)):
				reader.wait_for_message(count=50, timeout=5.0, error_on_timeout=False)
				messages = list(reader.get_messages())
				# Every reader should get some messages
				assert len(messages) > 0
				all_messages.extend(messages)

			# Sum of all messages should be count
			assert len(all_messages) == count

		with (
			client.websocket_connect("/messagebus/v1") as websocket1,
			client.websocket_connect("/messagebus/v1") as websocket2,
			client.websocket_connect("/messagebus/v1") as websocket3,
			WebSocketMessageReader(websocket1) as reader1,
			WebSocketMessageReader(websocket2) as reader2,
			WebSocketMessageReader(websocket3) as reader3,
		):
			for reader, websocket in ((reader1, websocket1), (reader2, websocket2), (reader3, websocket3)):
				reader.wait_for_message(count=1)
				messages = list(reader.get_messages())
				assert messages[0]["type"] == "channel_subscription_event"
				assert len(messages[0]["subscribed_channels"]) == 2

				# All messages are ACKed, no new messages expected
				with pytest.raises(RuntimeError, match="Timed out while waiting"):
					reader.wait_for_message(count=1, timeout=1)


def test_messagebus_jsonrpc(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	host_id = "msgbus-test-client.opsi.test"
	host_key = "92aa768a259dec1856013c4e458507d5"
	with test_client as client, create_client_via_jsonrpc(client, "", host_id=host_id, host_key=host_key):
		client.auth = (host_id, host_key)
		with client.websocket_connect("/messagebus/v1") as websocket, WebSocketMessageReader(websocket) as reader:
			reader.running.wait(3.0)
			sleep(2)
			reader.wait_for_message(count=1)
			assert next(reader.get_messages())["type"] == "channel_subscription_event"
			jsonrpc_request_message1 = JSONRPCRequestMessage(
				sender=CONNECTION_USER_CHANNEL,
				channel="service:config:jsonrpc",
				rpc_id="1",
				method="accessControl_userIsAdmin",
			)
			websocket.send_bytes(jsonrpc_request_message1.to_msgpack())
			jsonrpc_request_message2 = JSONRPCRequestMessage(
				sender=CONNECTION_USER_CHANNEL,
				channel="service:config:jsonrpc",
				rpc_id="2",
				method="config_create",
				params=("test", "descr"),
			)
			websocket.send_bytes(jsonrpc_request_message2.to_msgpack())
			jsonrpc_request_message3 = JSONRPCRequestMessage(
				sender=CONNECTION_USER_CHANNEL,
				channel="service:config:jsonrpc",
				rpc_id="3",
				method="invalid",
				params=(1, 2, 3),
			)
			websocket.send_bytes(jsonrpc_request_message3.to_msgpack())
			jsonrpc_request_message4 = JSONRPCRequestMessage(
				sender=CONNECTION_USER_CHANNEL,
				channel="service:config:jsonrpc",
				rpc_id="4",
				method="hostControl_start",
				params=("client.opsi.test",),
			)
			websocket.send_bytes(jsonrpc_request_message4.to_msgpack())

			reader.wait_for_message(count=4, timeout=10.0)

			responses = [Message.from_dict(msg) for msg in reader.get_messages()]
			# for res in responses:
			# 	print(res.to_dict())

			assert isinstance(responses[0], JSONRPCResponseMessage)
			assert responses[0].rpc_id == jsonrpc_request_message1.rpc_id
			assert responses[0].result is False
			assert responses[0].error is None

			assert isinstance(responses[1], JSONRPCResponseMessage)
			assert responses[1].rpc_id == jsonrpc_request_message2.rpc_id
			assert responses[1].result is None
			assert responses[1].error is None

			assert isinstance(responses[2], JSONRPCResponseMessage)
			assert responses[2].rpc_id == jsonrpc_request_message3.rpc_id
			assert responses[2].result is None
			assert responses[2].error == {
				"code": 0,
				"message": "Invalid method 'invalid'",
				"data": {"class": "ValueError", "details": None},
			}

			assert isinstance(responses[3], JSONRPCResponseMessage)
			assert responses[3].rpc_id == jsonrpc_request_message4.rpc_id
			assert responses[3].result is None
			assert responses[3].error == {
				"code": 0,
				"message": "No permission for method 'hostControl_start'",
				"data": {"class": "OpsiServicePermissionError", "details": None},
			}


@pytest.mark.parametrize(
	"target, is_admin, allowed",
	[
		("depot", False, False),
		("depot", True, True),
		("config_alias", False, True),
		("config_canonical", False, True),
	],
)
async def test_messagebus_jsonrpc_channel_access(target: str, is_admin: bool, allowed: bool) -> None:
	"""Only administrators can publish JSON-RPC requests directly to a remote depot."""
	config_channel = f"service:depot:{get_configserver_id()}:jsonrpc"
	channel = {
		"depot": "service:depot:remote-depot.opsi.test:jsonrpc",
		"config_alias": "service:config:jsonrpc",
		"config_canonical": config_channel,
	}[target]
	session = OPSISession(client_addr="127.0.0.1")
	session.is_admin = is_admin
	scope = {"type": "websocket", "session": session}
	receive, send = AsyncMock(), AsyncMock()
	websocket = StarletteWebSocket(scope, receive, send)
	with (
		patch("opsiconfd.messagebus.websocket.Worker.get_instance") as worker,
		patch("opsiconfd.messagebus.websocket.get_unprotected_backend"),
		patch("opsiconfd.messagebus.websocket.send_message") as publish,
		patch.object(MessagebusWebsocket, "_send_message_to_websocket") as send_response,
	):
		worker.return_value.id = "test:1"
		endpoint = MessagebusWebsocket(scope, receive, send)
		endpoint._messagebus_user_id = "user:admin" if is_admin else "host:msgbus-test-client.opsi.test"
		endpoint._session_channel = f"session:{uuid4()}"
		request = JSONRPCRequestMessage(sender=CONNECTION_USER_CHANNEL, channel=channel, method="accessControl_userIsAdmin")
		await endpoint.on_receive(websocket, request.to_msgpack())

		if allowed:
			publish.assert_awaited_once()
			assert publish.call_args.args[0].channel == (config_channel if target == "config_alias" else channel)
			send_response.assert_not_awaited()
		else:
			publish.assert_not_awaited()
			send_response.assert_awaited_once()
			response = send_response.call_args.args[1]
			assert isinstance(response, GeneralErrorMessage)
			assert response.ref_id == request.id
			assert f"channel {channel!r} denied" in response.error.message


def test_messagebus_message_type_access(
	test_client: OpsiconfdTestClient,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
) -> None:
	configserver_id = get_configserver_id()

	opsi_client = OpsiClient(id="test-client.opsi.org", opsiHostKey="f0240d7c5e229cde51085d9e08cd9c04")
	assert opsi_client.opsiHostKey
	backend.host_createObjects([opsi_client])

	def mock_vpn_module_available(self: Backend, module: str) -> bool:
		return True

	def mock_vpn_module_not_available(self: Backend, module: str) -> bool:
		return module != "vpn"

	for user, password in ((ADMIN_USER, ADMIN_PASS), (opsi_client.id, opsi_client.opsiHostKey)):
		test_client.reset_cookies()
		test_client.auth = (user, password)
		is_admin = user == ADMIN_USER
		print("Using user", user)
		_check_message_type_access.cache_clear()
		with test_client as client, client.websocket_connect("/messagebus/v1") as websocket:
			with WebSocketMessageReader(websocket, print_raw_data=256) as reader:
				reader.wait_for_message(count=10, timeout=5.0, error_on_timeout=False)
				assert any(msg["type"] == "channel_subscription_event" for msg in list(reader.get_messages()))

				_check_message_type_access.cache_clear()
				with patch("opsiconfd.backend.rpc.main.Backend._module_available", mock_vpn_module_available):
					for host_id in (opsi_client.id, "test-client2.opsi.org"):
						# Executing processes on clients must be allowed for admins and denied for non admins
						websocket.send_bytes(
							ProcessStartRequestMessage(
								sender=CONNECTION_USER_CHANNEL, channel=f"host:{host_id}", command=("echo", "test")
							).to_msgpack()
						)
						reader.wait_for_message(count=1, timeout=5.0, error_on_timeout=False)
						responses = [Message.from_dict(msg) for msg in reader.get_messages()]
						if is_admin:
							assert not responses
						else:
							assert isinstance(responses[0], GeneralErrorMessage)
							if host_id == opsi_client.id:
								assert (
									responses[0].error.message
									== "Access to message type 'process_start_request' denied - check permission, config and license"
								)
							else:
								assert responses[0].error.message == f"Read access to channel 'host:{host_id}' denied"

				_check_message_type_access.cache_clear()
				with patch("opsiconfd.backend.rpc.main.Backend._module_available", mock_vpn_module_available):
					# Requesting Files must be allowed for admins and denied for non admins
					websocket.send_bytes(
						FileDownloadRequestMessage(
							sender=CONNECTION_USER_CHANNEL,
							channel=f"service:depot:{configserver_id}:filetransfer",
							path="bogus-path/testfile.txt",
						).to_msgpack()
					)
					reader.wait_for_message(count=1, timeout=5.0, error_on_timeout=False)
					responses = [Message.from_dict(msg) for msg in reader.get_messages()]
					if is_admin:
						assert isinstance(responses[0], FileTransferErrorMessage)
						assert responses[0].error.message == "File bogus-path/testfile.txt is not in allowed paths"
					else:
						assert isinstance(responses[0], GeneralErrorMessage)
						assert responses[0].error.message == f"Read access to channel 'service:depot:{configserver_id}:filetransfer' denied"

				_check_message_type_access.cache_clear()
				with patch("opsiconfd.backend.rpc.main.Backend._module_available", mock_vpn_module_not_available):
					# Not checking against the actual value here, as we might use a license file for testing

					# Executing processes on depot must be allowed
					websocket.send_bytes(
						ProcessStartRequestMessage(
							sender=CONNECTION_USER_CHANNEL, channel=f"service:depot:{configserver_id}:process", command=("echo", "test")
						).to_msgpack()
					)
					reader.wait_for_message(count=5, timeout=3.0, error_on_timeout=False)
					responses = [Message.from_dict(msg) for msg in reader.get_messages()]
					if is_admin:
						assert isinstance(responses[0], ProcessStartEventMessage)
					else:
						assert isinstance(responses[0], GeneralErrorMessage)
						assert responses[0].error.message == f"Read access to channel 'service:depot:{configserver_id}:process' denied"

					# Executing processes on clients must be denied
					websocket.send_bytes(
						ProcessStartRequestMessage(
							sender=CONNECTION_USER_CHANNEL, channel=f"host:{opsi_client.id}", command=("echo", "test")
						).to_msgpack()
					)
					reader.wait_for_message(count=1, timeout=10.0)
					responses = [Message.from_dict(msg) for msg in reader.get_messages()]
					assert isinstance(responses[0], GeneralErrorMessage)
					assert (
						responses[0].error.message
						== "Access to message type 'process_start_request' denied - check permission, config and license"
					)

				_check_message_type_access.cache_clear()
				with get_config({"disabled_features": ["messagebus_execute_process"]}):
					websocket.send_bytes(
						ProcessStartRequestMessage(
							sender=CONNECTION_USER_CHANNEL, channel=f"service:depot:{configserver_id}:process", command=("echo", "test")
						).to_msgpack()
					)
					reader.wait_for_message(count=5, timeout=3.0, error_on_timeout=False)

					responses = [Message.from_dict(msg) for msg in reader.get_messages()]
					print(responses[0])
					assert isinstance(responses[0], GeneralErrorMessage)
					if is_admin:
						assert (
							responses[0].error.message
							== "Access to message type 'process_start_request' denied - check permission, config and license"
						)
					else:
						assert responses[0].error.message == f"Read access to channel 'service:depot:{configserver_id}:process' denied"

				_check_message_type_access.cache_clear()
				with get_config({"disabled_features": ["messagebus_terminal"]}):
					websocket.send_bytes(
						TerminalOpenRequestMessage(
							sender=CONNECTION_USER_CHANNEL,
							channel=f"service:depot:{configserver_id}:terminal",
							terminal_id=str(uuid4()),
							rows=20,
							cols=150,
						).to_msgpack()
					)
					reader.wait_for_message(count=1, timeout=10.0)

					responses = [Message.from_dict(msg) for msg in reader.get_messages()]
					print(responses[0])
					assert isinstance(responses[0], GeneralErrorMessage)
					if is_admin:
						assert (
							responses[0].error.message
							== "Access to message type 'terminal_open_request' denied - check permission, config and license"
						)
					else:
						assert responses[0].error.message == f"Read access to channel 'service:depot:{configserver_id}:terminal' denied"

				_check_message_type_access.cache_clear()
				with get_config({"disabled_features": ["messagebus_execute_process_client"]}):
					# Executing processes on depot must be allowed
					websocket.send_bytes(
						ProcessStartRequestMessage(
							sender=CONNECTION_USER_CHANNEL, channel=f"service:depot:{configserver_id}:process", command=("echo", "test")
						).to_msgpack()
					)
					reader.wait_for_message(count=5, timeout=3.0, error_on_timeout=False)
					responses = [Message.from_dict(msg) for msg in reader.get_messages()]
					if is_admin:
						assert isinstance(responses[0], ProcessStartEventMessage)
					else:
						assert isinstance(responses[0], GeneralErrorMessage)
						assert responses[0].error.message == f"Read access to channel 'service:depot:{configserver_id}:process' denied"

					# Executing processes on clients must be denied
					websocket.send_bytes(
						ProcessStartRequestMessage(
							sender=CONNECTION_USER_CHANNEL, channel=f"host:{opsi_client.id}", command=("echo", "test")
						).to_msgpack()
					)
					reader.wait_for_message(count=1, timeout=10.0)
					responses = [Message.from_dict(msg) for msg in reader.get_messages()]
					assert isinstance(responses[0], GeneralErrorMessage)
					assert (
						responses[0].error.message
						== "Access to message type 'process_start_request' denied - check permission, config and license"
					)

				_check_message_type_access.cache_clear()
				with get_config({"disabled_features": ["messagebus_terminal_client"]}):
					# Terminal on depot must be allowed
					websocket.send_bytes(
						TerminalOpenRequestMessage(
							sender=CONNECTION_USER_CHANNEL,
							channel=f"service:depot:{configserver_id}:terminal",
							terminal_id=str(uuid4()),
							rows=20,
							cols=150,
						).to_msgpack()
					)
					reader.wait_for_message(count=5, timeout=10.0, error_on_timeout=False)

					responses = [Message.from_dict(msg) for msg in reader.get_messages()]
					print(responses[0])
					if is_admin:
						assert isinstance(responses[0], TerminalOpenEventMessage)
					else:
						assert isinstance(responses[0], GeneralErrorMessage)
						assert responses[0].error.message == f"Read access to channel 'service:depot:{configserver_id}:terminal' denied"

					# Terminal on client must be denied
					websocket.send_bytes(
						TerminalOpenRequestMessage(
							sender=CONNECTION_USER_CHANNEL,
							channel=f"host:{opsi_client.id}",
							terminal_id=str(uuid4()),
							rows=20,
							cols=150,
						).to_msgpack()
					)
					reader.wait_for_message(count=1, timeout=10.0)

					responses = [Message.from_dict(msg) for msg in reader.get_messages()]
					print(responses[0])
					assert isinstance(responses[0], GeneralErrorMessage)
					assert (
						responses[0].error.message
						== "Access to message type 'terminal_open_request' denied - check permission, config and license"
					)

				_check_message_type_access.cache_clear()


def test_messagebus_terminal(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	with test_client as client, client.websocket_connect("/messagebus/v1") as websocket:
		with WebSocketMessageReader(websocket, print_raw_data=500) as reader:
			reader.wait_for_message(count=1)
			message = Message.from_dict(next(reader.get_messages()))
			assert isinstance(message, ChannelSubscriptionEventMessage)

			terminal_id = str(uuid4())
			terminal_open_request = TerminalOpenRequestMessage(
				sender=CONNECTION_USER_CHANNEL, channel="service:config:terminal", terminal_id=terminal_id, rows=20, cols=150
			)
			websocket.send_bytes(terminal_open_request.to_msgpack())

			reader.wait_for_message(count=2)
			responses = [Message.from_dict(msg) for msg in reader.get_messages()]
			assert isinstance(responses[0], TerminalOpenEventMessage)
			assert responses[0].rows
			assert responses[0].cols
			assert responses[0].terminal_id == terminal_id
			assert responses[0].back_channel
			back_channel = responses[0].back_channel

			assert isinstance(responses[1], TerminalDataReadMessage)
			assert responses[1].terminal_id == terminal_id
			assert responses[1].data

			terminal_data_write = TerminalDataWriteMessage(
				sender=CONNECTION_USER_CHANNEL, channel=back_channel, terminal_id=terminal_id, data=b"echo test\r"
			)
			websocket.send_bytes(terminal_data_write.to_msgpack())

			reader.wait_for_message(count=2, timeout=5, error_on_timeout=False)
			data = b""
			for msg in reader.get_messages():
				message = Message.from_dict(msg)
				assert isinstance(message, TerminalDataReadMessage)
				assert message.terminal_id == terminal_id
				data += message.data
			assert "echo test\r\n" in data.decode("utf-8")

			terminal_resize_request = TerminalResizeRequestMessage(
				sender=CONNECTION_USER_CHANNEL, channel=back_channel, terminal_id=terminal_id, rows=10, cols=160
			)
			websocket.send_bytes(terminal_resize_request.to_msgpack())

			reader.wait_for_message(count=2)
			responses = [Message.from_dict(msg) for msg in reader.get_messages()]

			resize_message = next(msg for msg in responses if isinstance(msg, TerminalResizeEventMessage))
			data_message = next(msg for msg in responses if isinstance(msg, TerminalDataReadMessage))

			assert resize_message.terminal_id == terminal_id
			assert resize_message.rows == 10
			assert resize_message.cols == 160

			assert data_message.terminal_id == terminal_id


def test_trace(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	with test_client as client:
		logger.debug("Connecting to messagebus")
		with client.websocket_connect("/messagebus/v1") as websocket, WebSocketMessageReader(websocket) as reader:
			logger.debug("Waiting for channel_subscription_event")
			reader.wait_for_message(count=1)
			msg = Message.from_dict(next(reader.get_messages()))
			assert isinstance(msg, ChannelSubscriptionEventMessage)
			logger.debug("Got channel_subscription_event")

			payload = randbytes(16 * 1024)
			message1 = TraceRequestMessage(sender=CONNECTION_USER_CHANNEL, channel=CONNECTION_SESSION_CHANNEL, payload=payload, trace={})
			assert round(message1.created / 1000) == round(time())
			message1.trace["sender_ws_send"] = int(time() * 1000)
			logger.debug("Sending trace request to self")
			websocket.send_bytes(message1.to_msgpack())

			logger.debug("Waiting for trace request to self")
			reader.wait_for_message(count=1)
			message2 = Message.from_dict(next(reader.get_messages()))
			assert isinstance(message2, TraceRequestMessage)
			message2.trace["recipient_ws_receive"] = messagebus_timestamp()
			assert message2.created == message1.created

			message3 = TraceResponseMessage(
				sender=CONNECTION_USER_CHANNEL,
				channel=CONNECTION_SESSION_CHANNEL,
				ref_id=message2.id,
				req_trace=message2.trace,
				trace={"sender_ws_send": messagebus_timestamp()},
				payload=message2.payload,
			)
			logger.debug("Sending trace response to self")
			websocket.send_bytes(message3.to_msgpack())

			logger.debug("Waiting for trace response to self")
			reader.wait_for_message(count=1)
			message4 = Message.from_dict(next(reader.get_messages()))
			assert isinstance(message4, TraceResponseMessage)

			message4.trace["recipient_ws_receive"] = messagebus_timestamp()
			assert message4.ref_id == message1.id
			assert message4.payload == message1.payload
			trc = message4.req_trace
			assert (
				trc["sender_ws_send"]
				<= trc["broker_ws_receive"]
				<= trc["broker_redis_send"]
				<= trc["broker_redis_receive"]
				<= trc["broker_ws_send"]
				<= trc["recipient_ws_receive"]
			)
			trc = message4.trace
			assert (
				trc["sender_ws_send"]
				<= trc["broker_ws_receive"]
				<= trc["broker_redis_send"]
				<= trc["broker_redis_receive"]
				<= trc["broker_ws_send"]
				<= trc["recipient_ws_receive"]
			)


def test_messagebus_events(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)

	with test_client as client, client.websocket_connect("/messagebus/v1") as websocket:
		with WebSocketMessageReader(websocket, print_raw_data=256) as reader:
			message = ChannelSubscriptionRequestMessage(
				sender=CONNECTION_USER_CHANNEL,
				channel="service:messagebus",
				channels=["event:config_created", "event:host_connected", "event:host_disconnected"],
				operation="add",
			)
			websocket.send_bytes(message.to_msgpack())
			reader.wait_for_message(count=2)
			messages = list(reader.get_messages())
			assert messages[0]["type"] == "channel_subscription_event"
			assert messages[1]["type"] == "channel_subscription_event"

			host_id = "msgbus-test-client.opsi.test"
			host_key = "92aa768a259dec1856013c4e458507d5"
			with create_client_via_jsonrpc(client, "", host_id=host_id, host_key=host_key):
				client.reset_cookies()
				client.auth = (host_id, host_key)
				with client.websocket_connect("/messagebus/v1") as client_websocket:
					client_websocket.receive_bytes()
					client_websocket.close()

					reader.wait_for_message(count=2)
					messages = list(reader.get_messages())

					assert messages[0]["type"] == "event"
					assert messages[0]["channel"] == "event:host_connected"
					assert messages[0]["event"] == "host_connected"
					assert messages[0]["data"]["host"]["id"] == "msgbus-test-client.opsi.test"

					assert messages[1]["type"] == "event"
					assert messages[1]["channel"] == "event:host_disconnected"
					assert messages[1]["event"] == "host_disconnected"
					assert messages[1]["data"]["host"]["id"] == "msgbus-test-client.opsi.test"

					client.auth = (ADMIN_USER, ADMIN_PASS)
					client.reset_cookies()
					conf = UnicodeConfig("test.config")
					result = client.jsonrpc20(method="config_createObjects", params=[conf.to_hash()])
					assert "error" not in result
					assert result["result"] is None

					reader.wait_for_message(count=1)
					msg = next(reader.get_messages())
					assert msg["type"] == "event"
					assert msg["channel"] == "event:config_created"
					assert msg["event"] == "config_created"
					assert msg["data"] == {"id": "test.config"}


def _create_user(test_client: OpsiconfdTestClient, user_id: str, **params: bool) -> str:  # noqa: F811
	password = "Secret123!"
	res = test_client.post("/admin/create-user", auth=(ADMIN_USER, ADMIN_PASS), json={"user_id": user_id, "password": password, **params})
	assert res.status_code == 200
	test_client.reset_cookies()
	return password


def _agent_connections(config: Config, username: str) -> int:  # noqa: F811
	count = redis_client().hget(f"{config.redis_key('messagebus')}:connections:agents:{username}", "websocket_count")
	return int(count or 0)


def _wait_agent_connections(config: Config, username: str, expected: int, timeout: float = 10.0) -> None:  # noqa: F811
	start = time()
	while _agent_connections(config, username) != expected and time() - start < timeout:
		sleep(0.1)
	assert _agent_connections(config, username) == expected


def test_messagebus_agent_connect(
	config: Config,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	password = _create_user(test_client, "msgbus-agent1", agent=True)
	test_client.auth = ("msgbus-agent1", password)
	with test_client as client, client.websocket_connect("/messagebus/v1") as websocket:
		with WebSocketMessageReader(websocket) as reader:
			reader.wait_for_message(count=1)
			msg = next(reader.get_messages())
			assert msg["type"] == "channel_subscription_event"
			assert not msg.get("error")
			assert len(msg["subscribed_channels"]) == 2
			assert "user:msgbus-agent1" in msg["subscribed_channels"]
			assert any(channel.startswith("session:") for channel in msg["subscribed_channels"])
			assert _agent_connections(config, "msgbus-agent1") == 1

			with client.websocket_connect("/messagebus/v1") as websocket2, WebSocketMessageReader(websocket2) as reader2:
				reader2.wait_for_message(count=1)
				_wait_agent_connections(config, "msgbus-agent1", 2)
				# Disconnects are only processed completely while the test client context is open
				websocket2.close()
				_wait_agent_connections(config, "msgbus-agent1", 1)

			websocket.close()
			_wait_agent_connections(config, "msgbus-agent1", 0)
	assert not redis_client().exists(f"{config.redis_key('messagebus')}:connections:users:msgbus-agent1")


def test_messagebus_connect_rejected_sessions(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	# A database user that is neither admin nor agent
	password = _create_user(test_client, "msgbus-normal-user1")
	with get_config({"auth_allowed_groups": []}), test_client as client:
		client.auth = ("msgbus-normal-user1", password)
		with client.websocket_connect("/messagebus/v1") as websocket:
			response = websocket.receive()
		assert response["type"] == "websocket.http.response.start"
		assert response["status"] == 403

		# Authentication failure
		client.reset_cookies()
		client.auth = ("msgbus-normal-user1", "wrong-password")
		with pytest.raises(WebSocketDisconnect) as excinfo, client.websocket_connect("/messagebus/v1"):
			pass
		assert excinfo.value.code == 1008
		assert excinfo.value.reason == "Authentication error"


def test_messagebus_agent_no_connection_events(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	agent_password = _create_user(test_client, "msgbus-agent2", agent=True)
	admin_password = _create_user(test_client, "msgbus-admin2", admin=True)

	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	with test_client as client, client.websocket_connect("/messagebus/v1") as websocket:
		with WebSocketMessageReader(websocket) as reader:
			websocket.send_bytes(
				ChannelSubscriptionRequestMessage(
					sender=CONNECTION_USER_CHANNEL,
					channel="service:messagebus",
					channels=["event:user_connected", "event:user_disconnected"],
					operation="add",
				).to_msgpack()
			)
			reader.wait_for_message(count=2)
			list(reader.get_messages())

			client.reset_cookies()
			client.auth = ("msgbus-agent2", agent_password)
			with client.websocket_connect("/messagebus/v1") as agent_websocket:
				agent_websocket.receive_bytes()
				agent_websocket.close()
				sleep(1)
			reader.wait_for_message(count=1, timeout=2.0, error_on_timeout=False)
			assert not list(reader.get_messages())

			client.reset_cookies()
			client.auth = ("msgbus-admin2", admin_password)
			with client.websocket_connect("/messagebus/v1") as admin_websocket:
				admin_websocket.receive_bytes()
				admin_websocket.close()
				sleep(1)
			reader.wait_for_message(count=2)
			messages = list(reader.get_messages())
			assert [(msg["type"], msg["event"]) for msg in messages] == [("event", "user_connected"), ("event", "user_disconnected")]
			assert all(msg["data"]["user"]["id"] == "msgbus-admin2" for msg in messages)


def test_messagebus_agent_access(
	test_client: OpsiconfdTestClient,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	"""Verify the channel permissions of a registered, non-admin agent."""

	def test_module_available(module: str) -> bool:
		"""Enable database authentication without requiring a test license."""
		return module == "opsi_auth" or module_available(module)

	monkeypatch.setattr("opsiconfd.session.module_available", test_module_available)
	configserver_id = get_configserver_id()
	client_host_key = "f0240d7c5e229cde51085d9e08cd9c04"
	opsi_client = OpsiClient(id="msgbus-agent-test-client.opsi.test", opsiHostKey=client_host_key)
	backend.host_createObjects([opsi_client])
	password = _create_user(test_client, "msgbus-agent3", agent=True)
	_create_user(test_client, "msgbus-agent4", agent=True)
	lifecycle_events = ("productOnDepot_created", "productOnDepot_updated", "productOnDepot_deleted")
	lifecycle_channels = [f"event:{event}" for event in lifecycle_events]
	subscribe_lifecycle = ChannelSubscriptionRequestMessage(
		sender=CONNECTION_USER_CHANNEL, channel="service:messagebus", channels=lifecycle_channels, operation="add"
	)

	def send_and_receive(websocket: WebSocketTestSession, reader: WebSocketMessageReader, message: Message) -> Message:
		"""Send a message and decode the next response."""
		reader.purge_messages()
		websocket.send_bytes(message.to_msgpack())
		reader.wait_for_message(count=1, timeout=10.0)
		return Message.from_dict(next(reader.get_messages()))

	def jsonrpc_request(channel: str) -> JSONRPCRequestMessage:
		"""Build a request that reports whether the caller is an administrator."""
		return JSONRPCRequestMessage(sender=CONNECTION_USER_CHANNEL, channel=channel, rpc_id="1", method="accessControl_userIsAdmin")

	test_client.auth = ("msgbus-agent3", password)
	with test_client as client, client.websocket_connect("/messagebus/v1") as websocket:
		with WebSocketMessageReader(websocket) as reader:
			reader.wait_for_message(count=1)

			# Writing to the config service is allowed
			response = send_and_receive(websocket, reader, jsonrpc_request("service:config:jsonrpc"))
			assert isinstance(response, JSONRPCResponseMessage)
			assert response.error is None
			assert response.result is False

			response = send_and_receive(websocket, reader, subscribe_lifecycle)
			assert isinstance(response, ChannelSubscriptionEventMessage)
			assert response.error is None
			assert set(lifecycle_channels) <= set(response.subscribed_channels)

			for event, channel in zip(lifecycle_events, lifecycle_channels, strict=True):
				message = EventMessage(sender=CONNECTION_USER_CHANNEL, channel=channel, event=event)
				response = send_and_receive(websocket, reader, message)
				assert isinstance(response, GeneralErrorMessage)
				assert response.ref_id == message.id
				assert response.error.message == f"Read access to channel {channel!r} denied"

			# Subscription to unrelated event channels is still denied.
			response = send_and_receive(
				websocket,
				reader,
				ChannelSubscriptionRequestMessage(
					sender=CONNECTION_USER_CHANNEL, channel="service:messagebus", channels=["event:host_connected"], operation="add"
				),
			)
			assert isinstance(response, ChannelSubscriptionEventMessage)
			assert response.error
			assert response.error.message == "Write access to channel 'event:host_connected' denied"

			# Channels of hosts, other agents and users are denied
			for channel in (f"host:{opsi_client.id}", "user:msgbus-agent4", f"user:{ADMIN_USER}"):
				response = send_and_receive(websocket, reader, jsonrpc_request(channel))
				assert isinstance(response, GeneralErrorMessage)
				assert response.error.message == f"Read access to channel {channel!r} denied"

			# Terminal, process and file transfer are denied
			for message, message_type in (
				(
					TerminalOpenRequestMessage(
						sender=CONNECTION_USER_CHANNEL, channel="service:config:jsonrpc", terminal_id=str(uuid4()), rows=20, cols=150
					),
					"terminal_open_request",
				),
				(
					ProcessStartRequestMessage(sender=CONNECTION_USER_CHANNEL, channel="service:config:jsonrpc", command=("echo", "test")),
					"process_start_request",
				),
				(
					FileDownloadRequestMessage(sender=CONNECTION_USER_CHANNEL, channel="service:config:jsonrpc", path="/etc/hostname"),
					"file_download_request",
				),
			):
				response = send_and_receive(websocket, reader, message)
				assert isinstance(response, GeneralErrorMessage)
				assert response.error.message == f"Access to message type {message_type!r} denied - check permission, config and license"

			for channel in (f"service:depot:{configserver_id}:terminal", f"service:depot:{configserver_id}:process"):
				response = send_and_receive(
					websocket,
					reader,
					ProcessStartRequestMessage(sender=CONNECTION_USER_CHANNEL, channel=channel, command=("echo", "test")),
				)
				assert isinstance(response, GeneralErrorMessage)
				assert response.error.message == f"Read access to channel {channel!r} denied"

	test_client.reset_cookies()
	test_client.auth = (opsi_client.id, client_host_key)
	with test_client, test_client.websocket_connect("/messagebus/v1") as websocket, WebSocketMessageReader(websocket) as reader:
		reader.wait_for_message(count=1)
		response = send_and_receive(websocket, reader, subscribe_lifecycle)
		assert isinstance(response, ChannelSubscriptionEventMessage)
		assert response.error
		assert response.error.message == f"Write access to channel {lifecycle_channels[0]!r} denied"


def test_messagebus_agent_boot_get_config(
	default_acl: dict[str, list[RPCACE]],  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	password = _create_user(test_client, "msgbus-agent5", agent=True)
	test_client.auth = ("msgbus-agent5", password)
	with test_client as client, client.websocket_connect("/messagebus/v1") as websocket:
		with WebSocketMessageReader(websocket) as reader:
			reader.wait_for_message(count=1)
			list(reader.get_messages())

			websocket.send_bytes(
				JSONRPCRequestMessage(
					sender=CONNECTION_USER_CHANNEL,
					channel="service:config:jsonrpc",
					rpc_id="1",
					method="boot_getConfig",
					params=(None, None, 4, None, None, None, "unknown-client.opsi.test"),
				).to_msgpack()
			)
			websocket.send_bytes(
				JSONRPCRequestMessage(
					sender=CONNECTION_USER_CHANNEL, channel="service:config:jsonrpc", rpc_id="2", method="host_getObjects"
				).to_msgpack()
			)
			reader.wait_for_message(count=2, timeout=10.0)
			responses: dict[str | int, JSONRPCResponseMessage] = {}
			for msg in reader.get_messages():
				res = Message.from_dict(msg)
				assert isinstance(res, JSONRPCResponseMessage)
				responses[res.rpc_id] = res

			assert responses["1"].error is None
			assert responses["1"].result["client_id"] is None
			assert responses["1"].result["depot_id"]

			assert responses["2"].result is None
			assert responses["2"].error["message"] == "No permission for method 'host_getObjects'"


async def test_messagebus_close_on_session_deleted(
	config: Config,  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	with (
		patch.object(session_manager, "_session_check_interval", 1),
		patch.object(session_manager, "_session_store_interval_min", 1),
		patch("opsiconfd.messagebus.websocket.MessagebusWebsocket._update_session_interval", 1.0),
		test_client as client,
	):
		redis = await async_redis_client()
		with client.websocket_connect("/messagebus/v1") as websocket:
			session: OPSISession = websocket.scope["session"]
			with WebSocketMessageReader(websocket) as reader:
				reader.wait_for_message(count=1)
				list(reader.get_messages())
				redis_key = f"{config.redis_key('session')}:{session.session_id}"
				assert await redis.exists(redis_key)
				await redis.delete(redis_key)
				await reader.async_wait_for_message(count=1, timeout=10.0)
				msg = next(reader.get_messages())
				assert msg["type"] == "general_error"
				assert msg["error"]["message"] == "Session deleted"
				assert session.deleted


@pytest.mark.parametrize("websocket_protocol", ("websockets-sansio", "wsproto_opsiconfd"))
def test_messagebus_ping(websocket_protocol: str) -> None:
	with (
		opsiconfd_server(
			{"websocket_protocol": websocket_protocol, "websocket_ping_interval": 1, "websocket_ping_timeout": 3}
		) as server_conf,
		ServiceClient(
			address=f"https://localhost:{server_conf.port}",
			username=ADMIN_USER,
			password=ADMIN_PASS,
			verify=ServiceVerificationFlags.ACCEPT_ALL,
		) as client,
	):

		class ConFailMessagebusListener(MessagebusListener):
			connection_failed = 0
			connection_closed = 0

			def messagebus_connection_failed(self, messagebus: Messagebus, exception: Exception) -> None:
				self.connection_failed += 1
				print(f"messagebus_connection_failed #{self.connection_failed}: {exception}")

			def messagebus_connection_closed(self, messagebus: Messagebus) -> None:
				self.connection_closed += 1
				print(f"messagebus_connection_closed #{self.messagebus_connection_closed}")

		listener = ConFailMessagebusListener()

		ping_received = 0

		def on_ping(websocket: WebSocket, message: bytes) -> None:
			print("Ping received")
			nonlocal ping_received
			ping_received += 1

		client.messagebus._on_ping = on_ping
		client.messagebus.register_messagebus_listener(listener)
		client.connect_messagebus()

		sleep(5)
		assert ping_received >= 3
		assert listener.connection_failed == 0
		assert listener.connection_closed == 0

		print("Block pong")
		# Block ServiceClient sending pongs, server should close websocket after ping timeout
		client.messagebus._app.sock.pong = lambda *args: None  # ty: ignore[missing-union-attribute,invalid-assignment]
		print("sleep start")
		sleep(7)
		print("sleep done")

		assert listener.connection_closed > 0
