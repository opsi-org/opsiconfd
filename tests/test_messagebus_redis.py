# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.messagebus.redis tests
"""

import asyncio
import threading
from random import randint
from typing import Any
from unittest.mock import patch
from uuid import uuid4

import pytest
from opsi.opsi.messagebus import CONNECTION_SESSION_CHANNEL, Message
from opsi.opsi.service.model import object

from opsiconfd.messagebus.redis import (
	MAX_STREAM_LENGTH,
	ConsumerGroupMessageReader,
	MessageReader,
	cleanup_channels,
	create_session_channel,
	get_websocket_connected_users,
	send_message,
	sync_send_messages,
	update_websocket_count,
)
from opsiconfd.redis import async_redis_client, get_redis_connections, redis_client
from opsiconfd.session import OPSISession

from .utils import (  # noqa: F401
	Config,
	UnprotectedBackend,
	backend,
	clean_redis,
	config,
)


async def test_message_reader_redis_connection() -> None:
	connections = get_redis_connections()
	channel = "host:test-channel"

	messages_read = []

	async def reader_task(reader: MessageReader, timeout: float = 0.0) -> None:
		nonlocal messages_read
		async for redis_id, message, context in reader.get_messages(timeout):
			print(redis_id, message, context)
			messages_read.append((redis_id, message, context))

	reader = MessageReader()
	await reader.set_channels(channels={channel: ">"})
	task = asyncio.create_task(reader_task(reader, timeout=5.0))
	message = Message(id="00000000-0000-4000-8000-000000000001", type="test", sender="*", channel=channel)
	context = b"context_data1"
	await send_message(message=message, context=context)
	await asyncio.sleep(2)

	assert len(messages_read) == 1
	msg = messages_read[0][1]
	assert isinstance(msg, Message)
	assert msg.id == "00000000-0000-4000-8000-000000000001"
	assert messages_read[0][2] == context
	# get_messages should block until new message is available
	assert not task.done()

	await asyncio.sleep(6)
	# The reader should now be timed out
	assert task.done()
	assert len(messages_read) == 1

	# Start a new reader
	reader = MessageReader()
	await reader.set_channels(channels={channel: "$"})
	task = asyncio.create_task(reader_task(reader, timeout=3.0))
	await asyncio.sleep(4)
	# The reader should now be timed out without receiving any messages
	assert task.done()
	assert len(messages_read) == 1

	# All redis connections should be closed
	assert connections == get_redis_connections()


async def test_message_reader_cancel_get_stream_entries() -> None:
	class MyMessageReader(MessageReader):
		def __init__(self, **kwargs: Any) -> None:
			self.received: list[tuple[str, Message, bytes]] = []
			self.cancel_counter = 0
			super().__init__(**kwargs)

		def _cancel_get_stream_entries(self) -> None:
			self.cancel_counter += 1
			super()._cancel_get_stream_entries()

	async def reader_task(reader: MyMessageReader) -> None:
		async for redis_id, message, context in reader.get_messages():
			reader.received.append((redis_id, message, context))

	reader = MyMessageReader()
	asyncio.create_task(reader_task(reader))

	# With every add_channels call the xread call is canceled
	# Assert that the reader still receives messages in time
	for message_num in range(300):
		channel = f"host:test-channel{message_num}"
		await reader.add_channels({channel: ">"})
		await send_message(Message(id=f"00000000-0000-4000-8000-00000000{message_num:04}", type="test", sender="*", channel=channel))
		assert reader.cancel_counter == message_num + 1
		messages_received = len(reader.received)
		assert message_num - messages_received < 20
		sleep_time = randint(1, 10) / 1000
		await asyncio.sleep(sleep_time)

	await asyncio.sleep(2)
	await reader.stop(wait=True)


async def test_message_reader_user_channel(config: Config) -> None:  # noqa: F811
	connections = get_redis_connections()

	class MyMessageReader(MessageReader):
		def __init__(self, **kwargs: Any) -> None:
			self.received: list[tuple[str, Message, bytes]] = []
			super().__init__(**kwargs)

	async def reader_task(reader: MyMessageReader) -> None:
		async for redis_id, message, context in reader.get_messages():
			reader.received.append((redis_id, message, context))

	channel = "host:test-user-channel"

	redis = await async_redis_client()
	# Add some messages before reader starts reading
	await send_message(
		Message(id="00000000-0000-4000-8000-000000000001", type="test", sender="*", channel=channel), context=b"context_data1"
	)
	await send_message(
		Message(id="00000000-0000-4000-8000-000000000002", type="test", sender="*", channel=channel), context=b"context_data2"
	)

	# ID ">" means that we want to receive all undelivered messages.
	reader1 = MyMessageReader()
	await reader1.set_channels({channel: ">"})
	_reader_task1 = asyncio.create_task(reader_task(reader1))

	await send_message(
		Message(id="00000000-0000-4000-8000-000000000003", type="test", sender="*", channel=channel), context=b"context_data3"
	)
	await send_message(
		Message(id="00000000-0000-4000-8000-000000000004", type="test", sender="*", channel=channel), context=b"context_data4"
	)

	# Start another reader
	reader2 = MyMessageReader()
	await reader2.set_channels({channel: ">"})
	_reader_task2 = asyncio.create_task(reader_task(reader2))

	# Wait until readers have read all messages
	await asyncio.sleep(2)
	await reader1.stop(wait=True)
	await reader2.stop(wait=True)

	# Both readers should have received all messages
	for reader in reader1, reader2:
		assert len(reader.received) == 4
		for idx, received in enumerate(reader.received):
			assert received[1].type == "test"
			assert received[1].id == f"00000000-0000-4000-8000-00000000000{idx + 1}"
			assert received[2] == f"context_data{idx + 1}".encode()

	# We did not ACK any message, so last-delivered-id has to be None
	last_id = await redis.hget(f"{config.redis_key('messagebus')}:channels:{channel}:info", "last-delivered-id")
	assert last_id is None

	# No reader running, add a message
	await send_message(
		Message(id="00000000-0000-4000-8000-000000000005", type="test", sender="*", channel=channel), context=b"context_data5"
	)

	# Start a reader again
	reader1 = MyMessageReader()
	await reader1.set_channels(channels={channel: ">"})
	_reader_task1 = asyncio.create_task(reader_task(reader1))

	await asyncio.sleep(1)
	await send_message(
		Message(id="00000000-0000-4000-8000-000000000006", type="test", sender="*", channel=channel), context=b"context_data6"
	)
	await asyncio.sleep(2)

	# Since we did not ACK any messages, the reader should receive all messages in the stream
	assert len(reader1.received) == 6
	for idx, received in enumerate(reader1.received):
		assert received[1].type == "test"
		assert received[1].id == f"00000000-0000-4000-8000-00000000000{idx + 1}"
		assert received[2] == f"context_data{idx + 1}".encode()
		# ACK message
		await reader1.ack_message(channel, received[0])
	last_acked_redis_id = reader1.received[5][0]

	await reader1.stop(wait=True)

	# last-delivered-id has to be the redis ID of the last ACKed message
	last_id = await redis.hget(f"{config.redis_key('messagebus')}:channels:{channel}:info", "last-delivered-id")
	assert last_id
	assert last_id.decode("utf-8") == last_acked_redis_id

	# No reader running, add a message
	await send_message(
		Message(id="00000000-0000-4000-8000-000000000007", type="test", sender="*", channel=channel), context=b"context_data7"
	)

	# Start two readers again
	reader1 = MyMessageReader()
	await reader1.set_channels({channel: ">"})
	reader2 = MyMessageReader()
	await reader2.set_channels({"other-channel": ">"})
	_reader_task1 = asyncio.create_task(reader_task(reader1))
	await asyncio.sleep(1)
	_reader_task2 = asyncio.create_task(reader_task(reader2))
	await asyncio.sleep(1)
	await reader2.add_channels({channel: ">"})
	await asyncio.sleep(1)
	await send_message(
		Message(id="00000000-0000-4000-8000-000000000008", type="test", sender="*", channel=channel), context=b"context_data8"
	)
	await asyncio.sleep(2)

	await reader1.stop(wait=True)
	await reader2.stop(wait=True)

	# Both readers should have received all messages since last ACKed message
	for reader in reader1, reader2:
		assert len(reader.received) == 2

	# All redis connections should be closed
	assert connections == get_redis_connections()


async def test_message_reader_event_channel(config: Config) -> None:  # noqa: F811
	class MyMessageReader(MessageReader):
		def __init__(self, **kwargs: Any) -> None:
			self.received: list[tuple[str, Message, bytes]] = []
			super().__init__(**kwargs)

	async def reader_task(reader: MyMessageReader) -> None:
		async for redis_id, message, context in reader.get_messages():
			reader.received.append((redis_id, message, context))

	channel = "event:test_reader"
	redis = await async_redis_client()
	# Add some messages before reader starts reading
	await send_message(Message(id="00000000-0000-4000-8000-000000000001", type="test", sender="*", channel=channel))

	reader1 = MyMessageReader()
	await reader1.set_channels({channel: CONNECTION_SESSION_CHANNEL})
	_reader_task1 = asyncio.create_task(reader_task(reader1))

	await asyncio.sleep(1)
	assert await redis.hget(f"{config.redis_key('messagebus')}:channels:{channel}:info", "reader-count") == b"1"

	await send_message(Message(id="00000000-0000-4000-8000-000000000002", type="test", sender="*", channel=channel))

	reader2 = MyMessageReader()
	await reader2.set_channels(channels={channel: CONNECTION_SESSION_CHANNEL})
	_reader_task2 = asyncio.create_task(reader_task(reader2))

	await asyncio.sleep(1)
	assert await redis.hget(f"{config.redis_key('messagebus')}:channels:{channel}:info", "reader-count") == b"2"

	await send_message(Message(id="00000000-0000-4000-8000-000000000003", type="test", sender="*", channel=channel))

	reader3 = MyMessageReader()
	await reader3.set_channels(channels={channel: CONNECTION_SESSION_CHANNEL})
	_reader_task3 = asyncio.create_task(reader_task(reader3))

	# Re-set channels, to check if reader-count is handled correctly
	await reader2.set_channels(channels={channel: CONNECTION_SESSION_CHANNEL})

	await asyncio.sleep(1)
	assert await redis.hget(f"{config.redis_key('messagebus')}:channels:{channel}:info", "reader-count") == b"3"

	await send_message(Message(id="00000000-0000-4000-8000-000000000004", type="test", sender="*", channel=channel))

	await asyncio.sleep(2)

	await reader1.stop()
	await reader2.stop()
	await reader3.stop()

	assert len(reader1.received) == 3
	assert len(reader2.received) == 2
	assert len(reader3.received) == 1

	await asyncio.sleep(1)

	assert await redis.hget(f"{config.redis_key('messagebus')}:channels:{channel}:info", "reader-count") == b"0"


async def test_consumer_group_message_reader() -> None:
	class MyMessageReader(ConsumerGroupMessageReader):
		def __init__(self, **kwargs: Any) -> None:
			self.ack = True
			self.received: list[tuple[str, Message, bytes]] = []
			super().__init__(**kwargs)

	async def reader_task(reader: MyMessageReader) -> None:
		async for redis_id, message, context in reader.get_messages():
			reader.received.append((redis_id, message, context))
			await asyncio.sleep(0.01)
			if reader.ack:
				await reader.ack_message(message.channel, redis_id)

	reader1 = MyMessageReader(consumer_group="service:config:jsonrpc", consumer_name="test:worker1")
	await reader1.set_channels({"service:config:jsonrpc": "0"})
	asyncio.create_task(reader_task(reader1))

	reader2 = MyMessageReader(consumer_group="service:config:jsonrpc", consumer_name="test:worker2")
	await reader2.set_channels({"service:config:jsonrpc": "0"})
	asyncio.create_task(reader_task(reader2))

	for idx in range(1, 101):
		await send_message(
			Message(id=f"00000000-0000-4000-8000-000000000{idx:03}", type="test", sender="*", channel="service:config:jsonrpc"),
			context=b"context_data",
		)

	await asyncio.sleep(3)
	await reader1.stop()
	await reader2.stop()
	await asyncio.sleep(2)

	assert len(reader1.received) >= 10
	assert len(reader2.received) >= 10
	assert len(reader1.received) + len(reader2.received) == 100

	assert reader1.received[0][1].type == "test"
	assert reader2.received[0][1].type == "test"

	assert "00000000-0000-4000-8000-000000000001" in (reader1.received[0][1].id, reader2.received[0][1].id)
	assert "00000000-0000-4000-8000-000000000100" in (reader1.received[-1][1].id, reader2.received[-1][1].id)

	# Add new message, do not ack messages for reader1
	for idx in range(101, 201):
		await send_message(
			Message(id=f"00000000-0000-4000-8000-000000000{idx:03}", type="test", sender="*", channel="service:config:jsonrpc"),
			context=b"context_data",
		)

	reader1 = MyMessageReader(consumer_group="service:config:jsonrpc", consumer_name="test:worker1")
	await reader1.set_channels({"service:config:jsonrpc": "0"})
	reader1.ack = False
	asyncio.create_task(reader_task(reader1))

	reader2 = MyMessageReader(consumer_group="service:config:jsonrpc", consumer_name="test:worker2")
	await reader2.set_channels({"service:config:jsonrpc": "0"})
	reader2.ack = True
	asyncio.create_task(reader_task(reader2))

	await asyncio.sleep(3)
	await reader1.stop()
	await reader2.stop()
	await asyncio.sleep(2)

	assert len(reader1.received) >= 10
	assert len(reader2.received) >= 10
	assert len(reader1.received) + len(reader2.received) == 100
	assert "00000000-0000-4000-8000-000000000101" in (reader1.received[0][1].id, reader2.received[0][1].id)
	assert "00000000-0000-4000-8000-000000000200" in (reader1.received[-1][1].id, reader2.received[-1][1].id)

	reader1_received_ids = [rcv[1].id for rcv in reader1.received]

	# Restart readers
	reader1 = MyMessageReader(consumer_group="service:config:jsonrpc", consumer_name="test:worker1")
	await reader1.set_channels({"service:config:jsonrpc": "0"})
	asyncio.create_task(reader_task(reader1))

	reader2 = MyMessageReader(consumer_group="service:config:jsonrpc", consumer_name="test:worker2")
	await reader2.set_channels({"service:config:jsonrpc": "0"})
	asyncio.create_task(reader_task(reader2))

	await asyncio.sleep(3)
	await reader1.stop()
	await reader2.stop()
	await asyncio.sleep(2)

	assert len(reader1.received) == len(reader1_received_ids)
	assert len(reader2.received) == 0

	assert sorted(reader1_received_ids) == sorted([rcv[1].id for rcv in reader1.received])

	# Restart readers
	reader1 = MyMessageReader(consumer_group="service:config:jsonrpc", consumer_name="test:worker1")
	await reader1.set_channels({"service:config:jsonrpc": "0"})
	asyncio.create_task(reader_task(reader1))

	reader2 = MyMessageReader(consumer_group="service:config:jsonrpc", consumer_name="test:worker2")
	await reader2.set_channels({"service:config:jsonrpc": "0"})
	asyncio.create_task(reader_task(reader2))

	await asyncio.sleep(3)
	await reader1.stop()
	await reader2.stop()
	await asyncio.sleep(2)

	assert len(reader1.received) == 0
	assert len(reader2.received) == 0


async def test_message_reader_survives_recreate_channel(config: Config) -> None:  # noqa: F811
	class MyMessageReader(MessageReader):
		def __init__(self, **kwargs: Any) -> None:
			self.received: list[tuple[str, Message, bytes]] = []
			super().__init__(**kwargs)

	async def reader_task(reader: MyMessageReader) -> None:
		async for redis_id, message, context in reader.get_messages():
			reader.received.append((redis_id, message, context))

	redis = await async_redis_client()
	reader = MyMessageReader()
	await reader.set_channels({"host:test-123": ">", "terminal:123": CONNECTION_SESSION_CHANNEL, "invalid": CONNECTION_SESSION_CHANNEL})
	asyncio.create_task(reader_task(reader))
	await asyncio.sleep(2)
	await send_message(Message(id="00000000-0000-4000-8000-000000000001", type="test", sender="*", channel="host:test-123"))
	await send_message(Message(id="00000000-0000-4000-8000-000000000002", type="test", sender="*", channel="terminal:123"))
	await asyncio.sleep(3)

	assert len(reader.received) == 2
	assert reader.received[0][1].id == "00000000-0000-4000-8000-000000000001"
	assert reader.received[1][1].id == "00000000-0000-4000-8000-000000000002"

	reader.received = []
	await redis.delete(f"{config.redis_key('messagebus')}:channels:terminal:123")
	assert (await redis.exists(f"{config.redis_key('messagebus')}:channels:terminal:123")) == 0

	await asyncio.sleep(1)
	await send_message(Message(id="00000000-0000-4000-8000-000000000003", type="test", sender="*", channel="host:test-123"))
	await send_message(Message(id="00000000-0000-4000-8000-000000000004", type="test", sender="*", channel="host:test-123"))
	await asyncio.sleep(3)

	assert len(reader.received) == 2
	assert reader.received[0][1].id == "00000000-0000-4000-8000-000000000003"
	assert reader.received[1][1].id == "00000000-0000-4000-8000-000000000004"
	reader.received = []

	await asyncio.sleep(1)
	await send_message(Message(id="00000000-0000-4000-8000-000000000005", type="test", sender="*", channel="host:test-123"))
	await send_message(Message(id="00000000-0000-4000-8000-000000000006", type="test", sender="*", channel="terminal:123"))
	assert (await redis.exists(f"{config.redis_key('messagebus')}:channels:terminal:123")) == 1
	await asyncio.sleep(3)

	assert len(reader.received) == 2
	assert reader.received[0][1].id == "00000000-0000-4000-8000-000000000005"
	assert reader.received[1][1].id == "00000000-0000-4000-8000-000000000006"

	await reader.stop()


async def test_message_trim_to_maxlen(config: Config) -> None:  # noqa: F811
	channel = "event:test_reader"
	redis = await async_redis_client()
	for count in range(1500):
		await send_message(Message(id=f"00000000-0000-4000-8000-00000000{count:04}", type="test", sender="*", channel=channel))

	await asyncio.sleep(1)
	assert await redis.xlen(f"{config.redis_key('messagebus')}:channels:{channel}") < MAX_STREAM_LENGTH + 100


@pytest.mark.parametrize(
	"redis_supports_xtrim_minid",
	(True, False),
)
async def test_cleanup_channels(config: Config, backend: UnprotectedBackend, redis_supports_xtrim_minid: bool) -> None:  # noqa: F811
	messagbus_prefix = config.redis_key("messagebus")
	redis = await async_redis_client()

	opsi_client = object.OpsiClient(id="test-client-act.opsi.org")
	backend.host_createObjects([opsi_client])

	session1_id = str(uuid4())
	session2_id = str(uuid4())
	user_id = "user:admin"
	await create_session_channel(owner_id=user_id, purpose="test 1", session_id=session1_id)
	await create_session_channel(owner_id=user_id, purpose="test 2", session_id=session2_id)

	for count in range(5):
		await send_message(
			Message(id=f"00000000-0000-4000-8000-00000000{count:04}", type="test", sender=user_id, channel="host:test-client-act.opsi.org")
		)
		await send_message(
			Message(id=f"00000000-0000-4000-8000-00000001{count:04}", type="test", sender=user_id, channel="host:test-client-old.opsi.org")
		)
		await send_message(
			Message(id=f"00000000-0000-4000-8000-00000002{count:04}", type="test", sender=user_id, channel=f"session:{session1_id}")
		)
		await asyncio.sleep(1)

	assert await redis.delete(f"{messagbus_prefix}:channels:session:{session2_id}")

	assert await redis.exists(f"{messagbus_prefix}:channels:host:test-client-old.opsi.org") == 1
	assert await redis.exists(f"{messagbus_prefix}:channels:host:test-client-act.opsi.org") == 1
	assert await redis.exists(f"{messagbus_prefix}:channels:session:{session1_id}") == 1
	assert await redis.exists(f"{messagbus_prefix}:channels:session:{session1_id}:info") == 1
	assert await redis.hgetall(f"{messagbus_prefix}:channels:session:{session1_id}:info") == {
		b"owner-id": user_id.encode("utf-8"),
		b"purpose": b"test 1",
		b"reader-count": b"0",
	}
	assert await redis.exists(f"{messagbus_prefix}:channels:session:{session2_id}") == 0
	assert await redis.exists(f"{messagbus_prefix}:channels:session:{session2_id}:info") == 1
	assert await redis.hgetall(f"{messagbus_prefix}:channels:session:{session2_id}:info") == {
		b"owner-id": user_id.encode("utf-8"),
		b"purpose": b"test 2",
		b"reader-count": b"0",
	}

	assert await redis.xlen(f"{messagbus_prefix}:channels:host:test-client-act.opsi.org") in (5, 6)  # 1 ignore + 5 messages
	assert await redis.xlen(f"{messagbus_prefix}:channels:session:{session1_id}") in (5, 6)

	with patch("opsiconfd.messagebus.redis.redis_supports_xtrim_minid", lambda: redis_supports_xtrim_minid):
		if redis_supports_xtrim_minid:
			with patch("opsiconfd.messagebus.redis.STREAM_RECORD_MAX_AGE_SECONDS", 4):
				await cleanup_channels(full=False, trim_approximate=False)
		else:
			with patch("opsiconfd.messagebus.redis.MAX_STREAM_LENGTH_HOST", 4):
				await cleanup_channels(full=False, trim_approximate=False)

	await asyncio.sleep(1)

	assert await redis.exists(f"{messagbus_prefix}:channels:host:test-client-old.opsi.org") == 0
	assert await redis.exists(f"{messagbus_prefix}:channels:host:test-client-act.opsi.org") == 1
	assert await redis.exists(f"{messagbus_prefix}:channels:session:{session1_id}") == 1
	assert await redis.exists(f"{messagbus_prefix}:channels:session:{session1_id}:info") == 1
	assert await redis.exists(f"{messagbus_prefix}:channels:session:{session2_id}") == 0
	assert await redis.exists(f"{messagbus_prefix}:channels:session:{session2_id}:info") == 0

	assert await redis.xlen(f"{messagbus_prefix}:channels:host:test-client-act.opsi.org") in (2, 3, 4)
	if redis_supports_xtrim_minid:
		assert await redis.xlen(f"{messagbus_prefix}:channels:session:{session1_id}") in (2, 3, 4)

	await cleanup_channels(full=True)
	assert await redis.exists(f"{messagbus_prefix}:channels:session:{session1_id}") == 0


async def test_get_websocket_connected_users() -> None:
	session1 = OPSISession("172.16.1.1")
	session1.host_type = "OpsiDepotserver"
	session1.host_id = "depot1.opsi.test"
	session2 = OPSISession("172.16.1.2")
	session2.host_type = "OpsiDepotserver"
	session2.host_id = "depot2.opsi.test"
	session3 = OPSISession("172.16.1.3")
	session3.host_type = "OpsiClient"
	session3.host_id = "client3.opsi.test"
	session4 = OPSISession("172.16.1.4")
	session4.host_type = "OpsiClient"
	session4.host_id = "client4.opsi.test"
	session5 = OPSISession("172.16.1.5")
	session5.host_type = "OpsiClient"
	session5.host_id = "client5.opsi.test"

	await update_websocket_count(session1, 1)
	await update_websocket_count(session2, 2)
	await update_websocket_count(session3, 3)
	await update_websocket_count(session4, 4)
	await update_websocket_count(session5, 0)

	assert await get_websocket_connected_users() == [
		"client3.opsi.test",
		"client4.opsi.test",
		"depot1.opsi.test",
		"depot2.opsi.test",
	]
	assert await get_websocket_connected_users(user_ids=["depot1.opsi.test", "client3.opsi.test"]) == [
		"client3.opsi.test",
		"depot1.opsi.test",
	]
	assert await get_websocket_connected_users(user_ids=["client3.opsi.test"], user_type="client") == [
		"client3.opsi.test",
	]
	assert await get_websocket_connected_users(user_ids=["depot1.opsi.test", "client3.opsi.test"], user_type="client") == [
		"client3.opsi.test"
	]
	assert await get_websocket_connected_users(user_type="depot") == [
		"depot1.opsi.test",
		"depot2.opsi.test",
	]


async def test_get_websocket_connected_users_agent() -> None:
	agent = OPSISession("172.16.1.6")
	agent.username = "agent-user"
	agent.is_agent = True
	admin = OPSISession("172.16.1.7")
	admin.username = "admin-user"
	admin.is_admin = True

	await update_websocket_count(agent, 1)
	await update_websocket_count(admin, 1)
	assert await get_websocket_connected_users(user_type="agent") == ["agent-user"]
	assert await get_websocket_connected_users(user_type="user") == ["admin-user"]

	await update_websocket_count(agent, 1)
	await update_websocket_count(agent, -1)
	assert await get_websocket_connected_users(user_type="agent") == ["agent-user"]

	await update_websocket_count(agent, -1)
	assert await get_websocket_connected_users(user_type="agent") == []
	assert await get_websocket_connected_users(user_type="user") == ["admin-user"]


async def test_get_websocket_connected_users_uses_index(config: Config) -> None:  # noqa: F811
	redis = await async_redis_client()
	connections_key = f"{config.redis_key('messagebus')}:connections"
	sessions = []
	for num in range(300):
		session = OPSISession(f"172.17.{num // 250}.{num % 250 + 1}")
		session.host_type = "OpsiClient"
		session.host_id = f"index-client-{num}.opsi.test"
		sessions.append(session)
		await update_websocket_count(session, 1)
	await update_websocket_count(sessions[0], 1)

	assert await redis.scard(f"{connections_key}:index:clients") == 300
	assert await get_websocket_connected_users(user_type="client") == sorted(f"index-client-{num}.opsi.test" for num in range(300))

	# Counter 2 -> 1 -> 0: removed from the index only when the last connection is closed
	await update_websocket_count(sessions[0], -1)
	assert await redis.sismember(f"{connections_key}:index:clients", "index-client-0.opsi.test")
	await update_websocket_count(sessions[0], -1)
	assert not await redis.sismember(f"{connections_key}:index:clients", "index-client-0.opsi.test")
	assert "index-client-0.opsi.test" not in await get_websocket_connected_users(user_type="client")
	assert await redis.hget(f"{connections_key}:clients:index-client-0.opsi.test", "websocket_count") == b"0"

	# Stale index entries (e.g. counter changed otherwise) are ignored and removed
	await redis.hset(f"{connections_key}:clients:index-client-1.opsi.test", "websocket_count", 0)
	await redis.sadd(f"{connections_key}:index:clients", "index-client-without-state.opsi.test")
	connected = await get_websocket_connected_users(user_type="client")
	assert len(connected) == 298
	assert not await redis.sismember(f"{connections_key}:index:clients", "index-client-1.opsi.test")
	assert not await redis.sismember(f"{connections_key}:index:clients", "index-client-without-state.opsi.test")

	# Other users and types are not affected
	assert await get_websocket_connected_users(user_type="depot") == []
	assert await get_websocket_connected_users(user_ids=["index-client-5.opsi.test", "index-client-0.opsi.test"]) == [
		"index-client-5.opsi.test"
	]


def test_sync_send_messages(config: Config) -> None:  # noqa: F811
	channel = "event:test-sync-send-messages"
	stream_key = f"{config.redis_key('messagebus')}:channels:{channel}"
	redis = redis_client()
	messages = [Message(id=f"00000000-0000-4000-8000-00000000000{num}", type="test", sender="*", channel=channel) for num in range(1, 6)]
	try:
		sync_send_messages([])
		assert not redis.exists(stream_key)

		with patch("opsiconfd.messagebus.redis.redis_client", wraps=redis_client) as redis_client_mock:
			sync_send_messages(messages, context=[1, 2])
			# One connection and one pipeline for all messages
			assert redis_client_mock.call_count == 1

		entries = redis.xrange(stream_key)
		assert [Message.from_msgpack(fields[b"message"]).id for _, fields in entries] == [message.id for message in messages]
		assert all(b"context" in fields for _, fields in entries)

		with pytest.raises(ValueError, match="Channel not set"):
			sync_send_messages([messages[0], Message(id="00000000-0000-4000-8000-000000000009", type="test", sender="*", channel="")])
		# Nothing was sent
		assert redis.xlen(stream_key) == len(messages)
	finally:
		redis.delete(stream_key)


async def test_cleanup_channels_does_not_block_event_loop(backend: UnprotectedBackend) -> None:  # noqa: F811
	threads = []
	host_get_objects = backend.host_getObjects

	def get_objects(*args: Any, **kwargs: Any) -> Any:
		threads.append(threading.current_thread())
		return host_get_objects(*args, **kwargs)

	with patch.object(backend, "host_getObjects", get_objects):
		await cleanup_channels()
	assert threads
	assert threading.current_thread() not in threads
