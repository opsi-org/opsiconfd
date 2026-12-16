# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

import time
import uuid
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from typing import Literal
from unittest.mock import MagicMock

import pytest
from opsi.exception import BackendPermissionDeniedError
from opsi.opsi.service.model.object import OpsiClient, OpsiDepotserver, generate_opsi_host_key

from opsiconfd import contextvar_client_session
from opsiconfd.backend.rpc.depot import (
	TRANSFER_SLOT_CONFIGS,
	TRANSFER_SLOT_RETENTION_TIME,
	TRANSFER_SLOT_RETRY_AFTER_MAX,
	TRANSFER_SLOT_RETRY_AFTER_MIN,
	TransferSlot,
	TransferSlotType,
	clear_max_transfer_slots_cache,
	transfer_slot_redis_key,
)
from opsiconfd.backend.rpc.main import UnprotectedBackend
from opsiconfd.config import Config
from opsiconfd.redis import decode_redis_result, redis_client

from ..utils import (  # noqa: F401
	ADMIN_PASS,
	ADMIN_USER,
	OpsiconfdTestClient,
	backend,
	config,
	sync_clean_redis,
	test_client,
)

TEST_SLOT_ID = "17676023-8426-4094-8ac7-ef4c22ac9803"


def get_slot_members(depot_id: str, slot_type: str = "opsiclientd_product_sync") -> list[str]:
	return sorted(decode_redis_result(redis_client().zrange(transfer_slot_redis_key(depot_id, slot_type), 0, -1)))


@pytest.fixture
def prepare_and_cleanup(backend: UnprotectedBackend) -> Generator[tuple[list[OpsiDepotserver], list[OpsiClient]]]:  # noqa: F811
	"""
	Creates two depots and ten clients for testing transfer slots.
	Returns a tuple containing the list of created clients and depots.
	Cleans up the created clients and depots after the test.

	"""
	sync_clean_redis()
	clear_max_transfer_slots_cache()

	backend.configState_delete(configId=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], objectId="*")
	backend.config_delete(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC])
	clients = [OpsiClient(id=f"client-transfer-slot-test-{i}.uib.test", opsiHostKey=generate_opsi_host_key()) for i in range(10)]
	depots = [
		OpsiDepotserver(id="depot-transfer-slot-test-1.uib.test", opsiHostKey=generate_opsi_host_key()),
		OpsiDepotserver(id="depot-transfer-slot-test-2.uib.test", opsiHostKey=generate_opsi_host_key()),
	]
	backend.host_createObjects(depots + clients)

	yield depots, clients

	backend.host_deleteObjects(depots + clients)
	backend.configState_delete(configId=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], objectId="*")
	backend.config_delete(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC])

	sync_clean_redis()
	clear_max_transfer_slots_cache()


def test_valid_redis_member_with_all_values() -> None:
	member = f"client1.uib.test:{TEST_SLOT_ID}"
	transfer_slot = TransferSlot.from_redis_member("depot1.uib.test", TransferSlotType.OPSICLIENTD_PRODUCT_SYNC, member)
	assert transfer_slot
	assert transfer_slot.redis_member == member
	assert transfer_slot.depot_id == "depot1.uib.test"
	assert transfer_slot.host_id == "client1.uib.test"
	assert isinstance(transfer_slot.slot_id, uuid.UUID)
	assert transfer_slot.slot_id == uuid.UUID(TEST_SLOT_ID)


def test_invalid_redis_member() -> None:
	assert TransferSlot.from_redis_member("depot1.uib.test", TransferSlotType.OPSICLIENTD_PRODUCT_SYNC, "invalidmember:test") is None


@pytest.mark.parametrize("retry_after", [None, 60])
@pytest.mark.parametrize("slot_id", [None, TEST_SLOT_ID])
def test_create_transfer_slot(retry_after: int | None, slot_id: str | None) -> None:
	depot_id = "depot1.uib.test"
	host_id = "client1.uib.test"
	transfer_slot = TransferSlot(depot_id, host_id, slot_id, retry_after=retry_after)
	assert transfer_slot.depot_id == depot_id
	assert transfer_slot.host_id == host_id
	if slot_id:
		assert str(transfer_slot.slot_id) == slot_id
		# If a slot_id is present, retry_after must be None
		assert transfer_slot.retry_after is None
	else:
		# If no slot_id is present, retry_after should be set as provided
		assert transfer_slot.retry_after == retry_after


@pytest.mark.parametrize("config_type", ["global", "depot"])
def test_acquire_transfer_slot_max(
	test_client: OpsiconfdTestClient,  # noqa: F811
	config: Config,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
	prepare_and_cleanup: tuple[list[OpsiDepotserver], list[OpsiClient]],
	config_type: Literal["global", "depot"],
) -> None:
	depots, clients = prepare_and_cleanup

	if config_type == "global":
		backend.config_create(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], defaultValues=[3])
	else:
		backend.config_create(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], defaultValues=[20])
		for depot in depots:
			backend.configState_create(
				configId=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], objectId=depot.id, values=[3]
			)

	redis = redis_client()
	keys = decode_redis_result(redis.keys(f"{config.redis_key('slot')}:*"))
	assert keys == []

	for depot_num in range(2):
		slots = []
		for client_num in range(4):
			client = clients[client_num]
			test_client.reset_cookies()
			test_client.auth = str(client.id), str(client.opsiHostKey)
			response = test_client.post(
				"/rpc",
				json={
					"id": 1,
					"method": "depot_acquireTransferSlot",
					"params": [depots[depot_num].id, client.id],
				},
			).json()

			keys = get_slot_members(str(depots[depot_num].id))

			if client_num < 3:
				assert len(keys) == client_num + 1
				assert response["result"].get("slot_id") is not None
				assert response["result"].get("depot_id") == depots[depot_num].id
				assert response["result"].get("host_id") == client.id
				assert response["result"].get("retry_after") is None
				assert response["result"].get("retention") == TRANSFER_SLOT_RETENTION_TIME
				slots.append(response["result"])
			else:
				assert len(keys) == 3
				assert response["result"].get("slot_id") is None
				assert response["result"].get("depot_id") is None
				assert response["result"].get("host_id") is None
				assert TRANSFER_SLOT_RETRY_AFTER_MIN <= response["result"].get("retry_after") <= TRANSFER_SLOT_RETRY_AFTER_MAX
				assert response["result"].get("retention") == TRANSFER_SLOT_RETENTION_TIME

			assert len(keys) == len(slots)

			# Test depot_listTransferSlot
			test_client.reset_cookies()
			test_client.auth = (ADMIN_USER, ADMIN_PASS)
			response = test_client.post(
				"/rpc",
				json={
					"id": 1,
					"method": "depot_listTransferSlot",
					"params": [depots[depot_num].id],
				},
			).json()
			res_slots = response["result"]
			assert len(res_slots) == len(slots)
			assert sorted(res_slots, key=lambda x: x.get("slot_id")) == sorted(slots, key=lambda x: x.get("slot_id"))


def test_acquire_transfer_slot_max_per_type(
	test_client: OpsiconfdTestClient,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
	prepare_and_cleanup: tuple[list[OpsiDepotserver], list[OpsiClient]],
) -> None:
	depots, clients = prepare_and_cleanup

	depot = depots[0]
	client = clients[0]
	backend.config_create(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], defaultValues=[20])
	backend.config_create(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSI_PACKAGE_UPDATER], defaultValues=[20])
	backend.configState_create(configId=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], objectId=depot.id, values=[2])
	backend.configState_create(configId=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSI_PACKAGE_UPDATER], objectId=depot.id, values=[3])

	test_client.auth = (str(client.id), str(client.opsiHostKey))
	for slot_type in (TransferSlotType.OPSICLIENTD_PRODUCT_SYNC, TransferSlotType.OPSI_PACKAGE_UPDATER):
		max = 2 if slot_type == TransferSlotType.OPSICLIENTD_PRODUCT_SYNC else 3
		for slot_num in range(max):
			result = test_client.post(
				"/rpc",
				json={
					"id": 1,
					"method": "depot_acquireTransferSlot",
					"params": [depot.id, client.id, None, slot_type],
				},
			).json()
			if slot_num <= max:
				assert result["result"].get("slot_id") is not None
				assert result["result"].get("depot_id") == depot.id
				assert result["result"].get("host_id") == client.id
				assert result["result"].get("retry_after") is None
			else:
				assert result["result"].get("slot_id") is None
				assert result["result"].get("depot_id") is None
				assert result["result"].get("host_id") is None
				assert result["result"].get("retry_after") is not None


def test_acquire_transfer_slot_reacquire(
	test_client: OpsiconfdTestClient,  # noqa: F811
	config: Config,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
	prepare_and_cleanup: tuple[list[OpsiDepotserver], list[OpsiClient]],
) -> None:
	depots, clients = prepare_and_cleanup

	backend.config_create(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], defaultValues=[3])

	redis = redis_client()
	keys = decode_redis_result(redis.keys(f"{config.redis_key('slot')}:*"))
	assert keys == []

	client = clients[0]
	test_client.reset_cookies()
	test_client.auth = str(client.id), str(client.opsiHostKey)

	slot_ids = []
	for slot_num in range(5):
		response = test_client.post(
			"/rpc",
			json={
				"id": 1,
				"method": "depot_acquireTransferSlot",
				"params": [depots[0].id, client.id],
			},
		).json()

		slot_id = response["result"].get("slot_id")
		keys = get_slot_members(str(depots[0].id))

		if slot_num < 3:
			# A client can acquire mutliple transfer slots until the limit is reached
			assert slot_id is not None
			assert len(keys) == slot_num + 1
			slot_ids.append(slot_id)
		else:
			assert slot_id is None
			assert len(keys) == 3

	old_keys = []
	for _ in range(5):
		response = test_client.post(
			"/rpc",
			json={
				"id": 1,
				"method": "depot_acquireTransferSlot",
				"params": [depots[0].id, client.id, slot_ids[1]],
			},
		).json()

		slot_id = response["result"].get("slot_id")
		keys = get_slot_members(str(depots[0].id))

		# The client should be able to reacquire the same transfer slot successfully
		assert slot_id == slot_ids[1]
		assert len(keys) == 3

		if old_keys:
			assert keys == old_keys
		old_keys = keys


def test_release_transfer_slot(
	test_client: OpsiconfdTestClient,  # noqa: F811
	config: Config,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
	prepare_and_cleanup: tuple[list[OpsiDepotserver], list[OpsiClient]],
) -> None:
	depots, clients = prepare_and_cleanup

	backend.config_create(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], defaultValues=[100])

	redis = redis_client()
	keys = decode_redis_result(redis.keys(f"{config.redis_key('slot')}:*"))
	assert keys == []

	slot_ids = {client.id: [] for client in clients[:2]}
	for client_num in range(2):
		client = clients[client_num]
		test_client.reset_cookies()
		test_client.auth = str(client.id), str(client.opsiHostKey)

		for _ in range(3):
			response = test_client.post(
				"/rpc",
				json={
					"id": 1,
					"method": "depot_acquireTransferSlot",
					"params": [depots[0].id, client.id],
				},
			).json()

			slot_id = response["result"].get("slot_id")
			assert slot_id is not None
			slot_ids[client.id].append(slot_id)

	keys = get_slot_members(str(depots[0].id))
	assert len(keys) == 6

	released = 0
	for client_num in range(2):
		client = clients[client_num]
		keys = []
		for slot_id in slot_ids[client.id]:
			test_client.reset_cookies()
			test_client.auth = str(client.id), str(client.opsiHostKey)
			response = test_client.post(
				"/rpc",
				json={
					"id": 1,
					"method": "depot_releaseTransferSlot",
					"params": [depots[0].id, client.id, slot_id],
				},
			).json()
			assert response["error"] is None
			released += 1

			keys = get_slot_members(str(depots[0].id))
			assert len(keys) == 6 - released
			for key in keys:
				assert slot_id not in key

			# Test depot_listTransferSlot
			test_client.reset_cookies()
			test_client.auth = (ADMIN_USER, ADMIN_PASS)
			response = test_client.post(
				"/rpc",
				json={
					"id": 1,
					"method": "depot_listTransferSlot",
					"params": [depots[0].id],
				},
			).json()
			res_slots = response["result"]
			assert len(res_slots) == len(keys)

		for key in keys:
			assert client.id not in key


def test_type_distinction(
	test_client: OpsiconfdTestClient,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
	prepare_and_cleanup: tuple[list[OpsiDepotserver], list[OpsiClient]],
) -> None:
	depots, clients = prepare_and_cleanup

	test_client.auth = str(clients[0].id), str(clients[0].opsiHostKey)
	for slot_type in TransferSlotType:
		result = test_client.post(
			"/rpc",
			json={
				"id": 1,
				"method": "depot_acquireTransferSlot",
				"params": [depots[0].id, clients[0].id, None, slot_type],
			},
		).json()
		assert result["error"] is None
		assert result["result"].get("slot_id") is not None
		assert result["result"].get("depot_id") == depots[0].id
		assert result["result"].get("host_id") == clients[0].id
		assert result["result"].get("retry_after") is None
		assert result["result"].get("slot_type") == str(slot_type)

	for slot_type in TransferSlotType:
		assert len(get_slot_members(str(depots[0].id), slot_type)) == 1


def test_transfer_slot_session_error(backend: UnprotectedBackend) -> None:  # noqa: F811
	with pytest.raises(BackendPermissionDeniedError) as excinfo:
		backend.depot_acquireTransferSlot(depot="depot1.uib.test", host="client1.uib.test")
		assert "Access denied" in str(excinfo.value)
	with pytest.raises(BackendPermissionDeniedError) as excinfo:
		backend.depot_releaseTransferSlot(depot="depot1.uib.test", host="client1.uib.test", slot_id=TEST_SLOT_ID)
		assert "Access denied" in str(excinfo.value)


@pytest.fixture
def client_session() -> Generator[None]:
	token = contextvar_client_session.set(MagicMock())
	yield
	contextvar_client_session.reset(token)


def acquire(backend: UnprotectedBackend, depot_id: str, host_id: str, slot_id: str | None = None) -> TransferSlot:  # noqa: F811
	# Thread pool threads do not inherit the session of the caller
	contextvar_client_session.set(MagicMock())
	return backend.depot_acquireTransferSlot(depot=depot_id, host=host_id, slot_id=slot_id)


def test_acquire_transfer_slot_concurrent(
	backend: UnprotectedBackend,  # noqa: F811
	prepare_and_cleanup: tuple[list[OpsiDepotserver], list[OpsiClient]],
) -> None:
	depots, _ = prepare_and_cleanup
	depot_id = str(depots[0].id)
	max_slots = 7
	backend.config_create(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], defaultValues=[max_slots])

	with ThreadPoolExecutor(max_workers=50) as executor:
		slots = list(executor.map(lambda num: acquire(backend, depot_id, f"concurrent-{num}.uib.test"), range(300)))

	acquired = [slot for slot in slots if slot.retry_after is None]
	rejected = [slot for slot in slots if slot.retry_after is not None]
	# The limit is never exceeded and the depot is filled completely
	assert len(acquired) == max_slots
	assert len(rejected) == len(slots) - max_slots
	assert all(TRANSFER_SLOT_RETRY_AFTER_MIN <= slot.retry_after <= TRANSFER_SLOT_RETRY_AFTER_MAX for slot in rejected)  # ty: ignore[unsupported-operator]
	assert len(get_slot_members(depot_id)) == max_slots

	# Renewing acquired slots and acquiring new ones at the same time
	def renew_or_acquire(num: int) -> TransferSlot:
		if num % 2 == 0:
			slot = acquired[num // 2 % max_slots]
			return acquire(backend, depot_id, str(slot.host_id), str(slot.slot_id))
		return acquire(backend, depot_id, f"concurrent-new-{num}.uib.test")

	with ThreadPoolExecutor(max_workers=50) as executor:
		results = list(executor.map(renew_or_acquire, range(300)))
	assert all(slot.retry_after is None for num, slot in enumerate(results) if num % 2 == 0)
	assert all(slot.retry_after is not None for num, slot in enumerate(results) if num % 2 == 1)
	assert len(get_slot_members(depot_id)) == max_slots

	# Releasing and acquiring at the same time
	def release_or_acquire(num: int) -> TransferSlot | None:
		contextvar_client_session.set(MagicMock())
		if num < max_slots:
			slot = acquired[num]
			backend.depot_releaseTransferSlot(depot=depot_id, host=str(slot.host_id), slot_id=str(slot.slot_id))
			return None
		return acquire(backend, depot_id, f"concurrent-after-release-{num}.uib.test")

	with ThreadPoolExecutor(max_workers=50) as executor:
		results = list(executor.map(release_or_acquire, range(max_slots + 100)))
	assert len(get_slot_members(depot_id)) == max_slots
	assert len([slot for slot in results if slot and slot.retry_after is None]) <= max_slots


@pytest.mark.usefixtures("client_session")
def test_transfer_slot_renew_and_expiry(
	backend: UnprotectedBackend,  # noqa: F811
	prepare_and_cleanup: tuple[list[OpsiDepotserver], list[OpsiClient]],
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	depots, clients = prepare_and_cleanup
	depot_id = str(depots[0].id)
	backend.config_create(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], defaultValues=[1])
	monkeypatch.setattr("opsiconfd.backend.rpc.depot.TRANSFER_SLOT_RETENTION_TIME", 1)

	first = backend.depot_acquireTransferSlot(depot=depot_id, host=str(clients[0].id))
	assert first.retry_after is None
	assert backend.depot_acquireTransferSlot(depot=depot_id, host=str(clients[1].id)).retry_after is not None

	# Renewing a slot with its slot_id extends the lifetime, even if the depot is full
	time.sleep(0.6)
	renewed = backend.depot_acquireTransferSlot(depot=depot_id, host=str(clients[0].id), slot_id=str(first.slot_id))
	assert renewed.slot_id == first.slot_id
	time.sleep(0.6)
	assert backend.depot_acquireTransferSlot(depot=depot_id, host=str(clients[1].id)).retry_after is not None
	assert len(get_slot_members(depot_id)) == 1

	# The slot expires, afterwards the slot is available for others
	time.sleep(0.6)
	other = backend.depot_acquireTransferSlot(depot=depot_id, host=str(clients[1].id))
	assert other.retry_after is None
	assert [slot.slot_id for slot in backend.depot_listTransferSlot(depot=depot_id)] == [other.slot_id]
	# An expired slot ID gets no slot if the depot is full
	assert backend.depot_acquireTransferSlot(depot=depot_id, host=str(clients[0].id), slot_id=str(first.slot_id)).retry_after is not None


@pytest.mark.usefixtures("client_session")
def test_max_transfer_slots_cached(
	backend: UnprotectedBackend,  # noqa: F811
	prepare_and_cleanup: tuple[list[OpsiDepotserver], list[OpsiClient]],
	monkeypatch: pytest.MonkeyPatch,
) -> None:
	depots, clients = prepare_and_cleanup
	depot_id = str(depots[0].id)
	backend.config_create(id=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], defaultValues=[3])

	get_max_transfer_slots = MagicMock(wraps=backend.get_max_transfer_slots)
	monkeypatch.setattr(backend, "get_max_transfer_slots", get_max_transfer_slots)

	slots = [backend.depot_acquireTransferSlot(depot=depot_id, host=str(client.id)) for client in clients[:4]]
	assert [slot.retry_after is None for slot in slots] == [True, True, True, False]
	assert get_max_transfer_slots.call_count == 1

	# Renewing needs no maximum
	backend.depot_acquireTransferSlot(depot=depot_id, host=str(clients[0].id), slot_id=str(slots[0].slot_id))
	assert get_max_transfer_slots.call_count == 1

	# A changed configuration is used after the cache was cleared
	backend.configState_create(configId=TRANSFER_SLOT_CONFIGS[TransferSlotType.OPSICLIENTD_PRODUCT_SYNC], objectId=depot_id, values=[4])
	clear_max_transfer_slots_cache()
	assert backend.depot_acquireTransferSlot(depot=depot_id, host=str(clients[3].id)).retry_after is None
	assert get_max_transfer_slots.call_count == 2

	# Invalid depots are not cached
	for _ in range(2):
		with pytest.raises(ValueError, match="Invalid depot IDs"):
			backend.depot_acquireTransferSlot(depot="unknown-depot.uib.test", host=str(clients[0].id))
	assert get_max_transfer_slots.call_count == 4
