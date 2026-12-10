# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.backend.rpc.cache
"""

from collections import defaultdict
from hashlib import sha256
from typing import Any

from msgspec.msgpack import decode, encode

from opsiconfd.config import config
from opsiconfd.logging import logger
from opsiconfd.redis import delete_recursively, eval_script, redis_client

CACHE_EXPIRATION = 24 * 3600  # In seconds
INDEX_SUFFIX = "index"

# Every cache has an index (sorted set: key -> expiry in ms of redis server time),
# to be able to clear the cache without scanning the whole keyspace.
# KEYS[1] = cached value, KEYS[2] = index, ARGV[1] = value, ARGV[2] = expiration in seconds
STORE_LUA_SCRIPT = """
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local ttl_ms = tonumber(ARGV[2]) * 1000
redis.call('SET', KEYS[1], ARGV[1], 'PX', ttl_ms)
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
redis.call('ZADD', KEYS[2], now + ttl_ms, KEYS[1])
redis.call('PEXPIRE', KEYS[2], ttl_ms)
"""

# KEYS[1] = index
CLEAR_LUA_SCRIPT = """
local keys = redis.call('ZRANGE', KEYS[1], 0, -1)
for i = 1, #keys, 1000 do
	redis.call('UNLINK', unpack(keys, i, math.min(i + 999, #keys)))
end
redis.call('UNLINK', KEYS[1])
"""


def redis_key_for_params(cache_name: str, *args: Any, **kwargs: Any) -> str:
	hash_base = encode(args) + encode(dict(sorted(kwargs.items())))
	param_hash = sha256(hash_base).hexdigest()
	return f"{config.redis_key('rpccache')}:{cache_name}:{param_hash}"


def rpc_cache_store(cache_name: str, result: Any, *args: Any, **kwargs: Any) -> None:
	redis_key = redis_key_for_params(cache_name, *args, **kwargs)
	logger.debug("RPC cache store: %s", redis_key)
	index_key = f"{config.redis_key('rpccache')}:{cache_name}:{INDEX_SUFFIX}"
	eval_script(redis_client(), STORE_LUA_SCRIPT, [redis_key, index_key], encode(result), CACHE_EXPIRATION)


def rpc_cache_load(cache_name: str, *args: Any, **kwargs: Any) -> Any:
	redis_key = redis_key_for_params(cache_name, *args, **kwargs)
	msgpack_data = redis_client().get(redis_key)
	if msgpack_data:
		logger.debug("RPC cache hit: %s", redis_key)
		return decode(msgpack_data)
	logger.debug("RPC cache miss: %s", redis_key)
	return None


def rpc_cache_clear(cache_name: str | None = None) -> Any:
	redis_key = config.redis_key("rpccache")
	if cache_name:
		eval_script(redis_client(), CLEAR_LUA_SCRIPT, [f"{redis_key}:{cache_name}:{INDEX_SUFFIX}"])
		return
	delete_recursively(redis_key)


def rpc_cache_info() -> dict[str, int]:
	info: dict[str, int] = defaultdict(int)
	prefix = f"{config.redis_key('rpccache')}:"
	for key in redis_client().scan_iter(f"{prefix}*", count=1000):
		rel = key.decode("utf-8").removeprefix(prefix)
		if ":" in rel and not rel.endswith(f":{INDEX_SUFFIX}"):
			cache_name, _ = rel.split(":", 1)
			info[cache_name] += 1
	return info
