# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test opsiconfd.auth.shares
"""

from types import SimpleNamespace
from typing import Any

import pytest

from opsiconfd.auth.shares import (
	AccessMode,
	CallerGroup,
	Share,
	VirtualRoot,
	get_access_mode,
	get_caller_group,
	get_shares,
	is_access_allowed,
	resolve_share_path,
)
from opsiconfd.config import opsi_config

from .utils import get_config

SHARE_NAMES = ("repository", "depot", "boot", "workbench", "public")

# Table of proposal.md
SHARE_RIGHTS: dict[str, dict[str, set[CallerGroup]]] = {
	"public": {
		"read": {CallerGroup.ALL, CallerGroup.CLIENT, CallerGroup.AGENT, CallerGroup.ADMIN},
		"write": set(),
	},
	"depot": {"read": {CallerGroup.CLIENT, CallerGroup.AGENT, CallerGroup.ADMIN}, "write": {CallerGroup.ADMIN}},
	"boot": {"read": {CallerGroup.CLIENT, CallerGroup.AGENT, CallerGroup.ADMIN}, "write": {CallerGroup.ADMIN}},
	"repository": {"read": {CallerGroup.ADMIN}, "write": {CallerGroup.ADMIN}},
	"workbench": {"read": {CallerGroup.ADMIN}, "write": {CallerGroup.ADMIN}},
}


def _session(**kwargs: Any) -> SimpleNamespace:
	values: dict[str, Any] = {
		"authenticated": True,
		"is_admin": False,
		"is_read_only": False,
		"is_agent": False,
		"host_type": None,
		"host_id": None,
		"user_groups": set(),
	}
	values.update(kwargs)
	return SimpleNamespace(**values)


def _file_admin_group() -> str:
	return opsi_config.get("groups", "fileadmingroup")


def test_get_shares_table() -> None:
	shares = {share.name: share for share in get_shares()}
	assert set(shares) == set(SHARE_NAMES)
	for name, rights in SHARE_RIGHTS.items():
		assert set(shares[name].read_groups) == rights["read"], name
		assert set(shares[name].write_groups) == rights["write"], name
	assert {name for name, share in shares.items() if share.file_admin_for_write} == {"depot", "boot"}
	assert {name for name, share in shares.items() if share.ignore_case} == {"depot"}
	assert {name for name, share in shares.items() if share.read_only} == {"public"}
	assert {name for name, share in shares.items() if share.anonymous_read} == {"public"}


def test_get_shares_public_folder_disabled() -> None:
	with get_config({"disabled_features": ["public-folder"]}):
		assert {share.name for share in get_shares()} == set(SHARE_NAMES) - {"public"}


@pytest.mark.parametrize(
	"path, expected",
	(
		("/depot", "depot"),
		("/depot/x", "depot"),
		("/Depot/x", "depot"),
		("/dav/depot/x", "depot"),
		("/dav/DEPOT/x", "depot"),
		("/DAV/depot/x", "depot"),
		("/depot/../repository/x", "depot"),
		("/dav/depot/../repository/x", "depot"),
		("/repository/x", "repository"),
		("/public", "public"),
		("/dav", VirtualRoot()),
		("/dav/", VirtualRoot()),
		("/depotx/x", None),
		("/dav/depotx/x", None),
		("/dav//depot/x", None),
		("/dav/unknown", None),
		("/dav/dav/depot", None),
		("/", None),
		("/rpc", None),
		("", None),
	),
)
def test_resolve_share_path(path: str, expected: str | VirtualRoot | None) -> None:
	resolved = resolve_share_path(path)
	if isinstance(expected, str):
		assert isinstance(resolved, Share)
		assert resolved.name == expected
	else:
		assert resolved == expected


def test_resolve_share_path_public_folder_disabled() -> None:
	with get_config({"disabled_features": ["public-folder"]}):
		assert resolve_share_path("/public/x") is None
		assert resolve_share_path("/dav/public/x") is None
		assert isinstance(resolve_share_path("/depot/x"), Share)


@pytest.mark.parametrize(
	"method, share_name, expected",
	(
		("GET", "depot", AccessMode.READ),
		("HEAD", "depot", AccessMode.READ),
		("OPTIONS", "depot", AccessMode.READ),
		("PROPFIND", "depot", AccessMode.READ),
		("PUT", "depot", AccessMode.WRITE),
		("DELETE", "depot", AccessMode.WRITE),
		("LOCK", "depot", AccessMode.WRITE),
		("COPY", "depot", AccessMode.WRITE),
		("MOVE", "depot", AccessMode.WRITE),
		("MKCOL", "depot", AccessMode.WRITE),
		("PUT", "public", AccessMode.READ),
		(None, "depot", AccessMode.WRITE),
	),
)
def test_get_access_mode(method: str | None, share_name: str, expected: AccessMode) -> None:
	share = next(share for share in get_shares() if share.name == share_name)
	assert get_access_mode(method, share) == expected


def _sessions() -> dict[str, tuple[SimpleNamespace | None, CallerGroup, dict[str, tuple[bool, bool]]]]:
	"""Sessions with their caller group and the expected (read, write) access per share."""
	file_admin = _file_admin_group()
	admin_all = {name: (True, True) for name in SHARE_NAMES}
	admin_all["public"] = (True, False)
	file_readers = {
		"repository": (False, False),
		"depot": (True, False),
		"boot": (True, False),
		"workbench": (False, False),
		"public": (True, False),
	}
	public_only = {
		"repository": (False, False),
		"depot": (False, False),
		"boot": (False, False),
		"workbench": (False, False),
		"public": (True, False),
	}
	return {
		"admin_file_admin": (_session(is_admin=True, user_groups={file_admin}), CallerGroup.ADMIN, admin_all),
		"admin_no_file_admin": (
			_session(is_admin=True),
			CallerGroup.ADMIN,
			{**admin_all, "depot": (True, False), "boot": (True, False)},
		),
		"admin_read_only": (
			_session(is_admin=True, is_read_only=True, user_groups={file_admin}),
			CallerGroup.ADMIN,
			{name: (True, False) for name in SHARE_NAMES},
		),
		"depot_server": (
			_session(is_admin=True, host_id="depot.uib.local", host_type="OpsiDepotserver"),
			CallerGroup.ADMIN,
			admin_all,
		),
		"agent": (_session(is_agent=True), CallerGroup.AGENT, file_readers),
		"client": (_session(host_id="client.uib.local", host_type="OpsiClient"), CallerGroup.CLIENT, file_readers),
		"read_only_user": (_session(is_read_only=True), CallerGroup.ALL, public_only),
		"other_user": (_session(user_groups={"other"}), CallerGroup.ALL, public_only),
		"not_authenticated": (_session(authenticated=False, is_admin=True), CallerGroup.ALL, public_only),
		"no_session": (None, CallerGroup.ALL, public_only),
	}


@pytest.mark.parametrize("session_name", tuple(_sessions()))
def test_caller_group(session_name: str) -> None:
	session, group, _ = _sessions()[session_name]
	assert get_caller_group(session) == group  # ty: ignore[invalid-argument-type]


@pytest.mark.parametrize("session_name", tuple(_sessions()))
@pytest.mark.parametrize("share_name", SHARE_NAMES)
@pytest.mark.parametrize("mode", (AccessMode.READ, AccessMode.WRITE))
def test_is_access_allowed(session_name: str, share_name: str, mode: AccessMode) -> None:
	session, _, expected = _sessions()[session_name]
	share = next(share for share in get_shares() if share.name == share_name)
	read, write = expected[share_name]
	assert is_access_allowed(share, mode, session) is (read if mode == AccessMode.READ else write)  # ty: ignore[invalid-argument-type]
