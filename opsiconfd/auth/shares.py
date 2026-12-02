# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.auth.shares

Single source for the WebDAV shares and the access rights of the caller groups.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from opsiconfd.config import (
	DEPOT_DIR,
	PRODUCT_BOOT_DIR,
	PUBLIC_DIR,
	REPOSITORY_DIR,
	WORKBENCH_DIR,
	config,
	opsi_config,
)

if TYPE_CHECKING:
	from opsiconfd.session import OPSISession

DAV_PATH = "/dav"
READ_METHODS = ("GET", "HEAD", "OPTIONS", "PROPFIND")


class CallerGroup(StrEnum):
	"""Group a request is evaluated with."""

	ALL = "all"
	CLIENT = "client"
	AGENT = "agent"
	ADMIN = "admin"


class AccessMode(StrEnum):
	"""Kind of access to a share."""

	READ = "read"
	WRITE = "write"


@dataclass(frozen=True)
class Share:
	"""
	A WebDAV share.

	Attributes:
		name: Name of the share (first path segment).
		directory: Directory on the file system.
		ignore_case: Match file names case-insensitively.
		read_groups: Groups with read access.
		write_groups: Groups with write access.
		file_admin_for_write: Writing as admin user requires the file admin group.
	"""

	name: str
	directory: str
	ignore_case: bool
	read_groups: frozenset[CallerGroup]
	write_groups: frozenset[CallerGroup]
	file_admin_for_write: bool = False

	@property
	def read_only(self) -> bool:
		"""`True` if nobody may write to the share."""
		return not self.write_groups

	@property
	def anonymous_read(self) -> bool:
		"""`True` if the share is readable without authentication."""
		return CallerGroup.ALL in self.read_groups


@dataclass(frozen=True)
class VirtualRoot:
	"""The virtual root `/dav`."""


_ALL_GROUPS = frozenset(CallerGroup)
_FILE_READERS = frozenset({CallerGroup.CLIENT, CallerGroup.AGENT, CallerGroup.ADMIN})
_ADMIN_ONLY = frozenset({CallerGroup.ADMIN})


def get_shares() -> list[Share]:
	"""
	Get the enabled shares.

	Returns:
		The shares, `public` is missing if the feature `public-folder` is disabled.
	"""
	shares = [
		Share("repository", REPOSITORY_DIR, False, _ADMIN_ONLY, _ADMIN_ONLY),
		Share("depot", DEPOT_DIR, True, _FILE_READERS, _ADMIN_ONLY, file_admin_for_write=True),
		Share("boot", PRODUCT_BOOT_DIR, False, _FILE_READERS, _ADMIN_ONLY, file_admin_for_write=True),
		Share("workbench", WORKBENCH_DIR, False, _ADMIN_ONLY, _ADMIN_ONLY),
	]
	if "public-folder" not in config.disabled_features:
		shares.append(Share("public", PUBLIC_DIR, False, _ALL_GROUPS, frozenset()))
	return shares


def get_share(name: str) -> Share | None:
	"""
	Get an enabled share by name.

	Args:
		name: Name of the share, compared case-insensitively.

	Returns:
		The share or `None` if there is no such share.
	"""
	name = name.lower()
	return next((share for share in get_shares() if share.name == name), None)


def resolve_share_path(path: str) -> Share | VirtualRoot | None:
	"""
	Map a request path to a share.

	`/<share>[/...]` and `/dav/<share>[/...]` resolve to the share, the name is compared case-insensitively
	and as a whole path segment. `/dav` and `/dav/` resolve to the virtual root.

	Args:
		path: The request path.

	Returns:
		The share, the virtual root or `None` if the path is no share request.
	"""
	if not path.startswith("/"):
		return None
	segments = path[1:].split("/")
	if segments[0].lower() == DAV_PATH[1:]:
		if len(segments) == 1 or (len(segments) == 2 and not segments[1]):
			return VirtualRoot()
		segments = segments[1:]

	return get_share(segments[0])


def get_access_mode(method: str | None, share: Share) -> AccessMode:
	"""
	Get the access mode of a request.

	Write requests to a share nobody may write to are evaluated as read access and left to the read-only provider.

	Args:
		method: The HTTP method.
		share: The requested share.

	Returns:
		The access mode.
	"""
	if (method or "").upper() in READ_METHODS or share.read_only:
		return AccessMode.READ
	return AccessMode.WRITE


def get_caller_group(session: OPSISession | None) -> CallerGroup:
	"""
	Get the caller group of a session.

	Args:
		session: The session or `None` if there is none.

	Returns:
		The caller group.
	"""
	if not session or not session.authenticated:
		return CallerGroup.ALL
	if session.is_admin:
		return CallerGroup.ADMIN
	if session.is_agent:
		return CallerGroup.AGENT
	if session.host_type == "OpsiClient":
		return CallerGroup.CLIENT
	return CallerGroup.ALL


def is_access_allowed(share: Share, mode: AccessMode, session: OPSISession | None) -> bool:
	"""
	Check if a session may access a share.

	Args:
		share: The share.
		mode: The access mode.
		session: The session or `None` if there is none.

	Returns:
		`True` if the access is allowed.
	"""
	group = get_caller_group(session)
	if mode == AccessMode.READ:
		return group in share.read_groups
	if group not in share.write_groups:
		return False
	if group != CallerGroup.ADMIN or not session:
		return True
	if session.is_read_only:
		return False
	if share.file_admin_for_write and not session.host_id:
		return opsi_config.get("groups", "fileadmingroup") in session.user_groups
	return True
