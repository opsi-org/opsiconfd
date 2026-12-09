# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test opsiconfd.backend.rpc.depot
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Generator
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

import pytest
from opsi.crypt.hash import FileHashAlgorithm, hash_file
from opsi.exception import BackendError
from opsi.opsi.messagebus import EventMessage
from opsi.opsi.package import OpsiPackage, parse_package_content_file
from opsi.opsi.service.model.object import BoolConfig, OpsiClient, OpsiDepotserver, ProductIcon, ProductOnClient

from opsiconfd.backend.rpc.depot import replace_directory
from opsiconfd.config import get_depotserver_id
from tests.utils import UnprotectedBackend, backend, clean_mysql, make_png  # noqa: F401

TESTDIR = Path("tests/data/workbench/test_dir")
TESTFILE = TESTDIR / "testfile"
TESTPACKAGE_NAME = "localboot_legacy"
TESTPACKAGE = Path(f"tests/data/workbench/{TESTPACKAGE_NAME}_42.0-1337.opsi")
CONTROLFILE = Path("tests/data/workbench/control")


@pytest.fixture
def package_dir(tmp_path: Path) -> Generator[Path]:
	"""Source directory of a package in a temporary workbench. Depot and boot directory are temporary as well."""
	(tmp_path / "depot").mkdir()
	with (
		patch("opsiconfd.backend.rpc.depot.WORKBENCH_DIR", str(tmp_path / "workbench")),
		patch("opsiconfd.backend.rpc.depot.DEPOT_DIR", str(tmp_path / "depot")),
		patch("opsiconfd.backend.rpc.depot.PRODUCT_BOOT_DIR", str(tmp_path / "boot")),
	):
		yield tmp_path / "workbench" / "test_package"


def write_package_source(
	package_dir: Path, product_version: str, file_content: bytes, *, property_default: str = "a", failing_script: str | None = None
) -> None:
	"""Write the source of the package `localboot_new`, optionally with a package script that fails."""
	shutil.rmtree(package_dir, ignore_errors=True)
	(package_dir / "OPSI").mkdir(parents=True)
	(package_dir / "CLIENT_DATA").mkdir()
	(package_dir / "CLIENT_DATA" / "test.file").write_bytes(file_content)
	control = CONTROLFILE.read_text(encoding="utf-8")
	control = control.replace("version: 42.0", f"version: {product_version}").replace('default: ["a"]', f'default: ["{property_default}"]')
	(package_dir / "OPSI" / "control").write_text(control, encoding="utf-8")
	if failing_script:
		(package_dir / "OPSI" / failing_script).write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")


def write_netboot_source(package_dir: Path, boot_content: bytes = b"abc") -> Path:
	"""Write a Netboot package source with BOOT and CLIENT_DATA."""
	write_package_source(package_dir, "42.0", b"opsi")
	control_file = package_dir / "OPSI" / "control"
	control_file.write_text(
		control_file.read_text(encoding="utf-8").replace("type: localboot", "type: netboot").replace("localboot_new", "netboot_boot"),
		encoding="utf-8",
	)
	boot_dir = package_dir / "BOOT"
	boot_dir.mkdir()
	(boot_dir / "kernel.x64").write_bytes(boot_content)
	return boot_dir


def test_depot_installPackage_boot_manifest_uses_effective_product_id(
	backend: UnprotectedBackend,  # noqa: F811
	package_dir: Path,
	tmp_path: Path,
) -> None:
	"""Use the forced product ID and a headerless BLAKE3-256 manifest."""
	write_netboot_source(package_dir)
	backend.workbench_buildPackage(package_dir.name)
	package = package_dir / "netboot_boot_42.0-1337.opsi"
	backend.depot_installPackage(str(package), forceProductId="netboot-renamed", suppressPackageContentFileGeneration=True)

	boot_root = tmp_path / "boot"
	manifest = boot_root / "netboot-renamed" / "netboot-renamed.files"
	(entry,) = parse_package_content_file(manifest, hash_algorithm=FileHashAlgorithm.BLAKE3)
	assert entry.filename == "kernel.x64"
	assert entry.size == 3
	assert entry.blake3sum == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
	assert manifest.read_text(encoding="utf-8").splitlines() == [f"f 'kernel.x64' 3 {entry.blake3sum}"]
	assert sorted(path.name for path in boot_root.iterdir()) == ["netboot-renamed"]


def test_depot_installPackage_publishes_manifest_with_boot_files(
	backend: UnprotectedBackend,  # noqa: F811
	package_dir: Path,
	tmp_path: Path,
) -> None:
	"""The existing directory replacement receives the entire new Boot version."""
	boot_dir = tmp_path / "boot" / "netboot_boot"
	manifest_name = "netboot_boot.files"
	write_netboot_source(package_dir, b"old")
	backend.workbench_installPackage(package_dir.name)
	previous_manifest = (boot_dir / manifest_name).read_bytes()

	def check_boot_replacement(new_dir: Path, target: Path, old_dir: Path) -> None:
		"""Check both versions at the point where the replacement is published."""
		if target == boot_dir:
			assert (target / "kernel.x64").read_bytes() == b"old"
			assert (target / manifest_name).read_bytes() == previous_manifest
			assert (new_dir / "kernel.x64").read_bytes() == b"abc"
			assert (new_dir / manifest_name).read_bytes() != previous_manifest
		replace_directory(new_dir, target, old_dir)

	write_netboot_source(package_dir)
	with patch("opsiconfd.backend.rpc.depot.replace_directory", side_effect=check_boot_replacement) as replace:
		backend.workbench_installPackage(package_dir.name)

	assert sum(call.args[1] == boot_dir for call in replace.call_args_list) == 1
	assert (boot_dir / "kernel.x64").read_bytes() == b"abc"
	assert (boot_dir / manifest_name).read_bytes() != previous_manifest


def test_depot_package_lifecycle_events_follow_successful_operations(
	backend: UnprotectedBackend,  # noqa: F811
	package_dir: Path,
	tmp_path: Path,
) -> None:
	"""Publish exactly one event after each successful operation and its file changes."""
	product_id = "netboot_boot"
	depot_id = get_depotserver_id()
	boot_dir = tmp_path / "boot" / product_id
	manifest = boot_dir / f"{product_id}.files"
	events: list[tuple[str, bool]] = []

	def capture_event(message: EventMessage) -> None:
		"""Check the bus payload and observe the database and Boot state at publication."""
		if not isinstance(message, EventMessage) or not message.event.startswith("productOnDepot_"):
			return
		assert message.channel == f"event:{message.event}"
		assert message.data == {"productId": product_id, "productType": "NetbootProduct", "depotId": depot_id}
		products = backend.productOnDepot_getObjects(depotId=depot_id, productId=product_id)
		assert [product.locked for product in products] == ([] if message.event == "productOnDepot_deleted" else [False])
		events.append((message.event, manifest.is_file()))

	write_netboot_source(package_dir)
	with (
		patch.object(backend, "_messagebus_user_id", "service:worker:boot-test"),
		patch("opsiconfd.backend.rpc.main.sync_send_message", side_effect=capture_event),
	):
		backend.workbench_installPackage(package_dir.name)
		assert events == [("productOnDepot_created", True)]
		backend.workbench_installPackage(package_dir.name)
		assert events[-1] == ("productOnDepot_updated", True)

		shutil.rmtree(package_dir / "BOOT")
		control_file = package_dir / "OPSI" / "control"
		control_file.write_text(control_file.read_text(encoding="utf-8").replace("version: 42.0", "version: 43.0"), encoding="utf-8")
		backend.workbench_installPackage(package_dir.name)
		assert events[-1] == ("productOnDepot_updated", False)
		backend.depot_uninstallPackage(product_id)
		assert not boot_dir.exists()

		write_netboot_source(package_dir)
		backend.workbench_installPackage(package_dir.name)
		backend.depot_uninstallPackage(product_id, deleteFiles=False)
		assert manifest.is_file()

	assert events == [
		("productOnDepot_created", True),
		("productOnDepot_updated", True),
		("productOnDepot_updated", False),
		("productOnDepot_deleted", False),
		("productOnDepot_created", True),
		("productOnDepot_deleted", True),
	]


@pytest.mark.parametrize("has_previous", [False, True], ids=["first-install", "update"])
def test_depot_package_lifecycle_events_ignore_failed_install_and_rollback(
	backend: UnprotectedBackend,  # noqa: F811
	package_dir: Path,
	tmp_path: Path,
	has_previous: bool,
) -> None:
	"""Neither a failed install nor its database rollback publishes a lifecycle event."""
	boot_dir = tmp_path / "boot" / "netboot_boot"
	if has_previous:
		write_netboot_source(package_dir, b"old")
		backend.workbench_installPackage(package_dir.name)
	write_netboot_source(package_dir, b"new")
	(package_dir / "OPSI" / "postinst").write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")

	with (
		patch.object(backend, "_send_messagebus_event", wraps=backend._send_messagebus_event) as send,
		pytest.raises(BackendError, match="postinst"),
	):
		backend.workbench_installPackage(package_dir.name)

	assert not [call for call in send.call_args_list if call.args[0].startswith("productOnDepot_")]
	if has_previous:
		assert (boot_dir / "kernel.x64").read_bytes() == b"old"
		assert (boot_dir / "netboot_boot.files").is_file()
	else:
		assert not boot_dir.exists()


def test_depot_package_lifecycle_events_ignore_lock_changes_and_failed_uninstall(
	backend: UnprotectedBackend,  # noqa: F811
	package_dir: Path,
) -> None:
	"""Do not publish lifecycle events for standalone locks or an unsuccessful removal."""
	write_netboot_source(package_dir)
	backend.workbench_installPackage(package_dir.name)
	product_on_depot = backend.productOnDepot_getObjects(productId="netboot_boot", depotId=get_depotserver_id())[0]

	with patch.object(backend, "_send_messagebus_event", wraps=backend._send_messagebus_event) as send:
		product_on_depot.setLocked(True)
		backend.productOnDepot_updateObject(product_on_depot)
		with pytest.raises(BackendError, match="locked"):
			backend.depot_uninstallPackage("netboot_boot")
		product_on_depot.setLocked(False)
		backend.productOnDepot_updateObject(product_on_depot)

	assert not [call for call in send.call_args_list if call.args[0].startswith("productOnDepot_")]


def test_workbench_buildPackage(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
) -> None:
	workbench_path = tmp_path / "workbench"
	with (
		patch("opsiconfd.backend.rpc.depot.WORKBENCH_DIR", str(workbench_path)),
	):
		package_dir = TESTDIR / "testpackage"
		Path(package_dir / "CLIENT_DATA").mkdir(parents=True, exist_ok=True)
		Path(package_dir / "CLIENT_DATA" / "test.file").write_bytes(b"opsi")
		Path(package_dir / "OPSI").mkdir(exist_ok=True)
		shutil.copy(CONTROLFILE, Path(package_dir / "OPSI"))
		shutil.copytree(package_dir, Path(workbench_path / "testpackage"))
		backend.workbench_buildPackage("testpackage")

		assert (workbench_path / "testpackage" / "localboot_new_42.0-1337.opsi").exists()


def test_workbench_buildPackage_symlink(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
) -> None:
	data_dir = Path(tmp_path / "data")
	data_dir.mkdir(exist_ok=True)
	os.symlink(data_dir, tmp_path / "workbench")
	workbench_path = tmp_path / "workbench"

	with (
		patch("opsiconfd.backend.rpc.depot.WORKBENCH_DIR", str(workbench_path)),
	):
		package_dir = TESTDIR / "testpackage"
		Path(package_dir / "CLIENT_DATA").mkdir(parents=True, exist_ok=True)
		Path(package_dir / "CLIENT_DATA" / "test.file").write_bytes(b"opsi")
		Path(package_dir / "OPSI").mkdir(exist_ok=True)
		shutil.copy(CONTROLFILE, Path(package_dir / "OPSI"))
		shutil.copytree(package_dir, Path(workbench_path / "testpackage"))
		backend.workbench_buildPackage("testpackage")

		assert (workbench_path / "testpackage" / "localboot_new_42.0-1337.opsi").exists()


def test_workbench_buildPackage_Invalidpackagefile(
	backend: UnprotectedBackend,  # noqa: F811
) -> None:
	with pytest.raises(ValueError):
		backend.workbench_buildPackage("/var/lib/opsi/workbench/test/../../../etc/opsi/")


def test_workbench_installPackage(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
) -> None:
	workbench_path = tmp_path / "workbench"
	depot_path = tmp_path / "depot"
	with (
		patch("opsiconfd.backend.rpc.depot.WORKBENCH_DIR", str(workbench_path)),
		patch("opsiconfd.backend.rpc.depot.DEPOT_DIR", str(depot_path)),
	):
		package_dir = TESTDIR / "testpackage"
		Path(package_dir / "CLIENT_DATA").mkdir(parents=True, exist_ok=True)
		Path(package_dir / "CLIENT_DATA" / "test.file").write_bytes(b"opsi")
		Path(package_dir / "OPSI").mkdir(exist_ok=True)
		shutil.copy(CONTROLFILE, Path(package_dir / "OPSI"))
		shutil.copytree(package_dir, Path(workbench_path / "testpackage"))
		backend.workbench_buildPackage("testpackage")

		assert (workbench_path / "testpackage" / "localboot_new_42.0-1337.opsi").exists()

		backend.workbench_installPackage("testpackage")
		assert (depot_path / "localboot_new").exists()
		manifest = depot_path / "localboot_new" / "localboot_new.files"
		expected = "f 'test.file' 4 e106e9f86412d7e32841e5ac307df443"
		assert manifest.read_text(encoding="utf-8").splitlines() == [expected]

		manifest.unlink()
		backend.depot_createPackageContentFile("localboot_new")
		assert manifest.read_text(encoding="utf-8").splitlines() == [expected]


def test_depot_installPackage_boot_dir(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
) -> None:
	workbench_path = tmp_path / "workbench"
	depot_path = tmp_path / "depot"
	boot_path = tmp_path / "boot"
	depot_path.mkdir()
	package_dir = workbench_path / "netboot_boot"
	(package_dir / "OPSI").mkdir(parents=True)
	(package_dir / "CLIENT_DATA").mkdir()
	(package_dir / "CLIENT_DATA" / "test.file").write_bytes(b"opsi")
	control = CONTROLFILE.read_text(encoding="utf-8").replace("type: localboot", "type: netboot").replace("localboot_new", "netboot_boot")
	(package_dir / "OPSI" / "control").write_text(control, encoding="utf-8")

	def build_and_install(kernel: bytes | None, client_data: bool = True, include_extra_boot_file: bool = False) -> None:
		"""Build and install the next package version, optionally with an extra Boot file."""
		if not client_data:
			shutil.rmtree(package_dir / "CLIENT_DATA", ignore_errors=True)
		shutil.rmtree(package_dir / "BOOT", ignore_errors=True)
		if kernel is not None:
			(package_dir / "BOOT").mkdir()
			(package_dir / "BOOT" / "kernel.x64").write_bytes(kernel)
			if include_extra_boot_file:
				(package_dir / "BOOT" / "stale.file").write_bytes(b"stale")
		backend.workbench_installPackage("netboot_boot")

	def assert_boot_manifest(*filenames: str) -> None:
		"""Check that the manifest accounts for exactly the expected files and bytes."""
		product_boot_dir = boot_path / "netboot_boot"
		entries = parse_package_content_file(product_boot_dir / "netboot_boot.files", hash_algorithm=FileHashAlgorithm.BLAKE3)
		assert [entry.filename for entry in entries] == list(filenames)
		for entry in entries:
			path = product_boot_dir / entry.filename
			assert entry.size == path.stat().st_size
			assert entry.blake3sum == hash_file(path, algorithm=FileHashAlgorithm.BLAKE3)

	with (
		patch("opsiconfd.backend.rpc.depot.WORKBENCH_DIR", str(workbench_path)),
		patch("opsiconfd.backend.rpc.depot.DEPOT_DIR", str(depot_path)),
		patch("opsiconfd.backend.rpc.depot.PRODUCT_BOOT_DIR", str(boot_path)),
	):
		build_and_install(b"kernel-1", include_extra_boot_file=True)
		assert (boot_path / "netboot_boot" / "kernel.x64").read_bytes() == b"kernel-1"
		assert_boot_manifest("kernel.x64", "stale.file")
		assert not (depot_path / "netboot_boot" / "kernel.x64").exists()
		assert not (depot_path / "netboot_boot" / "BOOT").exists()

		build_and_install(b"kernel-2")
		assert (boot_path / "netboot_boot" / "kernel.x64").read_bytes() == b"kernel-2"
		assert_boot_manifest("kernel.x64")
		assert not (boot_path / "netboot_boot" / "stale.file").exists()
		assert sorted(p.name for p in boot_path.iterdir()) == ["netboot_boot"]

		build_and_install(None)
		assert (depot_path / "netboot_boot" / "test.file").exists()
		assert not (boot_path / "netboot_boot").exists()

		build_and_install(b"kernel-3")
		assert (boot_path / "netboot_boot" / "kernel.x64").read_bytes() == b"kernel-3"

		# Package with BOOT only
		build_and_install(b"kernel-4", client_data=False)
		assert (boot_path / "netboot_boot" / "kernel.x64").read_bytes() == b"kernel-4"
		assert_boot_manifest("kernel.x64")
		assert (depot_path / "netboot_boot").is_dir()
		assert not any((depot_path / "netboot_boot").iterdir())

		backend.depot_uninstallPackage("netboot_boot")
		assert not (depot_path / "netboot_boot").exists()
		assert not (boot_path / "netboot_boot").exists()


@pytest.mark.parametrize("has_previous", [False, True], ids=["first-install", "update"])
@pytest.mark.parametrize(
	("entry_name", "link_target", "reason"),
	[
		("kernel.x64", None, "Boot hash failed"),
		("bad-link", "/kernel.x64", "absolute"),
		("bad-link", "../kernel.x64", "leaves"),
		("bad-link", "missing", "Broken"),
		("bad-link", "bad-link", "Cyclic"),
		("bad-link", "dir", "directory"),
		("netboot_boot.files", "/kernel.x64", "reserved manifest path"),
	],
)
def test_depot_installPackage_rejects_incomplete_boot_manifest(
	backend: UnprotectedBackend,  # noqa: F811
	package_dir: Path,
	tmp_path: Path,
	monkeypatch: pytest.MonkeyPatch,
	has_previous: bool,
	entry_name: str,
	link_target: str | None,
	reason: str,
) -> None:
	"""Do not publish a Boot version when hashing or symlink validation fails."""
	product_boot_dir = tmp_path / "boot" / "netboot_boot"
	previous_manifest = None
	if has_previous:
		write_netboot_source(package_dir, b"old")
		backend.workbench_installPackage(package_dir.name)
		previous_manifest = (product_boot_dir / "netboot_boot.files").read_bytes()

	write_netboot_source(package_dir, b"new")
	package_file = backend.workbench_buildPackage(package_dir.name)
	if link_target is None:
		monkeypatch.setattr("opsi.opsi.package._associated_files.hash_file", Mock(side_effect=OSError(reason)))
	else:
		extract = OpsiPackage.extract_package_archives

		def extract_with_link(package: OpsiPackage, source: Path, destination: Path, **kwargs: Any) -> None:
			"""Inject a link at the extraction boundary; the builder cannot package every invalid target."""
			extract(package, source, destination, **kwargs)
			(destination / "BOOT" / "dir").mkdir()
			assert link_target is not None
			(destination / "BOOT" / entry_name).symlink_to(link_target)

		monkeypatch.setattr(OpsiPackage, "extract_package_archives", extract_with_link)

	with pytest.raises(BackendError, match=rf"{entry_name}.*{reason}"):
		backend.depot_installPackage(package_file)

	if has_previous:
		assert sorted(path.name for path in product_boot_dir.iterdir()) == ["kernel.x64", "netboot_boot.files"]
		assert (product_boot_dir / "kernel.x64").read_bytes() == b"old"
		assert (product_boot_dir / "netboot_boot.files").read_bytes() == previous_manifest
	else:
		assert not product_boot_dir.exists()


def test_depot_installPackage_icon(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
) -> None:
	workbench_path = tmp_path / "workbench"
	depot_path = tmp_path / "depot"
	depot_path.mkdir()
	package_dir = workbench_path / "icon_package"
	(package_dir / "OPSI").mkdir(parents=True)
	(package_dir / "CLIENT_DATA").mkdir()
	(package_dir / "CLIENT_DATA" / "test.file").write_bytes(b"opsi")
	shutil.copy(CONTROLFILE, package_dir / "OPSI")
	icon_file = package_dir / "OPSI" / "icon.png"

	def install(icon: bytes | None) -> None:
		icon_file.unlink(missing_ok=True)
		if icon is not None:
			icon_file.write_bytes(icon)
		backend.workbench_installPackage("icon_package")

	def get_icons(product_id: str = "localboot_new") -> list[ProductIcon]:
		return backend.productIcon_getObjects(productId=product_id)

	png1 = make_png(256, shade=1)
	png2 = make_png(128, shade=2)

	with (
		patch("opsiconfd.backend.rpc.depot.WORKBENCH_DIR", str(workbench_path)),
		patch("opsiconfd.backend.rpc.depot.DEPOT_DIR", str(depot_path)),
	):
		install(png1)
		icons = get_icons()
		assert [icon.getIdent() for icon in icons] == ["localboot_new;42.0;1337;default;image/png"]
		assert icons[0].getRawData() == png1

		# An unchanged icon is not written again
		with patch.object(backend, "productIcon_createObjects", wraps=backend.productIcon_createObjects) as create_icons:
			install(png1)
		create_icons.assert_not_called()
		assert [icon.getRawData() for icon in get_icons()] == [png1]

		install(png2)
		assert [icon.getRawData() for icon in get_icons()] == [png2]

		# Icons that are not part of the package are removed
		install(None)
		assert get_icons() == []
		assert (depot_path / "localboot_new" / "test.file").exists()

		# Packages built by tools without icon support can contain invalid icons, the installation must not fail
		with patch("opsi.opsi.package._package.get_png_info"):
			install(b"no png")
		assert get_icons() == []
		assert (depot_path / "localboot_new" / "test.file").exists()

		# The config server does not support product icons
		with patch.object(backend, "get_method_interface", return_value=None):
			install(png1)
		assert get_icons() == []

		# Icons follow a forced product id
		install(png1)
		package_file = workbench_path / "icon_package" / "localboot_new_42.0-1337.opsi"
		backend.depot_installPackage(str(package_file), forceProductId="icon_renamed")
		assert [icon.getIdent() for icon in get_icons("icon_renamed")] == ["icon_renamed;42.0;1337;default;image/png"]
		assert len(get_icons()) == 1


@pytest.mark.parametrize("failing_script", ["preinst", "postinst"])
def test_depot_installPackage_restores_previous_version_on_script_failure(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
	package_dir: Path,
	failing_script: str,
) -> None:
	depot_path = tmp_path / "depot"
	write_package_source(package_dir, "42.0", b"old")
	backend.workbench_installPackage(package_dir.name)
	write_package_source(package_dir, "43.0", b"new", property_default="b", failing_script=failing_script)

	with pytest.raises(BackendError, match=failing_script):
		backend.workbench_installPackage(package_dir.name)

	product_on_depots = backend.productOnDepot_getObjects(productId="localboot_new")
	assert [(pod.productVersion, pod.locked) for pod in product_on_depots] == [("42.0", False)]
	assert [product.productVersion for product in backend.product_getObjects(id="localboot_new")] == ["42.0"]
	property_states = backend.productPropertyState_getObjects(productId="localboot_new", propertyId="propname")
	assert [property_state.values for property_state in property_states] == [["a"]]
	assert (depot_path / "localboot_new" / "test.file").read_bytes() == b"old"
	assert [path.name for path in depot_path.iterdir()] == ["localboot_new"]


@pytest.mark.parametrize("failing_script", ["preinst", "postinst"])
def test_depot_installPackage_removes_product_on_failed_first_install(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
	package_dir: Path,
	failing_script: str,
) -> None:
	write_package_source(package_dir, "42.0", b"new", failing_script=failing_script)

	with pytest.raises(BackendError, match=failing_script):
		backend.workbench_installPackage(package_dir.name)

	assert backend.productOnDepot_getObjects(productId="localboot_new") == []
	assert backend.product_getObjects(id="localboot_new") == []
	assert backend.productPropertyState_getObjects(productId="localboot_new") == []
	assert list((tmp_path / "depot").iterdir()) == []


def test_depot_installPackage_rejects_unsigned_package_in_enforce_mode(
	backend: UnprotectedBackend,  # noqa: F811
	tmp_path: Path,
	package_dir: Path,
) -> None:
	trust_file = tmp_path / "trust.toml"
	trust_file.write_text('mode = "enforce"\n', encoding="utf-8")
	write_package_source(package_dir, "42.0", b"new")

	with (
		patch("opsiconfd.backend.rpc.depot.SIGNING_TRUST_SHIPPED_FILE", tmp_path / "missing.toml"),
		patch("opsiconfd.backend.rpc.depot.SIGNING_TRUST_LOCAL_FILE", trust_file),
		pytest.raises(BackendError, match="Package signature verification failed"),
	):
		backend.workbench_installPackage(package_dir.name)

	assert backend.productOnDepot_getObjects(productId="localboot_new") == []
	assert list((tmp_path / "depot").iterdir()) == []


def test_depot_installPackage_keeps_product_locked_if_files_are_not_restored(
	backend: UnprotectedBackend,  # noqa: F811
	package_dir: Path,
) -> None:
	write_package_source(package_dir, "42.0", b"old")
	backend.workbench_installPackage(package_dir.name)
	write_package_source(package_dir, "43.0", b"new", failing_script="postinst")
	replacements = []

	def fail_on_restore(new_dir: Path, target: Path, old_dir: Path) -> None:
		"""Replace the directory on the first call, fail on the following restore."""
		replacements.append(target)
		if len(replacements) > 1:
			raise OSError("Restore failed")
		replace_directory(new_dir, target, old_dir)

	with (
		patch("opsiconfd.backend.rpc.depot.replace_directory", side_effect=fail_on_restore),
		pytest.raises(BackendError, match="postinst"),
	):
		backend.workbench_installPackage(package_dir.name)

	product_on_depots = backend.productOnDepot_getObjects(productId="localboot_new")
	assert [(pod.productVersion, pod.locked) for pod in product_on_depots] == [("43.0", True)]


def create_clients_with_cache_requests(backend: UnprotectedBackend, product_id: str) -> dict[str, str]:  # noqa: F811
	"""Create clients of this depot and of another depot, return their ids by purpose."""
	other_depot = OpsiDepotserver(id="other-depot.opsi.test")
	backend.host_createObjects([other_depot])
	client_ids = {
		"requested": "cache-requested.opsi.test",
		"not_requested": "cache-not-requested.opsi.test",
		"no_cache_attributes": "cache-no-attributes.opsi.test",
		"other_depot": "cache-other-depot.opsi.test",
	}
	backend.host_createObjects([OpsiClient(id=client_id) for client_id in client_ids.values()])
	for client_id in client_ids.values():
		depot_id = other_depot.id if client_id == client_ids["other_depot"] else get_depotserver_id()
		backend.configState_create(configId="clientconfig.depot.id", objectId=client_id, values=[depot_id])

	def product_on_client(client_id: str, **attributes: Any) -> ProductOnClient:
		return ProductOnClient(productId=product_id, productType="LocalbootProduct", clientId=client_id, **attributes)

	backend.productOnClient_createObjects(
		[
			product_on_client(
				client_ids["requested"], actionProgress="keep", cacheRequest="cache", cacheStatus="cached", cacheVersion="42.0-1337"
			),
			product_on_client(client_ids["not_requested"], cacheRequest="none", cacheStatus="cached", cacheVersion="42.0-1337"),
			product_on_client(client_ids["no_cache_attributes"], actionProgress="keep"),
			product_on_client(client_ids["other_depot"], cacheRequest="cache", cacheStatus="caching", cacheVersion="42.0-1337"),
		]
	)
	return client_ids


def get_cache_state(backend: UnprotectedBackend, client_id: str) -> tuple[str | None, str | None, str | None]:  # noqa: F811
	poc = backend.productOnClient_getObjects(clientId=client_id)[0]
	return (poc.cacheRequest, poc.cacheStatus, poc.actionProgress)


def test_depot_uninstallPackage_resets_cache_requests(
	backend: UnprotectedBackend,  # noqa: F811
	package_dir: Path,
) -> None:
	write_package_source(package_dir, "42.0", b"data")
	backend.workbench_installPackage(package_dir.name)
	client_ids = create_clients_with_cache_requests(backend, "localboot_new")
	# A pending request does not prevent the removal, also if the package must not be removed while it is in use
	backend.config_createObjects([BoolConfig(id="allow_to_remove_package_in_use", defaultValues=[False])])

	backend.depot_uninstallPackage("localboot_new")

	assert backend.productOnDepot_getObjects(productId="localboot_new") == []
	# Only the request is reset, the client resets the status
	assert get_cache_state(backend, client_ids["requested"]) == ("none", "cached", "keep")
	assert get_cache_state(backend, client_ids["not_requested"]) == ("none", "cached", None)
	assert get_cache_state(backend, client_ids["no_cache_attributes"]) == (None, None, "keep")
	assert get_cache_state(backend, client_ids["other_depot"]) == ("cache", "caching", None)


def test_depot_uninstallPackage_keeps_cache_requests_if_removal_fails(
	backend: UnprotectedBackend,  # noqa: F811
	package_dir: Path,
) -> None:
	write_package_source(package_dir, "42.0", b"data")
	backend.workbench_installPackage(package_dir.name)
	client_ids = create_clients_with_cache_requests(backend, "localboot_new")
	product_on_depot = backend.productOnDepot_getObjects(productId="localboot_new")[0]
	product_on_depot.setLocked(True)
	backend.productOnDepot_updateObject(product_on_depot)

	with pytest.raises(BackendError, match="locked"):
		backend.depot_uninstallPackage("localboot_new")

	assert backend.productOnDepot_getObjects(productId="localboot_new")
	assert get_cache_state(backend, client_ids["requested"]) == ("cache", "cached", "keep")


def test_depot_uninstallPackage_ignores_failure_to_reset_cache_requests(
	backend: UnprotectedBackend,  # noqa: F811
	package_dir: Path,
) -> None:
	write_package_source(package_dir, "42.0", b"data")
	backend.workbench_installPackage(package_dir.name)
	client_ids = create_clients_with_cache_requests(backend, "localboot_new")

	with patch.object(backend, "productOnClient_updateObjects", side_effect=RuntimeError("update failed")):
		backend.depot_uninstallPackage("localboot_new")

	# The package has been removed, the requests are left for the administrator
	assert backend.productOnDepot_getObjects(productId="localboot_new") == []
	assert get_cache_state(backend, client_ids["requested"]) == ("cache", "cached", "keep")
