# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test opsiconfd.backend.rpc.depot - package signature verification

stage_and_verify_package_signature is a free function and needs no backend or database.
"""

import io
import stat
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from opsi.exception import BackendIOError

from opsiconfd.backend.rpc import depot as depot_module
from opsiconfd.backend.rpc.depot import stage_and_verify_package_signature


def test_stage_and_verify_package_signature_copies_with_restricted_perms(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	original = tmp_path / "original.opsi"
	original.write_bytes(b"not a real package, content does not matter for this test")

	monkeypatch.setattr(depot_module, "load_trust_store", lambda *a, **k: SimpleNamespace(mode="warn"))
	monkeypatch.setattr(depot_module, "verify_package_archive", lambda *a, **k: SimpleNamespace(valid=True, reason="", signed_by=None))

	staged = Path(stage_and_verify_package_signature(str(original), tmp_path))

	assert staged != original
	assert staged.read_bytes() == original.read_bytes()
	assert stat.S_IMODE(staged.stat().st_mode) == 0o600
	assert original.exists()  # original must be left untouched


def test_stage_and_verify_package_signature_creates_missing_temp_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	original = tmp_path / "original.opsi"
	original.write_bytes(b"content")
	missing_dir = tmp_path / "not-created-yet" / "nested"

	monkeypatch.setattr(depot_module, "load_trust_store", lambda *a, **k: SimpleNamespace(mode="warn"))
	monkeypatch.setattr(depot_module, "verify_package_archive", lambda *a, **k: SimpleNamespace(valid=True, reason="", signed_by=None))

	staged = stage_and_verify_package_signature(str(original), missing_dir)

	assert Path(staged).read_bytes() == b"content"


def test_stage_and_verify_package_signature_raises_in_enforce_mode_on_invalid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	original = tmp_path / "original.opsi"
	original.write_bytes(b"tampered content")

	monkeypatch.setattr(depot_module, "load_trust_store", lambda *a, **k: SimpleNamespace(mode="enforce"))
	monkeypatch.setattr(
		depot_module,
		"verify_package_archive",
		lambda *a, **k: SimpleNamespace(valid=False, reason="Hash mismatch for 'OPSI.tar.zstd'", signed_by=None),
	)

	with pytest.raises(BackendIOError, match="Hash mismatch"):
		stage_and_verify_package_signature(str(original), tmp_path)


def test_stage_and_verify_package_signature_warns_but_does_not_raise_in_warn_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	original = tmp_path / "original.opsi"
	original.write_bytes(b"tampered content")

	monkeypatch.setattr(depot_module, "load_trust_store", lambda *a, **k: SimpleNamespace(mode="warn"))
	monkeypatch.setattr(
		depot_module,
		"verify_package_archive",
		lambda *a, **k: SimpleNamespace(valid=False, reason="signature invalid", signed_by=None),
	)

	staged = stage_and_verify_package_signature(str(original), tmp_path)

	assert Path(staged).exists()


def _unsigned_package(path: Path) -> Path:
	"""An outer tar archive without OPSI_SIGNATURE.json."""
	with tarfile.open(path, "w") as tar:
		info = tarfile.TarInfo(name="OPSI.tar.zstd")
		info.size = 4
		tar.addfile(info, io.BytesIO(b"data"))
	return path


@pytest.fixture
def trust_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
	"""The trust.toml of the administrator. The shipped trust.toml does not exist."""
	local = tmp_path / "local-trust.toml"
	monkeypatch.setattr(depot_module, "SIGNING_TRUST_SHIPPED_FILE", tmp_path / "missing.toml")
	monkeypatch.setattr(depot_module, "SIGNING_TRUST_LOCAL_FILE", local)
	return local


def test_stage_and_verify_package_signature_rejects_unsigned_package_in_enforce_mode(tmp_path: Path, trust_files: Path) -> None:
	trust_files.write_text('mode = "enforce"\n', encoding="utf-8")
	package = _unsigned_package(tmp_path / "unsigned.opsi")

	with pytest.raises(BackendIOError, match="OPSI_SIGNATURE.json is missing"):
		stage_and_verify_package_signature(str(package), tmp_path)


@pytest.mark.parametrize("mode", ["warn", "off", None])
def test_stage_and_verify_package_signature_accepts_unsigned_package_if_the_mode_is_not_enforce(
	tmp_path: Path, trust_files: Path, mode: str | None
) -> None:
	if mode:
		trust_files.write_text(f'mode = "{mode}"\n', encoding="utf-8")
	package = _unsigned_package(tmp_path / "unsigned.opsi")

	staged = Path(stage_and_verify_package_signature(str(package), tmp_path))

	assert staged.read_bytes() == package.read_bytes()
