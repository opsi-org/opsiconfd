# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test opsiconfd.backend.rpc.depot - OTW16 package-signing additions

These exercise only the two new, DB-free pieces this feature added to depot.py:
depot_requestPackageSigningCertificate and stage_and_verify_package_signature. Neither
needs a real backend/MySQL (unlike the rest of this module's tests), by design - the
method body never touches `self`, and the staging helper is a free function.
"""

import stat
from collections.abc import Generator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.x509.oid import NameOID
from opsi.crypt.ssl import EKU_OPSI_PACKAGE, create_ca, create_server_cert_signing_request, generate_ec_keypair
from opsi.exception import BackendBadValueError, BackendIOError, BackendPermissionDeniedError

from opsiconfd import contextvar_client_session
from opsiconfd.backend.rpc import depot as depot_module
from opsiconfd.backend.rpc.depot import RPCDepotserverMixin, stage_and_verify_package_signature


class _DummyDepotBackend(RPCDepotserverMixin):
	"""Minimal concrete subclass - depot_requestPackageSigningCertificate never touches self
	beyond the generic @rpc_method ACL check, which this stubs out (same pattern as
	tests/backend/rpc/test.py's test_rpc_method_decorator). It intentionally doesn't implement
	the full ~400-method BackendProtocol, which the signing method never needs - every
	instantiation below is annotated accordingly."""

	def _get_ace(self, method: str) -> list[Any]:
		return []


@pytest.fixture
def admin_session() -> Generator[SimpleNamespace]:
	session = SimpleNamespace(is_admin=True, username="tester")
	token = contextvar_client_session.set(session)  # ty: ignore[invalid-argument-type]
	yield session
	contextvar_client_session.reset(token)


def test_request_signing_certificate_requires_admin_session() -> None:
	token = contextvar_client_session.set(SimpleNamespace(is_admin=False, username="tester"))  # ty: ignore[invalid-argument-type]
	try:
		with pytest.raises(BackendPermissionDeniedError):
			_DummyDepotBackend().depot_requestPackageSigningCertificate("irrelevant")  # ty: ignore[invalid-argument-type]
	finally:
		contextvar_client_session.reset(token)


def test_request_signing_certificate_rejects_non_ec_csr(admin_session: SimpleNamespace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
	csr = (
		x509.CertificateSigningRequestBuilder()
		.subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsa-csr")]))
		.sign(rsa_key, hashes.SHA256())
	)
	csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")

	monkeypatch.setattr(depot_module, "SIGNING_CA_DIR", tmp_path)

	with pytest.raises(BackendBadValueError, match="ECDSA with curve P-256"):
		_DummyDepotBackend().depot_requestPackageSigningCertificate(csr_pem)  # ty: ignore[invalid-argument-type]


def test_request_signing_certificate_issues_cert_from_valid_ec_csr(
	admin_session: SimpleNamespace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
	intermediate_key = generate_ec_keypair()
	intermediate_cert, _ = create_ca(subject={"CN": "test Signing Intermediate CA"}, valid_days=10, key=intermediate_key)
	tmp_path.joinpath("intermediate-cert.pem").write_bytes(intermediate_cert.public_bytes(serialization.Encoding.PEM))
	monkeypatch.setattr(depot_module, "SIGNING_CA_DIR", tmp_path)

	caller_key = generate_ec_keypair()
	csr, _ = create_server_cert_signing_request(subject={"CN": "functest-signer"}, key=caller_key, ip_addresses=set(), hostnames=set())
	csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")

	fake_run = MagicMock(return_value=SimpleNamespace(stdout=intermediate_key.private_bytes(
		encoding=serialization.Encoding.PEM,
		format=serialization.PrivateFormat.PKCS8,
		encryption_algorithm=serialization.NoEncryption(),
	)))
	monkeypatch.setattr(depot_module.subprocess, "run", fake_run)

	chain_pem = _DummyDepotBackend().depot_requestPackageSigningCertificate(csr_pem)  # ty: ignore[invalid-argument-type]

	certs = x509.load_pem_x509_certificates(chain_pem.encode("ascii"))
	assert len(certs) == 2
	issued_cert, returned_intermediate = certs
	assert returned_intermediate == intermediate_cert
	issued_public_key = issued_cert.public_key()
	assert isinstance(issued_public_key, EllipticCurvePublicKey)
	assert issued_public_key.public_numbers() == caller_key.public_key().public_numbers()
	eku = issued_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
	assert EKU_OPSI_PACKAGE in eku
	fake_run.assert_called_once()


def test_stage_and_verify_package_signature_copies_with_restricted_perms(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	original = tmp_path / "original.opsi"
	original.write_bytes(b"not a real package, content does not matter for this test")

	monkeypatch.setattr(depot_module.package_signing, "load_trust_store", lambda *a, **k: SimpleNamespace(mode="warn"))
	monkeypatch.setattr(
		depot_module.package_signing, "verify_package_archive", lambda *a, **k: SimpleNamespace(valid=True, reason="", signed_by=None)
	)

	staged = Path(stage_and_verify_package_signature(str(original), tmp_path))

	assert staged != original
	assert staged.read_bytes() == original.read_bytes()
	assert stat.S_IMODE(staged.stat().st_mode) == 0o600
	assert original.exists()  # original must be left untouched


def test_stage_and_verify_package_signature_creates_missing_temp_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	original = tmp_path / "original.opsi"
	original.write_bytes(b"content")
	missing_dir = tmp_path / "not-created-yet" / "nested"

	monkeypatch.setattr(depot_module.package_signing, "load_trust_store", lambda *a, **k: SimpleNamespace(mode="warn"))
	monkeypatch.setattr(
		depot_module.package_signing, "verify_package_archive", lambda *a, **k: SimpleNamespace(valid=True, reason="", signed_by=None)
	)

	staged = stage_and_verify_package_signature(str(original), missing_dir)

	assert Path(staged).read_bytes() == b"content"


def test_stage_and_verify_package_signature_raises_in_enforce_mode_on_invalid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	original = tmp_path / "original.opsi"
	original.write_bytes(b"tampered content")

	monkeypatch.setattr(depot_module.package_signing, "load_trust_store", lambda *a, **k: SimpleNamespace(mode="enforce"))
	monkeypatch.setattr(
		depot_module.package_signing,
		"verify_package_archive",
		lambda *a, **k: SimpleNamespace(valid=False, reason="Hash mismatch for 'OPSI.tar.zstd'", signed_by=None),
	)

	with pytest.raises(BackendIOError, match="Hash mismatch"):
		stage_and_verify_package_signature(str(original), tmp_path)


def test_stage_and_verify_package_signature_warns_but_does_not_raise_in_warn_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	original = tmp_path / "original.opsi"
	original.write_bytes(b"tampered content")

	monkeypatch.setattr(depot_module.package_signing, "load_trust_store", lambda *a, **k: SimpleNamespace(mode="warn"))
	monkeypatch.setattr(
		depot_module.package_signing,
		"verify_package_archive",
		lambda *a, **k: SimpleNamespace(valid=False, reason="signature invalid", signed_by=None),
	)

	staged = stage_and_verify_package_signature(str(original), tmp_path)

	assert Path(staged).exists()


def test_stage_and_verify_package_signature_skips_when_package_signing_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	original = tmp_path / "original.opsi"
	original.write_bytes(b"any content")
	monkeypatch.setattr(depot_module, "package_signing", None)

	staged = stage_and_verify_package_signature(str(original), tmp_path)

	assert Path(staged).read_bytes() == original.read_bytes()
