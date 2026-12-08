from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from opsi.crypt.signing import load_trust_store

SHIPPED_TRUST_FILE = Path(__file__).parent.parent / "opsiconfd_data" / "usr" / "share" / "signing-trust" / "trust.toml"


def test_shipped_trust_store_contains_the_uib_signing_root() -> None:
	trust_store = load_trust_store(SHIPPED_TRUST_FILE, None)
	assert len(trust_store.trusted_roots) == 1
	root = trust_store.trusted_roots[0]
	assert root.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value == "uib OPSI Signing Root CA"
	assert root.subject == root.issuer
	basic_constraints = root.extensions.get_extension_for_class(x509.BasicConstraints).value
	assert basic_constraints.ca
	assert basic_constraints.path_length == 1
	assert root.fingerprint(hashes.SHA256()).hex() == "c87b70ef3ffb7fdd267565b7e50ddb7e54df89f017770f030004eb17e7d25469"
	assert not trust_store.revoked_fingerprints


LOCAL_TRUST_TEMPLATE = Path(__file__).parent.parent / "opsiconfd_data" / "etc" / "signing-trust" / "trust.toml"


def test_local_trust_template_keeps_the_defaults() -> None:
	trust_store = load_trust_store(SHIPPED_TRUST_FILE, LOCAL_TRUST_TEMPLATE)
	assert trust_store.mode == "warn"
	assert not trust_store.required_methods
	assert not trust_store.revoked_fingerprints
	assert len(trust_store.trusted_roots) == 1


def test_local_trust_template_settings_can_be_activated(tmp_path: Path) -> None:
	prefixes = ("#mode =", "#uib_anchor =", "#required_methods =")
	lines = [line[1:] if line.startswith(prefixes) else line for line in LOCAL_TRUST_TEMPLATE.read_text().splitlines()]
	local_file = tmp_path / "trust.toml"
	local_file.write_text("\n".join(lines))
	trust_store = load_trust_store(SHIPPED_TRUST_FILE, local_file)
	assert trust_store.mode == "warn"
	assert trust_store.required_methods == ["ML-DSA-87"]
	assert len(trust_store.trusted_roots) == 1
