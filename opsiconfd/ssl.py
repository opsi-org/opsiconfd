# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.ssl
"""

from __future__ import annotations

import datetime
import os
import shutil
import threading
import time
from contextlib import nullcontext
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path
from socket import gethostbyaddr
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509 import verification
from opsi.crypt.ssl import (
	as_pem,
	create_ca,
	create_server_cert,
	create_server_cert_signing_request,
	is_self_signed,
	read_certs_from_file,
	read_key_from_file,
	write_certs_to_file,
	x509_name_to_dict,
)
from opsi.opsi.service.server import DirPermission, FilePermission, PermissionRegistry, set_rights
from opsi.system.certificate_store import install_ca, load_ca
from requests.exceptions import ConnectionError as RequestsConnectionError

from opsiconfd.backend import get_unprotected_backend
from opsiconfd.check.cache import check_cache_clear
from opsiconfd.config import (
	CA_KEY_DEFAULT_PASSPHRASE,
	FQDN,
	SERVER_KEY_DEFAULT_PASSPHRASE,
	config,
	get_depotserver_id,
	get_server_role,
	opsi_config,
)
from opsiconfd.letsencrypt import perform_certificate_signing_request
from opsiconfd.logging import logger
from opsiconfd.utils import get_ip_interfaces
from opsiconfd.utils.modules import module_available

if TYPE_CHECKING:
	from opsi.opsi.service.client import ServiceClient

	from opsiconfd.backend.rpc.main import Backend


def get_ips(public_only: bool = False) -> set[str]:
	"""
	Get all IP addresses of the host.
	If public_only is True, only public IP addresses are returned.
	"""
	ips = {ip_address("127.0.0.1"), ip_address("::1")}

	for iface in get_ip_interfaces():
		if iface.ip.is_link_local:
			continue
		ips.add(iface.ip)

	for san in config.ssl_server_cert_sans:
		try:
			ips.add(ip_address(san))
		except ValueError:
			pass

	return {ip.compressed for ip in ips if not public_only or not ip.is_private}


def get_server_cn() -> str:
	"""
	Get the common name for the server certificate.
	"""
	return opsi_config.get("host", "id")


def get_hostnames() -> set[str]:
	"""
	Get all hostnames of the host.
	"""
	names = {"localhost", FQDN, get_server_cn()}
	for addr in get_ips():
		try:
			(hostname, aliases, _addr) = gethostbyaddr(addr)
			names.add(hostname)
			for alias in aliases:
				names.add(alias)
		except OSError as err:
			logger.info("No hostname for %s: %s", addr, err)
	for san in config.ssl_server_cert_sans:
		try:
			ip_address(san)
		except ValueError:
			names.add(san)
	return names


def get_domain() -> str:
	"""
	Get the DNS domain of the host.
	"""
	return ".".join(FQDN.split(".")[1:])


def hostname_permitted_by_ca(hostname: str) -> bool:
	"""
	Check if a hostname is permitted by the CA name constraints (`ssl-ca-permitted-domains`).

	If `ssl-ca-permitted-domains` is not set, all hostnames are permitted.
	A domain constraint matches the domain itself and all of its subdomains.

	Args:
		hostname: The hostname to check.

	Returns:
		`True` if the hostname is permitted, `False` otherwise.
	"""
	if not config.ssl_ca_permitted_domains:
		return True
	for domain in config.ssl_ca_permitted_domains:
		# The leading "." is stripped when creating the CA name constraints,
		# therefore a constraint matches the domain itself and all subdomains.
		domain = domain.lstrip(".")
		if hostname == domain or hostname.endswith(f".{domain}"):
			return True
	return False


def hostname_matches_cert_name(hostname: str, cert_name: str) -> bool:
	"""
	Check if a hostname matches a certificate name (CN or DNS SAN).

	A wildcard name (`*.example.org`) matches exactly one label (`host.example.org`).

	Args:
		hostname: The hostname to check.
		cert_name: The certificate name, optionally a wildcard name.

	Returns:
		`True` if the hostname matches the certificate name, `False` otherwise.
	"""
	hostname = hostname.lower()
	cert_name = cert_name.lower()
	if hostname == cert_name:
		return True
	if not cert_name.startswith("*."):
		return False
	label, _, domain = hostname.partition(".")
	return bool(label) and domain == cert_name[2:]


def setup_ssl_file_permissions() -> None:
	"""
	Set the permissions for the SSL files.
	"""
	admin_group = opsi_config.get("groups", "admingroup")
	permissions = (
		DirPermission("/etc/opsi/ssl", config.run_as_user, admin_group, 0o600, 0o750, recursive=False),
		FilePermission(config.ssl_ca_cert, config.run_as_user, admin_group, 0o644),
		FilePermission(config.ssl_ca_key, config.run_as_user, admin_group, 0o600),
		FilePermission(config.ssl_server_cert, config.run_as_user, admin_group, 0o640),
		FilePermission(config.ssl_server_key, config.run_as_user, admin_group, 0o640),
	)
	PermissionRegistry().register_permission(*permissions)
	for permission in permissions:
		set_rights(permission.path)


def get_not_before_and_not_after(
	cert: x509.Certificate,
) -> tuple[datetime.datetime, int, datetime.datetime, int]:
	"""
	Get the not before and not after dates of a certificate.
	Returns the dates as datetime and the number of days remaining until the dates occur.
	"""
	return (
		cert.not_valid_before_utc,
		(cert.not_valid_before_utc - datetime.datetime.now(tz=datetime.UTC)).days,
		cert.not_valid_after_utc,
		(cert.not_valid_after_utc - datetime.datetime.now(tz=datetime.UTC)).days,
	)


def get_cert_info(cert: x509.Certificate, renew_days: int | None = None) -> dict[str, Any]:
	"""
	Get information about a certificate.
	"""
	alt_names = [extension for extension in cert.extensions if extension.oid == x509.OID_SUBJECT_ALTERNATIVE_NAME]
	alt_names_str = (
		[str(a) for a in alt_names[0].value.get_values_for_type(x509.DNSName) + alt_names[0].value.get_values_for_type(x509.IPAddress)]
		if alt_names
		else []
	)

	dt_not_before, _not_before_days, dt_not_after, not_after_days = get_not_before_and_not_after(cert)

	return {
		"issuer": x509_name_to_dict(cert.issuer),
		"subject": x509_name_to_dict(cert.subject),
		"serial_number": ":".join((f"{cert.serial_number:x}").zfill(40)[i : i + 2] for i in range(0, 40, 2)).upper(),
		"fingerprint_sha1": ":".join(cert.fingerprint(hashes.SHA1()).hex()[i : i + 2] for i in range(0, 40, 2)).upper(),
		"fingerprint_sha256": ":".join(cert.fingerprint(hashes.SHA256()).hex()[i : i + 2] for i in range(0, 64, 2)).upper(),
		"not_before": dt_not_before,
		"not_after": dt_not_after,
		"expires_in_days": not_after_days,
		"renewal_in_days": None if renew_days is None else ((not_after_days or 0) - renew_days),
		"alt_names": alt_names_str,
	}


def get_ca_certs_info() -> list[dict[str, Any]]:
	"""
	Get information about all CA certificates.
	"""
	return [
		get_cert_info(
			cert,
			renew_days=config.ssl_ca_cert_renew_days
			if cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value == config.ssl_ca_subject_cn
			else None,
		)
		for cert in get_ca_certs()
	]


def get_opsi_ca_cert_info() -> dict[str, Any]:
	"""
	Get information about the OPSI CA certificate.
	"""
	return get_cert_info(load_opsi_ca_cert(), config.ssl_ca_cert_renew_days)


def get_server_cert_info() -> dict[str, Any]:
	"""
	Get information about the server certificate.
	"""
	return get_cert_info(load_local_server_cert(), config.ssl_server_cert_renew_days)


def _require_rsa_private_key(
	key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | None,
) -> rsa.RSAPrivateKey:
	if not isinstance(key, rsa.RSAPrivateKey):
		raise TypeError(f"Not a RSA private key, but {key.__class__.__name__ if key is not None else 'None'}")
	return key


def store_key(key_file: str | Path, passphrase: str, key: rsa.RSAPrivateKey) -> None:
	"""
	Save a private key to a file.
	"""
	if not isinstance(key_file, Path):
		key_file = Path(key_file)

	key_file.unlink(missing_ok=True)
	key_file.parent.mkdir(parents=True, exist_ok=True)
	key_file.write_text(as_pem(key, passphrase), encoding="utf-8")
	setup_ssl_file_permissions()


def store_cert(cert_file: str | Path, cert: x509.Certificate, keep_others: bool = False) -> None:
	"""
	Save a certificate to a file.
	If keep_others is True, existing certificates with different common names are kept.
	"""
	if not isinstance(cert_file, Path):
		cert_file = Path(cert_file)

	cert_file.parent.mkdir(parents=True, exist_ok=True)
	certs = []
	if cert_file.exists() and keep_others:
		certs = [
			c
			for c in load_certs(cert_file)
			if c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
			!= cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
		]
	certs.append(cert)
	write_certs_to_file(certs, cert_file)
	setup_ssl_file_permissions()
	_clear_ca_certs_cache()


def load_certs(cert_file: Path | str) -> list[x509.Certificate]:
	"""
	Load all certificates from a file.
	"""
	if not isinstance(cert_file, Path):
		cert_file = Path(cert_file)

	if not cert_file.exists():
		logger.warning("Certificate file '%s' not found", cert_file)
		return []

	return read_certs_from_file(cert_file)


def load_cert(cert_file: Path | str, subject_cn: str | None = None) -> x509.Certificate:
	"""
	Load a certificate from a file.
	If subject_cn is given, only the certificate with the matching common name is returned.
	If subject_cn is not given, the first certificate is returned.
	"""
	if not isinstance(cert_file, Path):
		cert_file = Path(cert_file)

	for cert in load_certs(cert_file):
		if not subject_cn or cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value == subject_cn:
			return cert

	raise RuntimeError(f"Failed to load {repr(subject_cn) if subject_cn else 'cert'} from '{cert_file}': Not found")


def store_opsi_ca_key(ca_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> None:
	"""
	Save the OPSI CA key to the configured file.
	"""
	store_key(config.ssl_ca_key, config.ssl_ca_key_passphrase, _require_rsa_private_key(ca_key))


def load_opsi_ca_key() -> rsa.RSAPrivateKey:
	"""
	Load the OPSI CA key from the configured file.
	"""
	try:
		return _require_rsa_private_key(read_key_from_file(config.ssl_ca_key, config.ssl_ca_key_passphrase))
	except RuntimeError:
		if config.ssl_ca_key_passphrase == CA_KEY_DEFAULT_PASSPHRASE:
			raise
		# Wrong passphrase, try to load with default passphrase
		key = _require_rsa_private_key(read_key_from_file(config.ssl_ca_key, CA_KEY_DEFAULT_PASSPHRASE))
		# Store with configured passphrase
		store_opsi_ca_key(key)
		return key


def store_opsi_ca_cert(ca_cert: x509.Certificate) -> None:
	"""
	Save the OPSI CA certificate to the configured file.
	"""
	store_cert(config.ssl_ca_cert, ca_cert, keep_others=True)


_check_certs_modified_lock = threading.Lock()
_opsi_ca_cert_modification_date = 0.0


def _clear_ca_certs_cache(lock: bool = True) -> None:
	"""
	Clear the cache for the CA certificates.
	"""
	with _check_certs_modified_lock if lock else nullcontext():
		global _opsi_ca_cert_modification_date
		_opsi_ca_cert_modification_date = 0.0
		_load_opsi_ca_cert.cache_clear()
		_get_opsi_ca_cert_as_pem.cache_clear()
		_get_ca_certs.cache_clear()
		_get_ca_certs_as_pem.cache_clear()
		check_cache_clear("ssl")


def _check_certs_modified() -> bool:
	"""
	Check if the stored CA certificates have been modified.
	"""
	global _opsi_ca_cert_modification_date

	with _check_certs_modified_lock:
		m_date = Path(config.ssl_ca_cert).stat().st_mtime if os.path.exists(config.ssl_ca_cert) else 0.0
		if m_date == _opsi_ca_cert_modification_date:
			return False

		_clear_ca_certs_cache(lock=False)

		_opsi_ca_cert_modification_date = m_date
		return True


@lru_cache
def _load_opsi_ca_cert() -> x509.Certificate:
	"""
	Load the OPSI CA certificate from the configured file (cached).
	"""
	return load_cert(config.ssl_ca_cert, subject_cn=config.ssl_ca_subject_cn)


def load_opsi_ca_cert() -> x509.Certificate:
	"""
	Load the OPSI CA certificate from the configured file.
	"""
	_check_certs_modified()
	return _load_opsi_ca_cert()


@lru_cache
def _get_opsi_ca_cert_as_pem() -> str:
	"""
	Get the OPSI CA certificate and return it in PEM format (cached).
	"""
	return as_pem(load_opsi_ca_cert())


def get_opsi_ca_cert_as_pem() -> str:
	"""
	Get the OPSI CA certificate and return it in PEM format.
	"""
	_check_certs_modified()
	return _get_opsi_ca_cert_as_pem()


@lru_cache
def _get_ca_certs() -> list[x509.Certificate]:
	"""
	Get all CA certificates (cached).
	"""
	return load_certs(config.ssl_ca_cert)


def get_ca_certs() -> list[x509.Certificate]:
	"""
	Get all CA certificates.
	"""
	_check_certs_modified()
	return _get_ca_certs()


@lru_cache
def _get_ca_certs_as_pem() -> str:
	"""
	Get all CA certificates and return them in PEM format (cached).
	"""
	return "\n".join(as_pem(cert) for cert in get_ca_certs()).replace("\n\n", "\n")


def get_ca_certs_as_pem() -> str:
	"""
	Get all CA certificates and return them in PEM format.
	"""
	_check_certs_modified()
	return _get_ca_certs_as_pem()


def store_local_server_key(srv_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> None:
	"""
	Save the server private key to the configured file.
	"""
	store_key(config.ssl_server_key, config.ssl_server_key_passphrase, _require_rsa_private_key(srv_key))


def load_local_server_key() -> rsa.RSAPrivateKey:
	"""
	Load the server private key from the configured file.
	"""
	error: Exception | None = None
	# Try to load key with configured passphrase, default passphrase and unencrypted
	passphrases = [("configured", config.ssl_server_key_passphrase), ("no", None)]
	if config.ssl_server_key_passphrase != SERVER_KEY_DEFAULT_PASSPHRASE:
		passphrases.insert(1, ("default", SERVER_KEY_DEFAULT_PASSPHRASE))
	for idx, (passphrase_type, passphrase) in enumerate(passphrases):
		try:
			key = _require_rsa_private_key(read_key_from_file(config.ssl_server_key, passphrase))
			if passphrase_type != "configured":
				# Store with configured passphrase
				store_local_server_key(key)
			return key
		except (RuntimeError, TypeError) as err:
			if not error:
				error = err
			next_passphrase_type = passphrases[idx + 1][0] if idx < len(passphrases) else None
			if next_passphrase_type:
				logger.warning(
					"Failed to load server key with %s passphrase (%s), retrying with %s passphrase",
					passphrase_type,
					str(err).rstrip("."),
					next_passphrase_type,
				)
	# Raise first error
	assert error
	raise error


def store_local_server_cert(server_cert: x509.Certificate) -> None:
	"""
	Save the server certificate to the configured file.
	"""
	store_cert(config.ssl_server_cert, server_cert)


def load_local_server_cert() -> x509.Certificate:
	"""
	Load the server certificate from the configured file.
	"""
	return load_cert(config.ssl_server_cert)


def create_local_server_cert(renew: bool = True) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
	"""
	Create or renew the server certificate.
	"""
	ca_key = load_opsi_ca_key()
	ca_cert = load_opsi_ca_cert()
	domain = get_domain()

	key = None
	if renew:
		logger.notice("Renewing server cert")
		key = load_local_server_key()

	server_cert, key = create_server_cert(
		subject={"CN": get_server_cn(), "OU": f"opsi@{domain}", "emailAddress": f"opsi@{domain}"},
		valid_days=config.ssl_server_cert_valid_days,
		ip_addresses=get_ips(),
		hostnames=get_hostnames(),
		ca_key=ca_key,
		ca_cert=ca_cert,
		key=key,
	)
	return server_cert, _require_rsa_private_key(key)


def create_letsencrypt_certificate() -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
	"""
	Create a server certificate with Let's Encrypt.
	"""
	server_cn = get_server_cn()
	contact_email = config.letsencrypt_contact_email or f"opsiconfd@{server_cn}"

	logger.notice("Requesting Let's Encrypt certificate for %r", server_cn)
	csr, key = create_server_cert_signing_request(
		subject={"CN": server_cn, "emailAddress": contact_email},
		ip_addresses=set(),
		hostnames=set(),
	)
	key = _require_rsa_private_key(key)
	certificates = perform_certificate_signing_request(csr, contact_email)
	server_cert: x509.Certificate | None = None
	new_ca_certs = []
	for cert in certificates:
		cert_cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
		if not isinstance(cert_cn, str):
			cert_cn = cert_cn.decode("utf-8")
		if cert_cn == server_cn:
			server_cert = cert
		else:
			new_ca_certs.append(cert)

	if not server_cert:
		raise RuntimeError("Failed to get server certificate from Let's Encrypt")

	for cert in new_ca_certs:
		logger.info("Storing Let's Encrypt CA cert %s / %s", cert.subject, cert.serial_number)
		store_opsi_ca_cert(cert)

	return server_cert, _require_rsa_private_key(key)


def depotserver_setup_opsi_ca() -> bool:
	"""
	Setup the OPSI CA on a depot server.
	"""
	logger.info("Updating CA cert from configserver")
	ca_crt = x509.load_pem_x509_certificate(get_unprotected_backend().getOpsiCACert().encode("utf-8"))
	store_opsi_ca_cert(ca_crt)
	if ca_crt and os.geteuid() == 0:
		# Works only as root
		install_ca(ca_crt)
	return False


def get_opsi_ca_subject() -> dict[str, str]:
	"""
	Get the subject for the OPSI CA certificate.
	"""
	domain = get_domain()
	return {
		"C": "DE",
		"ST": "RP",
		"L": "MAINZ",
		"O": "uib",
		"OU": f"opsi@{domain}",
		"CN": config.ssl_ca_subject_cn,
		"emailAddress": f"opsi@{domain}",
	}


def configserver_setup_opsi_ca() -> bool:
	"""
	Setup the OPSI CA on a config server.
	"""
	logger.info("Checking OPSI CA")

	create = False
	renew = False
	is_intermediate_ca = False
	cur_ca_key = None
	cur_ca_crt = None

	if not os.path.exists(config.ssl_ca_key):
		logger.info("OPSI CA key file %r not found, creating new CA key and cert", config.ssl_ca_key)
		create = True
	elif not os.path.exists(config.ssl_ca_cert):
		logger.info("OPSI CA cert file %r not found, creating new CA cert", config.ssl_ca_cert)
		renew = True
	else:
		try:
			cur_ca_key = load_opsi_ca_key()
			try:
				cur_ca_crt = load_opsi_ca_cert()
				is_intermediate_ca = not is_self_signed(cur_ca_crt)
			except Exception as err_cert:
				logger.warning("Failed to load OPSI CA cert (%s), creating new CA cert", err_cert)
				renew = True
		except Exception as err_key:
			logger.warning("Failed to load OPSI CA key (%s), creating new CA key and cert", err_key)
			create = True

	if cur_ca_key and cur_ca_crt:
		if cur_ca_key.public_key().public_bytes(
			encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.PKCS1
		) != cur_ca_crt.public_key().public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.PKCS1):
			logger.warning("OPSI CA cert does not match OPSI CA key, creating new OPSI CA cert")
			renew = True
		else:
			not_after_days = get_not_before_and_not_after(cur_ca_crt)[3]
			if not_after_days:
				logger.info(
					"OPSI CA '%s' will expire in %d days",
					cur_ca_crt.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value,
					not_after_days,
				)
				if not_after_days <= config.ssl_ca_cert_renew_days:
					logger.notice(
						"OPSI CA '%s' will expire in %d days, renewing",
						cur_ca_crt.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value,
						not_after_days,
					)
					renew = True

	if is_intermediate_ca and (create or renew):
		assert cur_ca_crt
		issuer_subject = cur_ca_crt.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
		raise RuntimeError(
			f"OPSI CA needs to be {'renewed' if renew else 'recreated'} and is an intermediate CA (issuer={issuer_subject!r}). "
			f"Please update the current CA certificate '{config.ssl_ca_cert}' and key '{config.ssl_ca_key}' manually."
		)

	if create:
		for filename in (config.ssl_ca_cert, config.ssl_ca_key):
			if os.path.exists(filename) and os.stat(filename).st_size > 0:
				logger.info("Creating backup of %r", filename)
				try:
					backup = f"{filename}.bak"
					if os.path.exists(backup):
						os.remove(backup)
					shutil.copy(filename, backup)
					os.chmod(backup, 0o600)
				except Exception as err:
					logger.error("Failed to create backup of %r: %s", filename, err)

	if create or renew:
		ca_subject = get_opsi_ca_subject()
		current_ca_subject = {}
		if os.path.exists(config.ssl_ca_cert):
			try:
				current_ca_subject = x509_name_to_dict(load_opsi_ca_cert().subject)
			except Exception as err:
				logger.error("Failed to load OPSI CA cert: %s", err, exc_info=True)

		if current_ca_subject and ca_subject != current_ca_subject:
			logger.warning(
				"The subject of the CA has changed from %r to %r."
				" If this change is intended, please delete"
				" the current CA certificate '%s' and restart opsiconfd."
				" Caution, clients that trust an OPSI CA with the previous subject"
				" will not trust the CA with the changed subject!",
				current_ca_subject,
				ca_subject,
				config.ssl_ca_cert,
			)
			ca_subject = current_ca_subject

		if renew:
			logger.notice("Renewing OPSI CA")
		else:
			logger.notice("Creating OPSI CA")

		(cur_ca_crt, cur_ca_key) = create_ca(
			subject=ca_subject,
			valid_days=config.ssl_ca_cert_valid_days,
			key=cur_ca_key if renew else None,
			permitted_domains=config.ssl_ca_permitted_domains or None,
		)
		cur_ca_key = _require_rsa_private_key(cur_ca_key)
		if create:
			store_opsi_ca_key(cur_ca_key)
		store_opsi_ca_cert(cur_ca_crt)
	else:
		logger.info("OPSI CA is up to date")

	if cur_ca_crt and os.geteuid() == 0:
		# Works only as root
		os_ca_crt = load_ca(config.ssl_ca_subject_cn)
		if os_ca_crt and os_ca_crt.fingerprint(hashes.SHA256()) == cur_ca_crt.fingerprint(hashes.SHA256()):
			logger.debug("OPSI CA cert in system store is up to date")
		else:
			logger.info("Installing OPSI CA cert into system store")
			install_ca(cur_ca_crt)

	return create or renew


def setup_opsi_ca() -> bool:
	"""
	Setup the OPSI CA.
	"""
	server_role = get_server_role()
	if config.ssl_ca_key == config.ssl_ca_cert:
		raise ValueError("CA key and cert cannot be stored in the same file")

	for name in ("opsi-ca-cert.srl", "opsi-ca.srl"):
		ca_srl = Path(config.ssl_ca_key).parent / name
		# Remove obsolete file
		ca_srl.unlink(missing_ok=True)

	if server_role == "configserver":
		return configserver_setup_opsi_ca()
	if server_role == "depotserver":
		return depotserver_setup_opsi_ca()

	raise ValueError(f"Invalid server role: {server_role}")


def get_trusted_certs() -> list[x509.Certificate]:
	"""
	Get trusted certificates from the configured file.
	"""
	if not os.path.exists(config.ssl_trusted_certs):
		return []
	return read_certs_from_file(config.ssl_trusted_certs)


def validate_cert(cert: x509.Certificate, ca_certs: list[x509.Certificate] | x509.Certificate) -> None:
	"""
	Validate a certificate against one or a list of CA certificates.
	"""
	if not isinstance(ca_certs, list):
		ca_certs = [ca_certs]

	trust_chain = [cert]

	def build_trust_chain(trust_chain: list[x509.Certificate]) -> bool:
		cert = trust_chain[0]
		for ca_cert in ca_certs:
			assert isinstance(ca_cert, x509.Certificate)
			if cert.issuer == ca_cert.subject:
				try:
					cert.verify_directly_issued_by(ca_cert)
				except Exception as err:
					raise verification.VerificationError(
						f"Failed to verify certificate {cert.subject} with issuer certificate {ca_cert.subject}: {err}"
					) from err
				trust_chain.insert(0, ca_cert)
				if ca_cert.issuer == ca_cert.subject:
					# Self signed, trust chain complete
					return True
				return build_trust_chain(trust_chain)
		return False

	if not build_trust_chain(trust_chain):
		raise verification.VerificationError(
			f"Failed to verify certificate, issuer certificate of certificate {trust_chain[0].subject} not found"
		)

	is_ca = any(ext for ext in cert.extensions if ext.oid == x509.OID_BASIC_CONSTRAINTS and ext.value.ca)
	if is_ca:
		return

	# Extended validation for server certificates
	store = verification.Store(trust_chain[1:])
	builder = verification.PolicyBuilder().store(store)
	common_name = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
	if not isinstance(common_name, str):
		common_name = common_name.decode("utf-8")
	if common_name.startswith("*."):
		# Wildcard names are not valid DNS names for the verifier, use a concrete name matched by the wildcard
		common_name = f"opsiconfd{common_name[1:]}"
	verifier = builder.build_server_verifier(x509.DNSName(common_name))
	verifier.verify(cert, [])


def opsi_ca_is_self_signed() -> bool:
	"""
	Check if the OPSI CA is self-signed.
	"""
	return is_self_signed(load_opsi_ca_cert())


def check_intermediate_ca(ca_cert: x509.Certificate) -> bool:
	"""
	Check if the OPSI CA is an intermediate CA.
	"""
	if is_self_signed(ca_cert):
		return False

	# OPSI CA is not self-signed. OPSI CA is an intermediate CA.
	ca_certs = [
		cert
		for cert in load_certs(config.ssl_ca_cert)
		if cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value != config.ssl_ca_subject_cn
	]
	try:
		validate_cert(ca_cert, ca_certs + get_trusted_certs())
	except verification.VerificationError as err:
		issuer_subject = ca_cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
		raise RuntimeError(
			f"OPSI CA is an intermediate CA, issuer is {issuer_subject!r}, {err}. "
			f"Make sure issuer certficate is in {config.ssl_ca_cert!r} or {config.ssl_trusted_certs!r} "
			"or specify a certificate database containing the issuer certificate via --ssl-trusted-certs."
		) from err
	return True


def fetch_server_cert(backend: ServiceClient | Backend, server_id: str | None = None) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
	"""
	Fetch a new server certificate from the OPSI service.
	"""
	pem = backend.host_getTLSCertificate(server_id or get_depotserver_id(), sans=config.ssl_server_cert_sans)  # ty: ignore[missing-union-attribute]
	pem_bytes = pem.encode("utf-8")
	srv_crt = x509.load_pem_x509_certificate(pem_bytes)
	srv_key = serialization.load_pem_private_key(pem_bytes, password=None)
	if not isinstance(srv_key, rsa.RSAPrivateKey):
		raise TypeError(f"Not a RSA private key, but {srv_key.__class__.__name__}")
	return (srv_crt, srv_key)


def setup_server_cert(force_new: bool = False) -> bool:
	"""
	Setup the server certificate.
	"""
	logger.info("Checking server cert")
	server_role = get_server_role()
	if server_role not in ("configserver", "depotserver"):
		raise ValueError(f"Invalid server role: {server_role}")

	if config.ssl_server_cert_type == "letsencrypt":
		if not module_available("letsencrypt"):
			raise RuntimeError(
				"Let's Encrypt module not licensed. Please check your OPSI licenses or set config ssl-server-cert-type to 'opsi-ca'."
			)
	elif config.ssl_server_cert_type == "custom-ca" and not module_available("custom_ca"):
		raise RuntimeError(
			"Custom CA module not licensed. Please check your OPSI licenses or set config ssl-server-cert-type to 'opsi-ca'."
		)

	if config.ssl_server_key == config.ssl_server_cert:
		raise ValueError("SSL server key and cert cannot be stored in the same file")

	ca_cert: x509.Certificate | None = None
	if config.ssl_server_cert_type == "opsi-ca":
		ca_cert = load_opsi_ca_cert()
		check_intermediate_ca(ca_cert)

	create = force_new

	if (
		os.path.exists(os.path.join(os.path.dirname(config.ssl_server_cert), "opsiconfd.pem"))
		and os.path.basename(config.ssl_server_key) != "opsiconfd.pem"
		and os.path.basename(config.ssl_server_cert) != "opsiconfd.pem"
	):
		# Remove old default file
		os.remove(os.path.join(os.path.dirname(config.ssl_server_cert), "opsiconfd.pem"))

	server_cn = get_server_cn()
	if not os.path.exists(config.ssl_server_key) or not os.path.exists(config.ssl_server_cert):
		create = True

	srv_key = None
	srv_crt = None
	crt_err: str | None = None
	if not create:
		try:
			srv_key = load_local_server_key()
		except PermissionError as err:
			logger.error(err, exc_info=True)
			raise
		except Exception as err:
			crt_err = f"Failed to load server key ({err})"
			logger.warning("%s, new server cert needed", crt_err)
			create = True

	if not create:
		try:
			srv_crt = load_local_server_cert()
		except PermissionError as err:
			logger.error(err, exc_info=True)
			raise
		except Exception as err:
			crt_err = f"Failed to load server cert ({err})"
			logger.warning("%s, new server cert needed", crt_err)
			create = True

	if srv_crt and srv_crt.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value.upper() == "UIB OPSI CA":
		logger.warning(
			"Server cert is issued by 'UIB OPSI CA', keeping cert. "
			f"Please delete server cert '{config.ssl_ca_cert}' and key '{config.ssl_ca_key}' manually to return to a local certificate."
		)
		return False

	if (
		not create
		and srv_key
		and srv_crt
		and srv_key.public_key().public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.PKCS1)
		!= srv_crt.public_key().public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.PKCS1)
	):
		crt_err = "Server cert does not match server key"
		logger.warning("%s, new server cert needed", crt_err)
		create = True

	if not create and srv_crt:
		try:
			validate_cert(srv_crt, get_ca_certs())
		except verification.VerificationError as err:
			crt_err = f"Failed to verify server cert with CA certs ({err})"
			logger.warning("%s, new server cert needed", crt_err)
			create = True

	ssl_server_cert_renew_days = config.ssl_server_cert_renew_days
	if config.ssl_server_cert_type == "letsencrypt" and ssl_server_cert_renew_days > 30:
		logger.warning("Setting ssl-server-cert-renew-days to 30, which is the maximum values for Let's Encrypt certificates")
		ssl_server_cert_renew_days = 30

	if not create and srv_crt:
		not_after_days = get_not_before_and_not_after(srv_crt)[3]
		if not_after_days:
			common_name = srv_crt.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
			logger.info("Server cert '%s' will expire in %d days", common_name, not_after_days)
			if not_after_days <= ssl_server_cert_renew_days:
				crt_err = f"Server cert '{common_name!s}' will expire in {not_after_days} days"
				logger.notice("%s, new server cert needed", crt_err)
				create = True

	if not create and srv_crt:
		common_name = srv_crt.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
		if not hostname_matches_cert_name(server_cn, str(common_name)):
			crt_err = f"Server CN has changed from '{common_name!s}' to '{server_cn}'"
			logger.notice("%s, new server cert needed", crt_err)
			create = True

	if not create and server_role == "configserver" and srv_crt:
		cert_hns = set()
		cert_ips = set()
		alt_names = [extension for extension in srv_crt.extensions if extension.oid == x509.OID_SUBJECT_ALTERNATIVE_NAME]
		if alt_names:
			cert_hns = {str(v) for v in alt_names[0].value.get_values_for_type(x509.DNSName)}
			cert_ips = {str(v) for v in alt_names[0].value.get_values_for_type(x509.IPAddress)}

		if config.ssl_server_cert_type == "letsencrypt":
			hns = {server_cn}
		elif config.ssl_server_cert_type == "custom-ca":
			# Keep cert names which are local hostnames or (wildcard) names covering the server CN
			local_hostnames = get_hostnames()
			hns = {hn for hn in cert_hns if hn in local_hostnames or hostname_matches_cert_name(server_cn, hn)}
			if not any(hostname_matches_cert_name(server_cn, hn) for hn in hns):
				hns.add(server_cn)
		else:
			hns = get_hostnames()

		if cert_hns != hns:
			crt_err = f"Server hostnames have changed from {cert_hns} to {hns}"
			logger.notice("%s, new server cert needed", crt_err)
			create = True
		else:
			ips = set() if config.ssl_server_cert_type == "letsencrypt" else get_ips()

			if cert_ips != ips:
				crt_err = f"Server IPs have changed from {cert_ips} to {ips}"
				logger.notice("%s, new server cert needed", crt_err)
				create = True

	if create:
		if config.ssl_server_cert_type == "custom-ca":
			raise RuntimeError(f"{crt_err}. The ssl-server-cert-type is 'custom-ca', please fix the problem manually.")

		logger.info("Creating new server cert")
		(srv_crt, srv_key) = (None, None)
		if config.ssl_server_cert_type == "letsencrypt":
			(srv_crt, srv_key) = create_letsencrypt_certificate()
			# Let's Encrypt certificates are only valid for the server CN, not for localhost or IP addresses
			service_url = urlparse(opsi_config.get("service", "url"))
			if service_url.hostname != server_cn:
				netloc = server_cn
				if service_url.port:
					netloc += f":{service_url.port}"
				new_url = service_url._replace(netloc=netloc)
				logger.notice("Changing service URL from %r to %r", service_url.geturl(), new_url.geturl())
				opsi_config.set("service", "url", new_url.geturl(), persistent=True)
		else:
			if server_role == "configserver":
				# It is safer to create a new server cert with a new key pair
				# For cases where the server key got compromised
				(srv_crt, srv_key) = create_local_server_cert(renew=False)
			else:
				for attempt in (1, 2, 3, 4, 5):
					try:
						logger.info("Fetching certificate from config server (attempt #%d)", attempt)
						(srv_crt, srv_key) = fetch_server_cert(get_unprotected_backend())
						break
					except RequestsConnectionError as err:
						if attempt == 5:
							raise
						logger.warning("Failed to fetch certificate from config server: %s, retrying in 5 seconds", err)
						time.sleep(5)

		if srv_key:
			store_local_server_key(srv_key)
		if srv_crt:
			serial = ":".join((f"{srv_crt.serial_number:x}").zfill(40)[i : i + 2] for i in range(0, 40, 2))
			logger.info("Storing new server cert with serial %s", serial)
			store_local_server_cert(srv_crt)
		return True

	logger.info("Server cert is up to date")
	return False


def setup_ssl() -> bool:
	"""
	Setup SSL.
	"""
	if "opsi_ca" in config.skip_setup and "server_cert" in config.skip_setup:
		return False

	logger.info("Setup SSL")
	force_new_server_cert = False
	changed = False
	if "opsi_ca" not in config.skip_setup:
		# Create new server cert if OPSI CA was created / renewed
		force_new_server_cert = setup_opsi_ca() and config.ssl_server_cert_type == "opsi-ca"
	if "server_cert" not in config.skip_setup:
		changed = setup_server_cert(force_new_server_cert)
	return changed
