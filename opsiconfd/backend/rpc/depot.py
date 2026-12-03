# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.backend.rpc.depot
"""

from __future__ import annotations

import base64
import ctypes
import errno
import grp
import os
import random
import re
import shutil
import tempfile
import uuid
from collections.abc import Generator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from socket import AF_INET, IPPROTO_UDP, SO_BROADCAST, SOCK_DGRAM, SOL_SOCKET, socket
from typing import TYPE_CHECKING, Any, Literal, Protocol

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey, EllipticCurvePublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID
from opsi.crypt import ssl as crypt_ssl
from opsi.crypt.ssl import create_server_cert
from opsi.exception import (
	BackendBadValueError,
	BackendError,
	BackendIOError,
	BackendPermissionDeniedError,
	BackendReferentialIntegrityError,
	BackendTemporaryError,
	BackendUnaccomplishableError,
)
from opsi.logging import log_context
from opsi.opsi.package import OpsiPackage, create_package_content_file, create_package_md5_file, create_package_zsync_file
from opsi.opsi.package import signing as package_signing
from opsi.opsi.service.model.object import Product, ProductIcon, ProductOnClient, ProductOnDepot, ProductProperty, ProductPropertyState
from opsi.opsi.service.model.type import to_bool, to_dict, to_filename, to_host_id, to_product_id, to_string_lower
from opsi.opsi.service.server import set_rights
from opsi.process import run_command, run_script_file
from opsi.system.file.temp import TempDir
from opsi.util.version import compare_versions

from opsiconfd import __version__, contextvar_client_session

# deprecated can be used in extension config files
from opsiconfd.backend.rpc import rpc_method
from opsiconfd.config import BOOT_DIR, DEPOT_DIR, PACKAGE_SCRIPT_TIMEOUT, PRODUCT_BOOT_DIR, TMP_DIR, WORKBENCH_DIR, config, opsi_config
from opsiconfd.logging import logger
from opsiconfd.redis import decode_redis_result, redis_client, redis_lock
from opsiconfd.utils import get_disk_usage, get_file_md5sum

# OTW16 package signing trust config: a uib-shipped anchor+revocation list (updated via
# package updates) merged with an optional admin-managed local override.
SIGNING_TRUST_SHIPPED = Path("/usr/share/opsiconfd/signing-trust/trust.toml")
SIGNING_TRUST_LOCAL = Path("/etc/opsi/signing-trust/trust.toml")
# Phase 1/2 of workflow/pending/opsi-package-signing.md: the server-held Signing CA material
# (root+intermediate), encrypted at rest via systemd-creds. Root key is not used here at all -
# only the intermediate signs incoming CSRs, so the root stays untouched day to day.
SIGNING_CA_DIR = Path("/etc/opsi/signing")
SYSTEMD_CREDS_DECRYPT_TIMEOUT = 10  # Seconds

if TYPE_CHECKING:
	from types import TracebackType
	from typing import Self

	from opsiconfd.backend.rpc.protocol import BackendProtocol
ALLOWED_SERVER_DATA = (
	Path("/tmp"),
	Path("/var/lib/opsi"),
	Path(BOOT_DIR),
)


class TransferSlotType(StrEnum):
	OPSICLIENTD_PRODUCT_SYNC = "opsiclientd_product_sync"
	OPSI_PACKAGE_UPDATER = "opsi_package_updater"


TRANSFER_SLOT_CONFIGS = {
	TransferSlotType.OPSI_PACKAGE_UPDATER: "opsiconfd.transfer.slots_opsi_package_updater",
	TransferSlotType.OPSICLIENTD_PRODUCT_SYNC: "opsiconfd.transfer.slots_opsiclientd_product_sync",
}
TRANSFER_SLOT_MAX = 1000
TRANSFER_SLOT_RETENTION_TIME = 60
AT_FDCWD = -100
RENAME_EXCHANGE = 2


def exchange_paths(path_a: Path, path_b: Path) -> bool:
	"""
	Atomically exchange two existing paths using renameat2(RENAME_EXCHANGE).

	Args:
		path_a: First path.
		path_b: Second path.

	Returns:
		True if the paths were exchanged, False if the platform or file system does not support it.

	Raises:
		OSError: If the exchange failed for any other reason.
	"""
	try:
		renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
	except (OSError, AttributeError):
		return False

	if renameat2(AT_FDCWD, os.fsencode(path_a), AT_FDCWD, os.fsencode(path_b), RENAME_EXCHANGE) == 0:
		return True

	err = ctypes.get_errno()
	if err in (errno.ENOSYS, errno.EINVAL, errno.ENOTSUP):
		return False
	raise OSError(err, os.strerror(err), str(path_a))


def replace_directory(new_dir: Path, target: Path, old_dir: Path) -> None:
	"""
	Replace a directory with another one without a moment in which the target is missing.

	The previous content of the target is moved to `old_dir`.
	If the file system does not support exchanging paths, two renames are used as fallback.

	Args:
		new_dir: Directory to put in place of the target. Must be on the same file system as the target.
		target: Directory to replace.
		old_dir: Destination for the previous content of the target. Must not exist.
	"""
	if not target.exists():
		os.rename(new_dir, target)
		return

	if exchange_paths(new_dir, target):
		# new_dir now holds the previous content of target
		os.rename(new_dir, old_dir)
		return

	os.rename(target, old_dir)
	os.rename(new_dir, target)


class DirectoryReplacement:
	"""
	Context manager to replace a directory of a product (client data or boot files) atomically.

	The new data is staged next to the target directory and swapped in with `replace`.
	The previous data is kept until the context exits without an error and is restored otherwise.
	A target that did not exist before the replacement is removed again on error.

	Attributes
	----------
	target : Path
		The directory to replace.

	restore_failed : bool
		True if the context exited with an error and the previous state of the target could not be restored.
	"""

	def __init__(self, target: Path) -> None:
		"""
		Args:
			target: The directory to replace.
		"""
		self.target = target
		self.restore_failed = False
		self._staging_dir = target.with_name(f".{target.name}.new")
		self._backup_dir = target.with_name(f".{target.name}.old")
		self._created = False

	def __enter__(self) -> Self:
		"""Remove leftovers of an interrupted installation."""
		shutil.rmtree(self._staging_dir, ignore_errors=True)
		shutil.rmtree(self._backup_dir, ignore_errors=True)
		return self

	def replace(self, new_data: Path) -> None:
		"""
		Replace the target directory with new data.

		Args:
			new_data: Directory containing the new data.
		"""
		# Moving to the staging directory may copy the data if it is on another file system.
		# This does not affect the target, the final swap is a rename.
		shutil.move(new_data, self._staging_dir)
		self._created = not self.target.exists()
		replace_directory(self._staging_dir, self.target, self._backup_dir)

	def remove(self) -> None:
		"""Remove the target directory. The previous data is restored if the context exits with an error."""
		if self.target.exists():
			os.rename(self.target, self._backup_dir)

	def __exit__(self, exc_type: type[BaseException] | None, exc_value: BaseException | None, traceback: TracebackType | None) -> None:
		"""Discard the previous data on success, restore the previous state of the target on error."""
		if exc_type is None:
			shutil.rmtree(self._staging_dir, ignore_errors=True)
			shutil.rmtree(self._backup_dir, ignore_errors=True)
			return

		try:
			if self._backup_dir.exists():
				logger.warning("Installation error. Restoring previous directory '%s'", self.target)
				replace_directory(self._backup_dir, self.target, self._staging_dir)
			elif self._created and self.target.exists():
				logger.warning("Installation error. Removing new directory '%s'", self.target)
				shutil.rmtree(self.target)
		except Exception as err:
			logger.error("Failed to restore directory '%s': %s", self.target, err, exc_info=True)
			self.restore_failed = True
			return
		shutil.rmtree(self._staging_dir, ignore_errors=True)


def run_package_script(opsi_package: OpsiPackage, script_path: Path, client_data_dir: Path, env: dict[str, str] | None = None) -> list[str]:
	env = env or {}
	logger.info("Attempt to run package script %s", script_path.name)
	try:
		if not script_path.exists():
			logger.info("Package script '%s' not found", script_path)
			return []

		with open(script_path, "rb") as file:
			data = file.read()
		if data.startswith(b"#!"):
			new_data = re.sub(rb"(^|\s|/)python3?(\s+)", rb"\g<1>opsi-python\g<2>", data)
			if b"\r\n" in data:
				logger.info("Replacing dos line breaks in %s", script_path.name)
				new_data = new_data.replace(b"\r\n", b"\n")
			if data != new_data:
				with open(script_path, "wb") as file:
					file.write(new_data)

		logger.notice("Running package script '%s'", script_path.name)
		script_path.chmod(0o700)

		sp_env = {
			"PRODUCT_ID": opsi_package.product.getId(),
			"PRODUCT_TYPE": opsi_package.product.getType(),
			"PRODUCT_VERSION": opsi_package.product.getProductVersion(),
			"PACKAGE_VERSION": opsi_package.product.getPackageVersion(),
			"CLIENT_DATA_DIR": str(client_data_dir),
			"SCRIPT_PATH": str(script_path),
			"OPSI_SERVER_VERSION": __version__,
		}
		sp_env.update(env)
		logger.debug("Package script env: %s", sp_env)
		out = run_script_file(
			script_path, interpreter="bash", timeout=PACKAGE_SCRIPT_TIMEOUT, environment=sp_env, capture_output="combined"
		).get_output_text()
		logger.debug("Package script %r of package %r output: %s", script_path.name, opsi_package.product.getId(), out)
		return out.splitlines()
	except Exception as err:
		str_err = str(err)
		logger.error(str_err, exc_info=True)
		raise RuntimeError(
			f"Failed to execute package script {script_path.name!r} of package {opsi_package.product.getId()!r}: {str_err}"
		) from err
	finally:
		logger.debug("Finished running package script %s", script_path.name)


@dataclass()
class TransferSlot:
	depot_id: str | None = None
	host_id: str | None = None
	slot_id: uuid.UUID | str | None = None
	slot_type: TransferSlotType = TransferSlotType.OPSICLIENTD_PRODUCT_SYNC
	retry_after: int | None = None
	retention: int = TRANSFER_SLOT_RETENTION_TIME

	def __post_init__(self) -> None:
		if isinstance(self.slot_id, str):
			self.slot_id = uuid.UUID(self.slot_id)
		if not self.slot_id and not self.retry_after:
			# retry_after is not set, generate a new slot_id
			self.slot_id = uuid.uuid4()
		if self.slot_id:
			self.depot_id = to_host_id(self.depot_id)
			self.host_id = to_host_id(self.host_id)
			self.retry_after = None

	@property
	def redis_key(self) -> str:
		return f"{config.redis_key('slot')}:{self.depot_id}:{self.slot_type}:{self.host_id}:{self.slot_id}"

	@classmethod
	def from_redis_key(cls, key: str) -> TransferSlot | None:
		key_values = key.split(":")
		try:
			slot_id = key_values[-1]
			host_id = key_values[-2]
			slot_type = key_values[-3]
			depot_id = key_values[-4]
		except IndexError as err:
			logger.error("Cloud not parse redis key %s", key)
			logger.debug(err)
			return None
		return cls(depot_id=depot_id, host_id=host_id, slot_id=slot_id, slot_type=TransferSlotType(slot_type))


class RPCDepotserverMixin(Protocol):
	ssh_rsa_public_key_file: str = "/etc/ssh/ssh_host_rsa_key.pub"
	_package_manager: DepotserverPackageManager | None

	def __init__(self: BackendProtocol) -> None:
		self._package_manager = None

	def _get_package_manager(self: BackendProtocol) -> DepotserverPackageManager:
		if not self._package_manager:
			if not self.host_getIdents(id=self._depot_id, type="OpsiDepotserver"):
				logger.info("Depot %r not found in backend", self._depot_id)
				raise RuntimeError("Not a depotserver")
			self._package_manager = DepotserverPackageManager(self, self._depot_id)
		return self._package_manager

	@rpc_method
	def depot_getHostRSAPublicKey(self: BackendProtocol) -> str:
		return Path(self.ssh_rsa_public_key_file).read_text(encoding="utf-8")

	@rpc_method
	def depot_requestPackageSigningCertificate(self: BackendProtocol, csr_pem: str) -> str:
		"""
		Self-issuing CSR flow (Phase 2.3): caller submits a PEM-encoded CSR for their own
		EC P-256 keypair (the private key never leaves the caller). Any authenticated admin
		may request one - same auth as opsi-cli's existing login, no separate mechanism.
		Returns a PEM chain: issued signer cert first, then the signing intermediate cert.
		"""
		session = contextvar_client_session.get()
		if not session or not session.is_admin:
			raise BackendPermissionDeniedError("Only an opsi admin may request a package-signing certificate")

		csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
		if not csr.is_signature_valid:
			raise BackendBadValueError("CSR signature is invalid")
		public_key = csr.public_key()
		if not isinstance(public_key, EllipticCurvePublicKey) or not isinstance(public_key.curve, crypt_ssl.REQUIRED_CURVE):
			raise BackendBadValueError(f"CSR public key must be ECDSA with curve P-256, got {type(public_key)}")

		intermediate_cert = x509.load_pem_x509_certificate(SIGNING_CA_DIR.joinpath("intermediate-cert.pem").read_bytes())
		intermediate_key_cred = SIGNING_CA_DIR.joinpath("intermediate-key.pem.cred")
		# opsiconfd drops root privileges early and serves RPCs as its own unprivileged user
		# (os.getuid() here is that user, e.g. "opsiconfd") - the credential was encrypted
		# scoped to that same UID (--uid=), not root-only, so it can actually be decrypted here.
		key_pem = run_command(
			["systemd-creds", "decrypt", f"--uid={os.getuid()}", "--name=opsi-signing-intermediate-key", str(intermediate_key_cred), "-"],
			timeout=SYSTEMD_CREDS_DECRYPT_TIMEOUT,
		).get_stdout_bytes()
		# systemd-creds already encrypts the key at rest; the decrypted PEM itself has no separate passphrase.
		intermediate_key = serialization.load_pem_private_key(key_pem, password=None)
		if not isinstance(intermediate_key, EllipticCurvePrivateKey):
			raise BackendError(f"Signing intermediate key must be ECDSA, got {type(intermediate_key)}")
		issued_cert, _ = create_server_cert(
			subject=crypt_ssl.x509_name_to_dict(csr.subject),
			valid_days=2 * 365,
			ip_addresses=set(),
			hostnames=set(),
			ca_key=intermediate_key,
			ca_cert=intermediate_cert,
			public_key=public_key,
			key_usage=x509.KeyUsage(
				digital_signature=True, content_commitment=False, key_encipherment=False,
				data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
				encipher_only=False, decipher_only=False,
			),
			extended_key_usage=[ExtendedKeyUsageOID.CODE_SIGNING, crypt_ssl.EKU_OPSI_PACKAGE],
		)
		logger.notice("Issued package-signing certificate for %r, requested by %r", csr.subject, session.username)
		return (
			issued_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
			+ intermediate_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
		)

	@rpc_method
	def depot_getMD5Sum(self: BackendProtocol, filename: str, forceCalculation: bool = False) -> str:
		"""
		This method calculates the md5-sum of a file.
		:param filename: File to compute checksum for.
		:param forceCalculation: if this is True, always calculate, otherwise use <filename>.md5 if available.
		"""
		md5_sum = None
		try:
			if not forceCalculation:
				hash_file = filename + ".md5"
				try:
					with open(hash_file, encoding="utf-8") as file:
						md5_sum = file.read()
					logger.info("Using pre-calculated MD5sum from '%s'.", hash_file)
				except OSError:
					pass

			if not md5_sum:
				md5_sum = get_file_md5sum(filename)
			if not md5_sum:
				raise ValueError("Failed to get get_file_md5sum")
			logger.info("MD5sum of file '%s' is '%s'", filename, md5_sum)
			return md5_sum
		except Exception as err:
			raise BackendIOError(f"Failed to get get_file_md5sum: {err}") from err

	@rpc_method
	def depot_librsyncSignature(self: BackendProtocol, filename: str) -> str:
		try:
			from opsi.sync.rsync import rsync_signature

			return rsync_signature(filename)
		except Exception as err:
			raise BackendIOError(f"Failed to get librsync signature: {err}") from err

	@rpc_method
	def depot_librsyncPatchFile(self: BackendProtocol, oldfile: str, deltafile: str, newfile: str) -> None:
		try:
			from opsi.sync.rsync import rsync_patch_file

			return rsync_patch_file(oldfile, deltafile, newfile)
		except Exception as err:
			raise BackendIOError(f"Failed to patch file: {err}") from err

	@rpc_method
	def depot_librsyncDeltaFile(self: BackendProtocol, filename: str, signature: str, deltafile: str) -> None:
		try:
			from opsi.sync.rsync import rsync_delta_file

			# json serialisation cannot handle bytes, expecting base64 encoded string here
			signature_bytes = base64.b64decode(signature)
			rsync_delta_file(filename, signature_bytes, deltafile)
		except Exception as err:
			raise BackendIOError(f"Failed to create librsync delta file: {err}") from err

	@rpc_method
	def depot_getDiskSpaceUsage(self: BackendProtocol, path: str) -> dict[str, float]:
		try:
			return get_disk_usage(path).as_dict()
		except Exception as err:
			raise BackendIOError("Failed to get disk space usage: {err}") from err

	@rpc_method
	def depot_installPackage(
		self: BackendProtocol,
		filename: str,
		force: bool = False,
		propertyDefaultValues: dict[str, Any] | None = None,
		tempDir: str | None = None,
		forceProductId: str | None = None,
		suppressPackageContentFileGeneration: bool = False,
	) -> None:
		"""
		Installing a package on the depot corresponding to this Backend.
		"""
		with log_context({"instance": "package_install"}):
			self._get_package_manager().install_package(
				filename,
				force=force,
				property_default_values=propertyDefaultValues or {},
				temp_dir=Path(tempDir) if tempDir else Path(TMP_DIR),
				force_product_id=forceProductId,
				suppress_package_content_file_generation=suppressPackageContentFileGeneration,
			)

	@rpc_method
	def depot_uninstallPackage(self: BackendProtocol, productId: str, force: bool = False, deleteFiles: bool = True) -> None:
		self._get_package_manager().uninstall_package(productId, force, deleteFiles)

	@rpc_method
	def depot_createPackageContentFile(self: BackendProtocol, productId: str) -> None:
		"""
		Create a package content file in the products depot directory.
		An existing file will be overriden.
		"""
		product_path = Path(DEPOT_DIR) / productId
		if not product_path.is_dir():
			raise BackendIOError(f"Product dir '{product_path}' not found")

		logger.notice("Creating package content file '%s'", product_path / f"{productId}.files")
		package_content_path = create_package_content_file(Path(product_path), links_as_links=False)
		if os.name == "posix":
			os.chown(package_content_path, -1, grp.getgrnam(opsi_config.get("groups", "fileadmingroup"))[2])
			os.chmod(package_content_path, 0o660)

	@rpc_method
	def depot_createMd5SumFile(self: BackendProtocol, filename: str, get_file_md5sumFilename: str) -> None:
		if not os.path.exists(filename):
			raise BackendIOError(f"File not found: {filename}")
		logger.info("Creating get_file_md5sum file '%s'", get_file_md5sumFilename)
		create_package_md5_file(Path(filename), Path(get_file_md5sumFilename))
		if os.name == "posix":
			os.chown(get_file_md5sumFilename, -1, grp.getgrnam(opsi_config.get("groups", "fileadmingroup"))[2])
			os.chmod(get_file_md5sumFilename, 0o660)

	@rpc_method
	def depot_createZsyncFile(self: BackendProtocol, filename: str, zsyncFilename: str) -> None:
		if not os.path.exists(filename):
			raise BackendIOError(f"File not found: {filename}")
		logger.info("Creating zsync file '%s'", zsyncFilename)
		create_package_zsync_file(Path(filename), Path(zsyncFilename))
		if os.name == "posix":
			os.chown(zsyncFilename, -1, grp.getgrnam(opsi_config.get("groups", "fileadmingroup"))[2])
			os.chmod(zsyncFilename, 0o660)

	def get_max_transfer_slots(self: BackendProtocol, slot_type: TransferSlotType, depot_ids: list[str] | None) -> dict[str, int]:
		be_depot_ids = self.host_getIdents(type="OpsiDepotserver", id=depot_ids or None)
		if depot_ids and set(depot_ids) != set(be_depot_ids):
			raise ValueError(f"Invalid depot IDs: {set(depot_ids) - set(be_depot_ids)}")

		depot_ids = be_depot_ids
		if not depot_ids:
			raise ValueError("No valid depot IDs found")

		result = {}
		slot_config_name = TRANSFER_SLOT_CONFIGS[slot_type]
		slot_config = self._configState_getValues(config_ids=slot_config_name, object_ids=depot_ids)
		for depot_id in depot_ids:
			result[depot_id] = TRANSFER_SLOT_MAX
			val = slot_config.get(depot_id, {}).get(slot_config_name)
			if val:
				try:
					val = val[0]
					result[depot_id] = int(val)
				except ValueError:
					logger.warning(
						"Invalid value '%s' for config '%s' and depot '%s', using default value",
						val,
						slot_config_name,
						depot_id,
					)
		return result

	@rpc_method(check_acl=False)
	def depot_acquireTransferSlot(
		self: BackendProtocol,
		depot: str,
		host: str,
		slot_id: str | None = None,
		slot_type: str = "opsiclientd_product_sync",
	) -> TransferSlot:
		"""
		Acquires a transfer slot for the specified depot and slot ID.

		Args:
		    self (BackendProtocol): The backend protocol object.
		    depot (str): The depot for which to acquire the transfer slot.
		    host (str): The host for which to acquire the transfer slot
		    slot_id (str | None, optional): The ID of the slot to acquire. Defaults to None.
		    slot_type (TransferSlotType, optional): The type of slot to acquire. Defaults to "opsiclientd_product_sync".

		Returns:
		    TransferSlot: The acquired transfer slot.

		Raises:
		    BackendPermissionDeniedError: If access is denied.
		"""
		session = contextvar_client_session.get()
		if not session:
			raise BackendPermissionDeniedError("Access denied")

		slot_type = TransferSlotType(slot_type)
		try:
			with redis_lock(f"transfer-slot-{slot_type}", acquire_timeout=10.0, lock_timeout=30.0):
				redis = redis_client()
				slot = TransferSlot(depot_id=depot, host_id=host, slot_id=slot_id, slot_type=slot_type, retry_after=None)
				if slot_id:
					res = decode_redis_result(redis.get(slot.redis_key))
					if res:
						logger.debug("Slot already acquired for depot '%s', host '%s', slot ID '%s', reusing it", depot, host, slot_id)
						redis.set(slot.redis_key, host, ex=TRANSFER_SLOT_RETENTION_TIME)
						return slot

				max_slots = self.get_max_transfer_slots(slot_type, [depot])[depot]
				depot_slots = int(
					redis.eval(
						"return #redis.call('SCAN', 0, 'MATCH', ARGV[1], 'COUNT', 1000000)[2]",
						0,
						f"{config.redis_key('slot')}:{depot}:{slot_type}:*",
					)
				)
				logger.info("Maximum available slots for depot '%s': %d, currently used slots: %d", depot, max_slots, depot_slots)
				if depot_slots < max_slots:
					# Slot available, acquiring it
					redis.set(slot.redis_key, host, ex=TRANSFER_SLOT_RETENTION_TIME)
					return slot
		except TimeoutError as err:
			logger.info(err)

		# No slot available or lock timeout, returning a retry_after value
		retry_after = random.randint(TRANSFER_SLOT_RETENTION_TIME, TRANSFER_SLOT_RETENTION_TIME * 2)
		return TransferSlot(retry_after=retry_after)

	@rpc_method(check_acl=False)
	def depot_releaseTransferSlot(
		self: BackendProtocol,
		depot: str,
		host: str,
		slot_id: str,
		slot_type: str = "opsiclientd_product_sync",
	) -> None:
		"""
		Release a transfer slot for the specified depot, client and slot ID.

		Args:
		    self (BackendProtocol): The backend protocol object.
		    depot (str): The depot for which to release the transfer slot.
		    host (str): The host for which to release the transfer slot.
		    slot_id (str): The ID of the slot to release.
		    slot_type (TransferSlotType, optional): The type of slot to acquire. Defaults to "opsiclientd_product_sync".

		Returns:
		    None

		Raises:
		    BackendPermissionDeniedError: If access is denied.
		"""
		session = contextvar_client_session.get()
		if not session:
			raise BackendPermissionDeniedError("Access denied")

		slot_type = TransferSlotType(slot_type)
		with redis_lock(f"transfer-slot-{slot_type}", acquire_timeout=30.0, lock_timeout=60.0):
			redis_client().unlink(TransferSlot(depot_id=depot, host_id=host, slot_id=slot_id, slot_type=slot_type).redis_key)

	@rpc_method
	def depot_listTransferSlot(self: BackendProtocol, depot: str) -> list[TransferSlot]:
		"""
		List all reserved TransferSlots of depot.

		Args:
		    self (BackendProtocol): The backend protocol object.
		    depot (str): The depot for which to get the transfer slot info.
		Returns:
		    list[TransferSlot]
		"""

		slots = []

		slot_keys = redis_client().scan_iter(f"{config.redis_key('slot')}:{depot}:*", count=1000)
		for slot_key in slot_keys:
			slot = TransferSlot.from_redis_key(slot_key.decode())
			if slot:
				slots.append(slot)

		return slots

	@rpc_method
	def workbench_buildPackage(self: BackendProtocol, package_dir: str) -> str:
		"""
		Creates an opsi package from an opsi package source directory.
		The function creates an opsi, md5 and zsync file in the source directory.
		The full path to the created opsi package is returned.
		"""
		package_path = Path(package_dir)
		workbench_path = Path(WORKBENCH_DIR)
		if not package_path.is_absolute():
			package_path = workbench_path / package_path
		if not package_path.resolve().is_relative_to(workbench_path.resolve()):
			raise ValueError(f"Invalid package dir '{package_path}'")
		if not package_path.is_dir():
			raise BackendIOError(f"Package source dir '{package_path}' does not exist")
		opsi_package = OpsiPackage()
		opsi_package.find_and_parse_control_file(package_path)
		compression: Literal["zstd", "gz", "bz2"] = "zstd"
		if Path("/etc/opsi/makepackage_marker_use_gz").exists():
			logger.warning("Overriding compression to use 'gz' because of marker '/etc/opsi/makepackage_marker_use_gz'")
			compression = "gz"
		package_file = opsi_package.create_package_archive(package_path, destination=package_path, compression=compression)
		self.depot_createMd5SumFile(str(package_file), f"{package_file}.md5")
		self.depot_createZsyncFile(str(package_file), f"{package_file}.zsync")
		if os.name == "posix":
			for file in (str(package_file), f"{package_file}.md5", f"{package_file}.zsync"):
				try:
					os.chown(file, -1, grp.getgrnam(opsi_config.get("groups", "fileadmingroup"))[2])
					os.chmod(file, 0o660)
				except Exception as err:
					logger.warning(err)
		return str(package_file)

	@rpc_method
	def workbench_installPackage(self: BackendProtocol, package_file_or_dir: str) -> None:
		"""
		Install an opsi package into the repository.
		If the path points to an opsi source directory,
		an opsi package is automatically created and then installed.
		"""
		package_path = Path(package_file_or_dir)
		workbench_path = Path(WORKBENCH_DIR)
		if not package_path.is_absolute():
			package_path = workbench_path / package_path
		if not package_path.resolve().is_relative_to(workbench_path.resolve()):
			raise ValueError(f"Invalid package file '{package_path}'")
		if package_path.is_dir():
			package_path = Path(self.workbench_buildPackage(str(package_path)))
		self.depot_installPackage(str(package_path))

	@rpc_method
	def network_sendBroadcast(self: BackendProtocol, broadcast_address: str, ports: list[int], data: str) -> None:
		logger.debug("Sending data to network broadcast %s %s [%s]", broadcast_address, ports, data)
		payload = base64.b64decode(data)
		for port in ports:
			logger.debug("Broadcasting to port %s", port)
			with closing(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) as sock:
				sock.setsockopt(SOL_SOCKET, SO_BROADCAST, True)
				sock.sendto(payload, (broadcast_address, port))


def stage_and_verify_package_signature(filename: str, temp_dir: Path | None) -> str:
	"""Copies the package to a staged path, verifies its signature, and returns that path."""
	base_dir = Path(temp_dir) if temp_dir else Path(TMP_DIR)
	base_dir.mkdir(parents=True, exist_ok=True)
	staging_dir = Path(tempfile.mkdtemp(dir=str(base_dir)))
	staged_path = staging_dir / Path(filename).name
	shutil.copy2(filename, staged_path)
	staged_path.chmod(0o600)

	trust_store = package_signing.load_trust_store(SIGNING_TRUST_SHIPPED, SIGNING_TRUST_LOCAL)
	verification = package_signing.verify_package_archive(staged_path, trust_store)
	if not verification.valid:
		if trust_store.mode == "enforce":
			raise BackendIOError(f"Package signature verification failed for '{filename}': {verification.reason}")
		if trust_store.mode == "warn":
			logger.warning("Package signature verification failed for '%s': %s", filename, verification.reason)
	elif verification.signed_by:
		logger.notice("Package '%s' has a valid signature from '%s'", filename, verification.signed_by)
	return str(staged_path)


class DepotserverPackageManager:
	"""
	PackageManager handling opsi Depotservers
	"""

	def __init__(self, backend: BackendProtocol, depot_id: str) -> None:
		self.backend = backend
		self._depot_id = depot_id

	def install_package(
		self,
		filename: str,
		force: bool = False,
		property_default_values: dict[str, Any] | None = None,
		temp_dir: Path | None = None,
		force_product_id: str | None = None,
		suppress_package_content_file_generation: bool = False,
	) -> None:
		property_default_values = property_default_values or {}

		@contextmanager
		def get_opsi_package(
			filename: str, temp_dir: Path | None, new_product_id: str | None = None
		) -> Generator[tuple[OpsiPackage, Path]]:
			opsi_package = OpsiPackage(Path(filename), temp_dir=temp_dir)
			with TempDir(base_dir=temp_dir) as temp_unpack_dir:
				if new_product_id:
					logger.info("Forcing product id '%s'", new_product_id)
				opsi_package.extract_package_archive(Path(filename), temp_unpack_dir, new_product_id=new_product_id)
				yield opsi_package, temp_unpack_dir

		@contextmanager
		def lock_product(
			product: Product, depot_id: str, force_installation: bool, directories: tuple[DirectoryReplacement, ...]
		) -> Generator[ProductOnDepot]:
			"""Lock the product on the depot during the installation and roll it back on error."""
			product_id = product.getId()
			logger.debug("Checking for locked product '%s' on depot '%s'", product_id, depot_id)
			product_on_depots = self.backend.productOnDepot_getObjects(depotId=depot_id, productId=product_id)
			try:
				if product_on_depots[0].getLocked():
					logger.notice("Product '%s' currently locked on depot '%s'", product_id, depot_id)
					if not force_installation:
						raise BackendTemporaryError(
							f"Product '{product_id}' currently locked on depot '{depot_id}', use argument 'force' to ignore"
						)
					logger.warning("Installation of locked product forced")
			except IndexError:
				pass

			previous_product_on_depot = product_on_depots[0] if product_on_depots else None
			previous_property_states = self.backend.productPropertyState_getObjects(productId=product_id, objectId=depot_id)

			logger.notice("Locking product '%s' on depot '%s'", product_id, depot_id)
			product_on_depot = ProductOnDepot(
				productId=product_id,
				productType=product.getType(),
				productVersion=product.getProductVersion(),
				packageVersion=product.getPackageVersion(),
				depotId=depot_id,
				locked=True,
			)
			logger.info("Creating product on depot %s", product_on_depot)
			self.backend.productOnDepot_createObjects(product_on_depot)

			try:
				yield product_on_depot
			except Exception:
				# The directories are exited before this handler runs, so the result of their restore is known here.
				if any(directory.restore_failed for directory in directories):
					logger.warning(
						"Installation error. Files could not be restored, not unlocking product '%s' on depot '%s'.", product_id, depot_id
					)
					raise
				try:
					roll_back_product_on_depot(product_on_depot, previous_product_on_depot, previous_property_states)
				except Exception as err:
					logger.error(
						"Failed to roll back product '%s' on depot '%s', product remains locked: %s",
						product_id,
						depot_id,
						err,
						exc_info=True,
					)
				raise

			logger.notice(
				"Unlocking product '%s' %s-%s on depot '%s'",
				product_on_depot.getProductId(),
				product_on_depot.getProductVersion(),
				product_on_depot.getPackageVersion(),
				depot_id,
			)
			product_on_depot.setLocked(False)
			self.backend.productOnDepot_updateObject(product_on_depot)

		@contextmanager
		def run_package_scripts(
			opsi_package: OpsiPackage, unpack_dir: Path, client_data_dir: Path, env: dict[str, Any] | None = None
		) -> Generator[None]:
			logger.info("Running preinst script")
			for line in run_package_script(opsi_package, unpack_dir / "OPSI" / "preinst", client_data_dir, env=env or {}):
				logger.info("[preinst] %s", line)

			yield

			logger.info("Running postinst script")
			for line in run_package_script(opsi_package, unpack_dir / "OPSI" / "postinst", client_data_dir, env=env or {}):
				logger.info("[postinst] %s", line)

		def clean_up_products(product_id: str) -> None:
			product_idents = set()
			for product_on_depot in self.backend.productOnDepot_getObjects(productId=product_id):
				product_ident = f"{product_on_depot.productId};{product_on_depot.productVersion};{product_on_depot.packageVersion}"
				product_idents.add(product_ident)

			delete_products = {
				product
				for product in self.backend.product_getObjects(id=product_id)
				if product.getIdent(returnType="unicode") not in product_idents
			}

			if delete_products:
				self.backend.product_deleteObjects(delete_products)

		def roll_back_product_on_depot(
			product_on_depot: ProductOnDepot,
			previous_product_on_depot: ProductOnDepot | None,
			previous_property_states: list[ProductPropertyState],
		) -> None:
			"""Restore the product on the depot and its property states as they were before the installation."""
			product_id = product_on_depot.getProductId()
			depot_id = product_on_depot.getDepotId()
			logger.notice("Installation error. Rolling back product '%s' on depot '%s'", product_id, depot_id)
			if previous_product_on_depot:
				self.backend.productOnDepot_createObjects(previous_product_on_depot)
			else:
				self.backend.productOnDepot_deleteObjects(product_on_depot)

			property_states = self.backend.productPropertyState_getObjects(productId=product_id, objectId=depot_id)
			if property_states:
				self.backend.productPropertyState_deleteObjects(property_states)
			if previous_property_states:
				self.backend.productPropertyState_createObjects(previous_property_states)

			# Removes the product version of the failed installation if no other depot uses it
			clean_up_products(product_id)

		def update_product_icons(product: Product, product_icons: list[ProductIcon]) -> None:
			# Icons are optional, a failure must never abort the installation of the package.
			try:
				if not self.backend.get_method_interface("productIcon_createObjects"):
					if product_icons:
						logger.warning("The config server does not support product icons, ignoring the icon of product %s", product)
					return

				current_icons = {
					icon.getIdent(): icon
					for icon in self.backend.productIcon_getObjects(
						attributes=["hash"],
						productId=product.getId(),
						productVersion=product.getProductVersion(),
						packageVersion=product.getPackageVersion(),
					)
				}
				new_icons = {icon.getIdent(): icon for icon in product_icons}

				obsolete_icons = [icon for ident, icon in current_icons.items() if ident not in new_icons]
				if obsolete_icons:
					logger.info("Deleting icons of product %s that are not part of the package: %s", product, obsolete_icons)
					self.backend.productIcon_deleteObjects(obsolete_icons)

				changed_icons = [
					icon
					for ident, icon in new_icons.items()
					if ident not in current_icons or current_icons[ident].getHash() != icon.getHash()
				]
				if changed_icons:
					logger.info("Storing icons of product %s: %s", product, changed_icons)
					self.backend.productIcon_createObjects(changed_icons)
			except Exception as err:
				logger.warning("Failed to update the icons of product %s: %s", product, err, exc_info=True)

		def clean_up_product_property_states(
			product_properties: list[ProductProperty], depot_id: str, product_on_depot: ProductOnDepot
		) -> None:
			product_properties_to_cleanup = {}
			for product_property in product_properties:
				if product_property.editable or not product_property.possibleValues:
					continue
				product_properties_to_cleanup[product_property.propertyId] = product_property

			if product_properties_to_cleanup:
				client_ids = {
					client_to_depot["clientId"] for client_to_depot in self.backend.configState_getClientToDepotserver(depotIds=depot_id)
				}

				if client_ids:
					delete_product_property_states = []
					update_product_property_states = []
					states = self.backend.productPropertyState_getObjects(
						objectId=client_ids,
						productId=product_on_depot.getProductId(),
						propertyId=list(product_properties_to_cleanup.keys()),
					)

					for product_property_state in states:
						changed = False
						new_values = []
						for value in product_property_state.values:
							product_property = product_properties_to_cleanup[product_property_state.propertyId]
							if value in (product_property.possibleValues or []):
								new_values.append(value)
								continue

							if product_property.getType() == "BoolProductProperty" and to_bool(value) in (
								product_property.possibleValues or []
							):
								new_values.append(to_bool(value))
								changed = True
								continue

							if product_property.getType() == "UnicodeProductProperty":
								new_value = None
								for possible_value in product_property.possibleValues or []:
									if to_string_lower(possible_value) == to_string_lower(value):
										new_value = possible_value
										break

								if new_value is not None:
									new_values.append(new_value)
									changed = True
									continue

							changed = True

						if changed:
							if not new_values:
								logger.debug("Properties changed: marking productPropertyState %s for deletion", product_property_state)
								delete_product_property_states.append(product_property_state)
							else:
								product_property_state.setValues(new_values)
								logger.debug("Properties changed: marking productPropertyState %s for update", product_property_state)
								update_product_property_states.append(product_property_state)

					if delete_product_property_states:
						self.backend.productPropertyState_deleteObjects(delete_product_property_states)
					if update_product_property_states:
						self.backend.productPropertyState_updateObjects(update_product_property_states)

		def copy_server_data(server_data: Path) -> None:
			prohibited_files = []
			for source in (server_data).rglob("*"):
				if source.is_dir():
					continue
				# Copy .../SERVER_DATA/tmp/foo/bar to /tmp/foo/bar
				destination = Path("/") / source.relative_to(server_data)
				if destination.parents[0] == Path("/tftpboot"):
					destination = Path(BOOT_DIR) / destination.relative_to(destination.parents[0])

				allowed = False
				for allowed_dir in ALLOWED_SERVER_DATA:
					if destination.is_relative_to(allowed_dir):
						allowed = True
						destination.parent.mkdir(exist_ok=True, parents=True)
						logger.debug("Copying %s to %s", source, destination)
						shutil.copy(source, destination)
						break
				if not allowed:
					prohibited_files.append(str(destination))
			if prohibited_files:
				logger.warning(
					"Package SERVER_DATA contains prohibited files: %s, allowed destinations are: %s",
					", ".join(prohibited_files),
					", ".join([str(a) for a in ALLOWED_SERVER_DATA]),
				)

		logger.info("=================================================================================================")
		if force_product_id:
			force_product_id = to_product_id(force_product_id)
			logger.notice("Installing package file '%s' as '%s' on depot '%s'", filename, force_product_id, self._depot_id)
		else:
			logger.notice("Installing package file '%s' on depot '%s'", filename, self._depot_id)

		try:
			filename = to_filename(filename)
			force = to_bool(force)
			property_default_values = to_dict(property_default_values) or {}
			for property_id in property_default_values:
				if property_default_values[property_id] is None:
					property_default_values[property_id] = []

			if not os.path.isfile(filename):
				raise BackendIOError(f"Package file '{filename}' does not exist or can not be accessed.")
			if not os.access(filename, os.R_OK):
				raise BackendIOError(f"Read access denied for package file '{filename}'")

			filename = stage_and_verify_package_signature(filename, temp_dir)

			try:
				with get_opsi_package(filename, temp_dir, force_product_id) as (opsi_package, tmp_unpack_dir):
					product = opsi_package.product
					product_id = product.getId()
					if not product_id:
						raise BackendIOError(f"Cannot extract product from {filename}")
					old_product_version = ""
					old_package_version = ""
					try:
						product_on_depot = self.backend.productOnDepot_getObjects(depotId=self._depot_id, productId=product_id)[0]
						old_product_version = product_on_depot.getProductVersion()
						old_package_version = product_on_depot.getPackageVersion()
					except Exception as err:
						logger.debug(err)

					logger.info("Creating product in backend")
					self.backend.product_createObjects(product)
					product_path = Path(DEPOT_DIR) / product_id
					product_boot_path = Path(PRODUCT_BOOT_DIR) / product_id

					client_data = DirectoryReplacement(product_path)
					boot_data = DirectoryReplacement(product_boot_path)
					with (
						lock_product(product, self._depot_id, force, (client_data, boot_data)) as product_on_depot,
						client_data,
						boot_data,
					):
						logger.info("Checking package dependencies")
						self.check_dependencies(opsi_package)

						env = {
							"DEPOT_ID": self._depot_id,
							"OLD_PRODUCT_VERSION": old_product_version,
							"OLD_PACKAGE_VERSION": old_package_version,
							"BOOT_DIR": BOOT_DIR,
						}
						with run_package_scripts(opsi_package, tmp_unpack_dir, product_path, env=env):
							logger.info("Replacing client-data dir")
							# Packages may contain no CLIENT_DATA (e.g. BOOT only), the product dir is then empty
							(tmp_unpack_dir / "CLIENT_DATA").mkdir(exist_ok=True)
							client_data.replace(tmp_unpack_dir / "CLIENT_DATA")

							if (tmp_unpack_dir / "BOOT").is_dir():
								logger.info("Replacing boot dir '%s'", product_boot_path)
								product_boot_path.parent.mkdir(parents=True, exist_ok=True)
								boot_data.replace(tmp_unpack_dir / "BOOT")
							else:
								# Boot files are bound to the package version. SERVER_DATA is copied afterwards.
								logger.info("Package has no BOOT dir, removing boot dir '%s'", product_boot_path)
								boot_data.remove()

							if (tmp_unpack_dir / "SERVER_DATA").exists():
								logger.info("Unpacking SERVER_DATA")
								copy_server_data(tmp_unpack_dir / "SERVER_DATA")

							logger.info("Updating product dependencies of product %s", product)
							current_product_dependencies = {}
							for product_dependency in self.backend.productDependency_getObjects(
								productId=product_id, productVersion=product.getProductVersion(), packageVersion=product.getPackageVersion()
							):
								ident = product_dependency.getIdent(returnType="unicode")
								current_product_dependencies[ident] = product_dependency

							product_dependencies = []
							for product_dependency in opsi_package.product_dependencies:
								if force_product_id:
									product_dependency.productId = product_id

								ident = product_dependency.getIdent(returnType="unicode")
								current_product_dependencies.pop(ident, None)
								product_dependencies.append(product_dependency)

							self.backend.productDependency_createObjects(product_dependencies)
							if current_product_dependencies:
								self.backend.productDependency_deleteObjects(list(current_product_dependencies.values()))

							logger.info("Updating product properties of product %s", product)
							current_product_properties = {}
							product_properties = []
							for product_property in self.backend.productProperty_getObjects(
								productId=product_id, productVersion=product.getProductVersion(), packageVersion=product.getPackageVersion()
							):
								ident = product_property.getIdent(returnType="unicode")
								current_product_properties[ident] = product_property

							for product_property in opsi_package.product_properties:
								if force_product_id:
									product_property.productId = product_id

								ident = product_property.getIdent(returnType="unicode")
								current_product_properties.pop(ident, None)
								product_properties.append(product_property)
							self.backend.productProperty_createObjects(product_properties)

							for product_property in product_properties:
								# Adjust property default values
								if product_property.editable or not product_property.possibleValues:
									continue

								new_values = [
									value
									for value in property_default_values.get(product_property.propertyId, [])
									if value in product_property.possibleValues
								]
								if not new_values and product_property.defaultValues:
									new_values = product_property.defaultValues
								property_default_values[product_property.propertyId] = new_values

							if current_product_properties:
								self.backend.productProperty_deleteObjects(list(current_product_properties.values()))

							logger.info("Deleting product property states of product %s on depot '%s'", product_id, self._depot_id)
							pp_states = self.backend.productPropertyState_getObjects(productId=product_id, objectId=self._depot_id)
							if pp_states:
								self.backend.productPropertyState_deleteObjects(pp_states)

							logger.info("Deleting not needed property states of product %s", product_id)
							product_property_states = self.backend.productPropertyState_getObjects(productId=product_id)
							base_properties = self.backend.productProperty_getObjects(productId=product_id)

							product_property_ids = None
							product_property_states_to_delete = None
							product_property_ids = [product_property.propertyId for product_property in base_properties]
							product_property_states_to_delete = [
								pp_state for pp_state in product_property_states if pp_state.propertyId not in product_property_ids
							]
							logger.debug("Following productPropertyStates are marked to delete: '%s'", product_property_states_to_delete)
							if product_property_states_to_delete:
								self.backend.productPropertyState_deleteObjects(product_property_states_to_delete)

							logger.info("Setting product property states in backend")
							product_property_states = [
								ProductPropertyState(
									productId=product_id,
									propertyId=productProperty.propertyId,
									objectId=self._depot_id,
									values=productProperty.defaultValues,
								)
								for productProperty in product_properties
							]

							for product_property_state in product_property_states:
								if product_property_state.propertyId in property_default_values:
									try:
										product_property_state.setValues(property_default_values[product_property_state.propertyId])
									except Exception as err:
										logger.error(
											"Failed to set default values to %s for productPropertyState %s: %s",
											property_default_values[product_property_state.propertyId],
											product_property_state,
											err,
										)
							self.backend.productPropertyState_createObjects(product_property_states)

							logger.info("Updating icons of product %s", product)
							update_product_icons(product, opsi_package.product_icons)

						if product.getType() == "NetbootProduct":
							logger.debug("Not creating package content file for NetbootProduct")
						elif suppress_package_content_file_generation:
							logger.debug("Suppressed generation of package content file")
						else:
							# Symlinks are currently not supported on client side
							create_package_content_file(product_path, links_as_links=False)
						set_rights(product_path)

						# Last step, the installation time is not restored if the installation is rolled back
						logger.debug("Updating installation time of product %r on depot %r", product_id, self._depot_id)
						self.backend.productOnDepot_updateInstallationTime(
							productId=product_id,
							productVersion=product.getProductVersion(),
							packageVersion=product.getPackageVersion(),
							depotId=self._depot_id,
						)

				clean_up_products(product_on_depot.productId)
				clean_up_product_property_states(product_properties, self._depot_id, product_on_depot)
			except Exception as err:
				logger.debug("Failed to install the package %s", filename)
				logger.debug(err, exc_info=True)
				raise
		except Exception as err:
			logger.error(err, exc_info=True)
			raise BackendError(f"Failed to install package '{filename}' on depot '{self._depot_id}': {err}") from err

	def uninstall_package(self, product_id: str, force: bool = False, delete_files: bool = True) -> None:
		logger.info("=================================================================================================")
		logger.notice("Uninstalling product '%s' on depot '%s'", product_id, self._depot_id)
		try:
			product_id = to_product_id(product_id)
			force = to_bool(force)
			delete_files = to_bool(delete_files)
			allow_remove_used = True
			try:
				allow_remove_used = to_bool(self.backend.config_getObjects(id="allow_to_remove_package_in_use")[0].getDefaultValues()[0])
			except IndexError:
				pass

			client_ids = [
				clientToDepot["clientId"] for clientToDepot in self.backend.configState_getClientToDepotserver(depotIds=[self._depot_id])
			]
			if client_ids:
				product_on_clients = self.backend.productOnClient_getObjects(productId=product_id, clientId=client_ids)
				if product_on_clients:
					update_product_on_clients = []
					installed = 0
					action_requests = 0
					for poc in product_on_clients:
						if poc.installationStatus == "installed":
							installed += 1
						if poc.actionRequest and poc.actionRequest != "none":
							action_requests += 1
							if allow_remove_used:
								poc.setActionRequest("none")
								update_product_on_clients.append(poc)

					if update_product_on_clients:
						self.backend.productOnClient_updateObjects(update_product_on_clients)

					if not allow_remove_used and (installed > 0 or action_requests > 0):
						logger.notice(
							"Product '%s' currently installed on %d clients, action requests set on %d clients",
							product_id,
							installed,
							action_requests,
						)
						if not force:
							raise BackendReferentialIntegrityError(
								f"Product '{product_id}' currently installed on {installed} clients "
								f"action requests set on {action_requests} clients, use argument 'force' to ignore"
							)
						logger.warning(
							"Uninstall of product '%s' forced which is installed on %d clients, action requests set on %d clients",
							product_id,
							installed,
							action_requests,
						)

			product_on_depots = self.backend.productOnDepot_getObjects(depotId=self._depot_id, productId=product_id)
			try:
				product_on_depot = product_on_depots[0]
			except IndexError as err:
				raise BackendBadValueError(f"Product '{product_id}' is not installed on depot '{self._depot_id}'") from err

			if product_on_depot.getLocked():
				logger.notice("Product '%s' currently locked on depot '%s'", product_id, self._depot_id)
				if not force:
					raise BackendTemporaryError(
						f"Product '{product_id}' currently locked on depot '{self._depot_id}', use argument 'force' to ignore"
					)
				logger.warning("Uninstall of locked product '%s' forced", product_id)

			logger.notice("Locking product '%s' on depot '%s'", product_id, self._depot_id)
			product_on_depot.setLocked(True)
			self.backend.productOnDepot_updateObject(product_on_depot)

			logger.debug("Deleting product '%s'", product_id)

			if delete_files:
				for element in os.listdir(DEPOT_DIR):
					if element.lower() == product_id.lower():
						client_data_dir = os.path.join(DEPOT_DIR, element)
						logger.info("Deleting client data dir '%s'", client_data_dir)
						shutil.rmtree(client_data_dir)

				product_boot_path = Path(PRODUCT_BOOT_DIR) / product_id
				if product_boot_path.is_dir():
					logger.info("Deleting boot dir '%s'", product_boot_path)
					shutil.rmtree(product_boot_path)

			self.backend.productOnDepot_deleteObjects(product_on_depot)
			self._reset_cache_requests(product_id, client_ids)
		except Exception as err:
			logger.error(err, exc_info=True)
			raise BackendError(f"Failed to uninstall product '{product_id}' on depot '{self._depot_id}': {err}") from err

	def _reset_cache_requests(self, product_id: str, client_ids: list[str]) -> None:
		"""
		Reset pending pre-cache requests for a product that has been removed from the depot.

		The product is gone, so the request cannot be fulfilled any more. A pending request does not prevent the removal.
		This is a cleanup after the package has been removed, errors must not fail the removal.
		"""
		if not client_ids:
			return
		try:
			product_on_clients = self.backend.productOnClient_getObjects(
				attributes=["cacheRequest"], productId=product_id, clientId=client_ids, cacheRequest="cache"
			)
			if not product_on_clients:
				return
			logger.notice("Resetting pre-cache request of product '%s' on %d clients", product_id, len(product_on_clients))
			# Only the request is written, an update with the complete objects could overwrite newer values of other attributes
			self.backend.productOnClient_updateObjects(
				[
					ProductOnClient(
						productId=product_on_client.productId,
						productType=product_on_client.productType,
						clientId=product_on_client.clientId,
						cacheRequest="none",
					)
					for product_on_client in product_on_clients
				]
			)
		except Exception as err:
			logger.error("Failed to reset pre-cache requests of product '%s': %s", product_id, err, exc_info=True)

	def check_dependencies(self, opsi_package: OpsiPackage) -> None:
		for dependency in opsi_package.package_dependencies:
			product_on_depots = self.backend.productOnDepot_getObjects(
				depotId=self._depot_id,
				productId=dependency.package,
			)
			if not product_on_depots:
				raise BackendUnaccomplishableError(f"Dependent package '{dependency.package}' not installed")

			if not dependency.version:
				logger.info("Fulfilled product dependency '%s'", dependency)
				continue

			product_on_depot = product_on_depots[0]
			available_version = product_on_depot.getProductVersion() + "-" + product_on_depot.getPackageVersion()

			if compare_versions(available_version, dependency.condition or "==", dependency.version):  # ty: ignore[invalid-argument-type]
				logger.info("Fulfilled package dependency %s (available version: %s)", dependency, available_version)
			else:
				raise BackendUnaccomplishableError(f"Unfulfilled package dependency {dependency} (available version: {available_version})")
