# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
webdav tests
"""

import os
import random
import re
import shutil
from collections.abc import Generator
from pathlib import Path
from string import ascii_letters
from typing import BinaryIO
from unittest.mock import patch

import pytest
from opsi.crypt.hash import hash_password
from opsi.opsi.service.model.object import OpsiClient, User
from pyzsync import (
	CaseInsensitiveDict,
	HTTPPatcher,
	Patcher,
	PatchInstruction,
	create_zsync_file,
	get_patch_instructions,
	patch_file,
	read_zsync_file,
)
from wsgidav.dav_error import DAVError

from opsiconfd.application.webdav import OpsiconfdFilesystemProvider, webdav_setup
from opsiconfd.config import DEPOT_DIR, PRODUCT_BOOT_DIR, PUBLIC_DIR, REPOSITORY_DIR, WORKBENCH_DIR, get_depotserver_id

from .utils import (  # noqa: F401
	ADMIN_PASS,
	ADMIN_USER,
	OpsiconfdTestClient,
	UnprotectedBackend,
	app,
	backend,
	clean_mysql,
	clean_redis,
	config,
	get_config,
	get_opsi_config,
	test_client,
)


def test_webdav_setup() -> None:
	webdav_setup(app)


def test_options_request_for_index(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	# Windows WebDAV client send OPTIONS request for /
	res = test_client.request(method="OPTIONS", url="/")
	assert res.status_code == 200
	assert res.headers["Allow"] == "OPTIONS, GET, HEAD"


@pytest.mark.parametrize(
	"path, status_code",
	(
		("/dav", 207),
		("/dav/depot", 207),
		("/dav/boot", 207),
		("/dav/workbench", 207),
		("/dav/repository", 207),
		("/dav/public", 207),
		("/depot", 207),
		("/boot", 207),
		("/workbench", 207),
		("/repository", 207),
		("/public", 207),
		("/", 405),
		("/static", 405),
	),
)
def test_webdav_propfind(test_client: OpsiconfdTestClient, path: str, status_code: int) -> None:  # noqa: F811
	res = test_client.request(
		method="PROPFIND",
		url=path,
		content=b'<?xml version="1.0" encoding="utf-8" ?>\n <D:propfind xmlns:D="DAV:">\n  <D:prop>\n<D:resourcetype/>\n<D:getcontentlength/>\n  </D:prop>\n </D:propfind>',
		auth=(ADMIN_USER, ADMIN_PASS),
	)
	assert res.status_code == status_code
	if status_code == 207:
		assert re.match(r"""<\?xml version=["']1\.0["'] encoding=["']utf-8["']\s*\?>""", res.text, re.IGNORECASE)


def test_webdav_upload_download_delete_with_special_chars(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	size = 1 * 1024 * 1024
	rand_bytes = ("".join(random.choice(ascii_letters) for i in range(size))).encode("ascii")
	rand_fn = "".join(random.choice(ascii_letters) for i in range(5))
	filename = f"陰陽_üß{rand_fn}.bin"
	url = f"/repository/{filename}"

	headers = {"Content-Type": "binary/octet-stream", "Content-Length": str(size)}
	res = test_client.put(url=url, headers=headers, content=rand_bytes)
	assert res.status_code == 201

	assert os.path.exists(os.path.join("/var/lib/opsi/repository", filename))

	headers = {"Content-Type": 'text/xml; charset="utf-8"'}
	res = test_client.request(
		method="LOCK",
		url=url,
		headers=headers,
		content="""<?xml version="1.0" encoding="utf-8" ?>
			<lockinfo xmlns="DAV:">
				<lockscope><exclusive/></lockscope>
				<locktype><write/></locktype>
				<owner>
					<href>http://www.example.com/contact.html</href>
				</owner>
			</lockinfo>
		""",
	)

	assert res.status_code == 200
	match = re.search(r"opaquelocktoken:\s*([0-9a-fxA-F]+)\s*<", res.text)
	assert match
	lock_token = match.group(1)

	headers = {"Lock-Token": f"<opaquelocktoken:{lock_token}>"}
	res = test_client.request(method="UNLOCK", url=url, headers=headers)
	assert res.status_code == 204

	res = test_client.get(url=url)
	res.raise_for_status()
	assert rand_bytes == res.content

	res = test_client.delete(url=url)
	res.raise_for_status()


def test_webdav_auth(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	url = "/repository/test_file.bin"
	res = test_client.get(url=url)
	assert res.status_code == 401


def test_client_permission(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	client_id = "webdavtest.uib.local"
	client_key = "af521906af3c4666bed30a1774639ff8"
	rpc = {"id": 1, "method": "host_createOpsiClient", "params": [client_id, client_key]}
	resp = test_client.post("/rpc", json=rpc, auth=(ADMIN_USER, ADMIN_PASS))
	assert resp.status_code == 200
	res = resp.json()
	assert res.get("error") is None
	test_client.reset_cookies()

	size = 1024
	data = ("".join(random.choice(ascii_letters) for i in range(size))).encode("ascii")
	headers = {"Content-Type": "binary/octet-stream", "Content-Length": str(size)}
	for prefix in ("", "/dav"):
		for path in ("workbench", "repository", "depot", "boot"):
			url = f"{prefix}/{path}/test_file_client.bin"

			res = test_client.put(url=url, content=data, headers=headers, auth=(ADMIN_USER, ADMIN_PASS))
			assert res.status_code in (201, 204)
			test_client.reset_cookies()

			res = test_client.put(url=url, auth=(client_id, client_key))
			assert res.status_code == 401

			res = test_client.get(url=url, auth=(client_id, client_key))
			assert res.status_code == (200 if path in ("depot", "boot") else 401)

			res = test_client.delete(url=url, auth=(client_id, client_key))
			assert res.status_code == 401
			test_client.reset_cookies()

			res = test_client.delete(url=url, auth=(ADMIN_USER, ADMIN_PASS))
			assert res.status_code == 204

			test_client.post(url="/admin/unblock-all")
			test_client.reset_cookies()

	rpc = {"id": 1, "method": "host_delete", "params": [client_id]}
	res = test_client.post("/rpc", json=rpc, auth=(ADMIN_USER, ADMIN_PASS))
	assert res.status_code == 200


def test_webdav_new_folder_and_file_permissions(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	base_dir = "/var/lib/opsi/repository"
	new_dirname = "new_dir"
	new_filename = "new_file.txt"

	abs_new_dir = os.path.join(base_dir, new_dirname)
	abs_new_file = os.path.join(abs_new_dir, new_filename)

	if os.path.exists(abs_new_dir):
		shutil.rmtree(abs_new_dir)

	try:
		url = f"/repository/{new_dirname}"
		res = test_client.request(method="MKCOL", url=url)
		# print(res.status_code, res.text)
		assert res.status_code == 201
		assert os.stat(abs_new_dir).st_mode & 0o777 == 0o770

		url = f"/repository/{new_dirname}/{new_filename}"
		headers = {"Content-Type": "binary/octet-stream", "Content-Length": "0"}
		res = test_client.put(url=url, headers=headers, content=b"")
		assert os.stat(abs_new_file).st_mode & 0o777 == 0o660
	finally:
		if os.path.exists(abs_new_dir):
			shutil.rmtree(abs_new_dir)


@pytest.mark.parametrize(
	"filename, path, exception",
	(
		("/filename.txt", "/filename.TXT", None),
		("/outside.root", "../outside.root", DAVError),
		("/tEsT/TesT2/fileNaME1.TXt", "/test/test2/filename1.txt", None),
		("/Test/test/filename1.bin", "/test/teST/fileName1.bin", None),
		("/tEßT/TäsT2/陰陽_Üß.TXt", "/tEßT/täsT2/陰陽_üß.txt", None),
	),
)
def test_webdav_ignore_case_download(
	test_client: OpsiconfdTestClient,  # noqa: F811
	filename: str,
	path: str,
	exception: type[Exception],
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	base_dir = "/var/lib/opsi/depot"
	directory, filename = filename.rsplit("/", 1)
	directory = directory.strip("/")
	abs_dir = os.path.join(base_dir, directory)
	abs_filename = os.path.join(abs_dir, filename)

	prov = OpsiconfdFilesystemProvider(base_dir, fs_opts={"ignore_case": True})

	if directory:
		os.makedirs(abs_dir)
	try:
		with open(abs_filename, "w", encoding="utf-8") as file:
			file.write(filename)

		if exception:
			with pytest.raises(exception):
				prov._loc_to_file_path(path)
		else:
			file_path = prov._loc_to_file_path(path)
			assert file_path == f"{base_dir}/{directory + '/' if directory else ''}{filename}"

		url = f"/depot/{path}"
		res = test_client.get(url=url)
		if exception:
			assert res.status_code == 404
		else:
			res.raise_for_status()
			assert res.content.decode("utf-8") == filename
	finally:
		if directory:
			shutil.rmtree(os.path.join(base_dir, directory.split("/")[0]))
		else:
			os.unlink(abs_filename)


def test_webdav_symlink(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	base_dir = Path("/var/lib/opsi/depot/symlink_test")
	base_dir.mkdir(parents=True)
	try:
		test_dir = Path(base_dir / "testdir")
		test_dir.mkdir()
		test_file = Path(test_dir / "testfile.txt")
		test_file.write_bytes(b"opsi")
		Path(base_dir / "test_link_file").symlink_to(test_file)
		Path(base_dir / "test_link_dir").symlink_to(test_dir)
		for path in (
			"/depot/symlink_test/testdir/testfile.txt",
			"/depot/symlink_test/test_link_file",
			"/depot/symlink_test/test_link_dir/testfile.txt",
			"/dav/depot/symlink_test/testdir/testfile.txt",
			"/dav/depot/symlink_test/test_link_file",
			"/dav/depot/symlink_test/test_link_dir/testfile.txt",
		):
			res = test_client.get(url=path)
			res.raise_for_status()
			assert res.content == b"opsi"

		forbidden_file = Path("/etc/shadow")
		Path(base_dir / "forbidden_link").symlink_to(forbidden_file)
		for path in (
			"/depot/symlink_test/forbidden_link",
			"/dav/depot/symlink_test/forbidden_link",
		):
			res = test_client.get(url=path)
			assert res.status_code == 403
	finally:
		if base_dir.exists():
			shutil.rmtree(base_dir)


def test_webdav_loc_to_file_path_ignore_case_new_file(tmp_path: Path) -> None:
	(tmp_path / "foo").mkdir()
	prov = OpsiconfdFilesystemProvider(str(tmp_path), fs_opts={"ignore_case": True})
	root = tmp_path.resolve()
	# Existing directory with different case, new file name
	assert prov._loc_to_file_path("/FOO/New.txt") == f"{root}/foo/New.txt"
	# File in path instead of directory
	(tmp_path / "foo" / "file.txt").write_text("x")
	assert prov._loc_to_file_path("/foo/file.txt/sub") == f"{root}/foo/file.txt/sub"


def test_webdav_loc_to_file_path_invalid(tmp_path: Path) -> None:
	prov = OpsiconfdFilesystemProvider(str(tmp_path), fs_opts={"ignore_case": True})
	for path in ("/../outside", "/foo/../../outside", "/foo\x00bar"):
		with pytest.raises(DAVError):
			prov._loc_to_file_path(path)


def test_webdav_virtual_folder(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	res = test_client.get(url="/dav")
	assert res.status_code == 200

	assert "/depot" in res.text
	assert "/boot" in res.text
	assert "/public" in res.text
	assert "/repository" in res.text
	assert "/workbench" in res.text


def test_webdav_setup_exception(backend: UnprotectedBackend) -> None:  # noqa: F811
	host = backend.host_getObjects(type="OpsiDepotserver", id=get_depotserver_id())[0]
	repo_url = host.getRepositoryLocalUrl()
	depot_url = host.getDepotLocalUrl()
	workbench_url = host.getWorkbenchLocalUrl()
	with patch("opsiconfd.auth.shares.PUBLIC_DIR", "/file/not/found"):
		try:
			host.setRepositoryLocalUrl("file:///not/found")
			host.setDepotLocalUrl("file:///not/found")
			host.setWorkbenchLocalUrl("file:///not/found")
			webdav_setup(app)
		finally:
			host.setRepositoryLocalUrl(repo_url)
			host.setDepotLocalUrl(depot_url)
			host.setWorkbenchLocalUrl(workbench_url)


def test_repository_zsync(test_client: OpsiconfdTestClient, tmp_path: Path) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)

	class TestHTTPPatcher(HTTPPatcher):
		test_client: OpsiconfdTestClient

		def _send_request(self) -> tuple[int, CaseInsensitiveDict]:
			self._response = self.test_client.request("GET", self._url.path, headers=self._headers)
			return self._response.status_code, CaseInsensitiveDict(dict(self._response.headers))

		def _read_response_data(self, size: int | None = None) -> bytes:
			if not size:
				size = len(self._response._content)
			data = self._response._content[:size]
			self._response._content = self._response._content[size:]
			return data

	remote_file = Path("/var/lib/opsi/repository/remote")
	remote_zsync_file = Path("/var/lib/opsi/repository/remote.zsync")
	local_file = tmp_path / "local"
	local_file_bak = tmp_path / "local.bak"

	block_count = 10
	block_size = 2048
	with open(remote_file, "wb") as rfile, open(local_file, "wb") as lfile:
		for block_id in range(block_count):
			block_data = random.randbytes(int(block_size / 2) if block_id == block_count - 1 else block_size)
			rfile.write(block_data)
			if block_id in (1, 2, 3, 7):
				lfile.write(block_data)

	shutil.copy(local_file, local_file_bak)
	create_zsync_file(remote_file, remote_zsync_file, legacy_mode=False)
	zsync_info = read_zsync_file(remote_zsync_file)
	zsync_info.seq_matches = 1
	instructions = get_patch_instructions(zsync_info, local_file)

	http_patcher: HTTPPatcher | None = None

	def patcher_factory(instructions: list[PatchInstruction], target_file: BinaryIO) -> Patcher:
		nonlocal http_patcher
		http_patcher = TestHTTPPatcher(
			instructions=instructions, target_file=target_file, url="https://localhost:4447/repository/remote", max_ranges_per_request=1
		)
		http_patcher.test_client = test_client
		return http_patcher

	sha256 = patch_file(local_file, instructions, patcher_factory, return_hash="sha256")
	assert remote_file.stat().st_size == local_file.stat().st_size
	assert sha256 == zsync_info.sha256
	assert remote_file.read_bytes() == local_file.read_bytes()


def test_webdav_range_requests(
	test_client: OpsiconfdTestClient,  # noqa: F811
) -> None:
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	filename = "pytest-test_webdav_range_requests.bin"
	test_file = Path("/var/lib/opsi/depot") / filename
	data = random.randbytes(10_000_000)
	with open(test_file, "wb") as file:
		file.write(data)
	try:
		url = f"/depot/{filename}"

		done = False
		req_number = 0
		while not done:
			req_number += 1
			start = 1024 * 1024 * req_number
			size = 1024 * 1024
			end = start + size - 1
			res = test_client.get(url=url, headers={"range": f"bytes={start}-{end}"})
			assert res.status_code == 206
			if end >= len(data) - 1:
				end = len(data) - 1
				size = end - start + 1
				done = True
			assert res.headers["Content-Range"] == f"bytes {start}-{end}/{len(data)}"
			body = res.read()
			assert len(body) == size
			assert body == data[start : end + 1]
	finally:
		test_file.unlink()


SHARE_NAMES = ("repository", "depot", "boot", "workbench", "public")
SHARE_DIRS = {
	"repository": REPOSITORY_DIR,
	"depot": DEPOT_DIR,
	"boot": PRODUCT_BOOT_DIR,
	"workbench": WORKBENCH_DIR,
	"public": PUBLIC_DIR,
}
SHARE_URL_FORMATS = ("/{share}", "/dav/{share}", "/dav/{SHARE}")
WEBDAV_TEST_FILE = "pytest-webdav-access.txt"
WEBDAV_TEST_PASSWORD = "securepassword"
FILE_ADMIN_GROUP = "opsi-file-admin-group"
FILE_READ_SHARES = {"depot", "boot", "public"}
# User -> shares that may be read
READ_ALLOWED = {
	"agent": FILE_READ_SHARES,
	"client": FILE_READ_SHARES,
	"admin": set(SHARE_NAMES),
	"admin_read_only": set(SHARE_NAMES),
	"admin_no_file_admin": set(SHARE_NAMES),
	"read_only": {"public"},
	"other": {"public"},
}
# User -> shares that may be written
WRITE_ALLOWED = {
	"admin": {"repository", "depot", "boot", "workbench"},
	"admin_no_file_admin": {"repository", "workbench"},
}


@pytest.fixture
def share_files() -> Generator[str]:
	paths = [Path(directory) / WEBDAV_TEST_FILE for directory in SHARE_DIRS.values()]
	for path in paths:
		path.write_text("test")
	try:
		yield WEBDAV_TEST_FILE
	finally:
		for path in paths:
			path.unlink(missing_ok=True)


@pytest.fixture
def webdav_users(backend: UnprotectedBackend) -> Generator[dict[str, tuple[str, str]]]:  # noqa: F811
	user_groups = {
		"agent": ["{agent}"],
		"admin": ["{admingroup}", FILE_ADMIN_GROUP],
		"admin_read_only": ["{admingroup}", "{readonly}", FILE_ADMIN_GROUP],
		"admin_no_file_admin": ["{admingroup}"],
		"read_only": ["{readonly}"],
		"other": ["other-group"],
	}
	backend.user_createObjects(
		[User(id=f"dav_{name}", passwordHash=hash_password(WEBDAV_TEST_PASSWORD), groups=groups) for name, groups in user_groups.items()]
	)
	client = OpsiClient(id="webdavaccess.uib.local", opsiHostKey="af521906af3c4666bed30a1774639ff8")
	assert client.opsiHostKey
	backend.host_createObjects([client])
	credentials = {name: (f"dav_{name}", WEBDAV_TEST_PASSWORD) for name in user_groups}
	credentials["client"] = (client.id, client.opsiHostKey)
	with (
		get_opsi_config(
			[
				{"category": "groups", "config": "admingroup", "value": "opsi-admin-group"},
				{"category": "groups", "config": "readonly", "value": "opsi-readonly-group"},
				{"category": "groups", "config": "fileadmingroup", "value": FILE_ADMIN_GROUP},
			]
		),
		get_config({"disabled_auth_methods": ["pam", "ldap", "saml"], "auth_allowed_groups": []}),
	):
		yield credentials


def _login_as(test_client: OpsiconfdTestClient, credentials: tuple[str, str] | None) -> None:  # noqa: F811
	test_client.reset_cookies()
	test_client.auth = credentials or ("", "")


def _share_url(url_format: str, share: str, path: str = "") -> str:
	return url_format.format(share=share, SHARE=share.upper()) + path


def _dav_listing(test_client: OpsiconfdTestClient, headers: dict[str, str] | None = None) -> set[str]:  # noqa: F811
	res = test_client.request(method="PROPFIND", url="/dav", headers={"Depth": "1", **(headers or {})})
	assert res.status_code == 207
	return set(re.findall(r"href>/dav/([^/<]+)/?</", res.text))


@pytest.mark.parametrize("user", tuple(READ_ALLOWED))
def test_webdav_share_access(
	test_client: OpsiconfdTestClient,  # noqa: F811
	webdav_users: dict[str, tuple[str, str]],
	share_files: str,
	user: str,
) -> None:
	_login_as(test_client, webdav_users[user])
	put_file = "pytest-webdav-access-put.txt"
	for share in SHARE_NAMES:
		for url_format in SHARE_URL_FORMATS:
			url = _share_url(url_format, share, f"/{share_files}")
			put_url = _share_url(url_format, share, f"/{put_file}")
			# Public share is read-only for everybody, the read-only provider answers 403
			denied = 403 if share == "public" else 401

			res = test_client.get(url)
			assert res.status_code == (200 if share in READ_ALLOWED[user] else 401), f"GET {url}"
			if share in READ_ALLOWED[user]:
				assert res.text == "test"

			if share in WRITE_ALLOWED.get(user, ()):
				res = test_client.put(put_url, content=b"put")
				assert res.status_code == 201, f"PUT {put_url}"
				assert (Path(SHARE_DIRS[share]) / put_file).read_bytes() == b"put"
				res = test_client.delete(put_url)
				assert res.status_code == 204, f"DELETE {put_url}"
				assert not (Path(SHARE_DIRS[share]) / put_file).exists()
				continue

			res = test_client.put(put_url, content=b"put")
			assert res.status_code == denied, f"PUT {put_url}"
			assert not (Path(SHARE_DIRS[share]) / put_file).exists()
			res = test_client.delete(url)
			assert res.status_code == denied, f"DELETE {url}"
			assert (Path(SHARE_DIRS[share]) / share_files).exists()


@pytest.mark.parametrize("url_format", SHARE_URL_FORMATS)
def test_webdav_share_access_not_authenticated(
	test_client: OpsiconfdTestClient,  # noqa: F811
	share_files: str,
	url_format: str,
) -> None:
	_login_as(test_client, None)
	for share in SHARE_NAMES:
		url = _share_url(url_format, share, f"/{share_files}")
		res = test_client.get(url)
		assert res.status_code == (200 if share == "public" else 401), f"GET {url}"
		res = test_client.put(_share_url(url_format, share, "/pytest-webdav-access-put.txt"), content=b"put")
		assert res.status_code == (403 if share == "public" else 401)
		assert not (Path(SHARE_DIRS[share]) / "pytest-webdav-access-put.txt").exists()


@pytest.mark.parametrize("path", ("/depotx/file", "/dav/depotx/file", "/dav//depot/file", "/dav/unknown/file"))
def test_webdav_similar_names_not_served(
	test_client: OpsiconfdTestClient,  # noqa: F811
	webdav_users: dict[str, tuple[str, str]],
	share_files: str,
	path: str,
) -> None:
	_login_as(test_client, webdav_users["client"])
	res = test_client.get(path)
	assert res.status_code == 401


@pytest.mark.parametrize("url_format", ("/depot/../repository/{f}", "/dav/depot/../repository/{f}"))
def test_webdav_path_traversal_client(
	test_client: OpsiconfdTestClient,  # noqa: F811
	webdav_users: dict[str, tuple[str, str]],
	share_files: str,
	url_format: str,
) -> None:
	_login_as(test_client, webdav_users["client"])
	res = test_client.get(url_format.format(f=share_files))
	assert res.status_code != 200
	assert res.text != "test"


@pytest.mark.parametrize("method", ("LOCK", "COPY", "MOVE"))
def test_webdav_client_write_methods_denied(
	test_client: OpsiconfdTestClient,  # noqa: F811
	webdav_users: dict[str, tuple[str, str]],
	share_files: str,
	method: str,
) -> None:
	_login_as(test_client, webdav_users["client"])
	headers = {"Destination": f"https://opsiserver:4447/depot/copy-{share_files}"}
	res = test_client.request(method=method, url=f"/depot/{share_files}", headers=headers)
	assert res.status_code == 401
	assert not (Path(DEPOT_DIR) / f"copy-{share_files}").exists()
	assert (Path(DEPOT_DIR) / share_files).exists()


def test_webdav_denied_does_not_reveal_existence(
	test_client: OpsiconfdTestClient,  # noqa: F811
	webdav_users: dict[str, tuple[str, str]],
	share_files: str,
) -> None:
	_login_as(test_client, webdav_users["client"])
	existing = test_client.get(f"/repository/{share_files}")
	missing = test_client.get("/repository/does-not-exist.txt")
	assert existing.status_code == missing.status_code == 401


def test_webdav_virtual_root_not_authenticated(test_client: OpsiconfdTestClient) -> None:  # noqa: F811
	_login_as(test_client, None)
	res = test_client.request(method="PROPFIND", url="/dav", headers={"Depth": "1"})
	assert res.status_code == 401


@pytest.mark.parametrize("user", tuple(READ_ALLOWED))
def test_webdav_virtual_root_listing(
	test_client: OpsiconfdTestClient,  # noqa: F811
	webdav_users: dict[str, tuple[str, str]],
	user: str,
) -> None:
	_login_as(test_client, webdav_users[user])
	assert _dav_listing(test_client) == READ_ALLOWED[user]


@pytest.mark.parametrize("user", ("client", "agent"))
def test_webdav_virtual_root_depth_infinity(
	test_client: OpsiconfdTestClient,  # noqa: F811
	webdav_users: dict[str, tuple[str, str]],
	share_files: str,
	user: str,
) -> None:
	_login_as(test_client, webdav_users[user])
	res = test_client.request(method="PROPFIND", url="/dav", headers={"Depth": "infinity"})
	assert res.status_code == 207
	assert "/dav/depot/" in res.text
	assert "/dav/repository" not in res.text
	assert "/dav/workbench" not in res.text


def test_webdav_virtual_root_public_folder_disabled(
	test_client: OpsiconfdTestClient,  # noqa: F811
	webdav_users: dict[str, tuple[str, str]],
) -> None:
	_login_as(test_client, webdav_users["admin"])
	with get_config({"disabled_features": ["public-folder"]}):
		assert _dav_listing(test_client) == set(SHARE_NAMES) - {"public"}
