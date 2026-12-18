# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
Tests for the import of kiosk icons
"""

from __future__ import annotations

import os
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from opsi.opsi.package import PRODUCT_ICON_MAX_SIZE, ProductIconError, get_png_info
from opsi.opsi.service.model.object import ProductIcon
from PIL import Image

from opsiconfd.setup.kiosk_icons import (
	KIOSK_ICON_DIRS,
	convert_image_to_product_icon_png,
	import_kiosk_icons,
	read_icons_list,
)

from .utils import make_png

WINDOWS_DIR, LINUX_DIR, MACOS_DIR, LEGACY_DIR = KIOSK_ICON_DIRS


def save_image(path: Path, size: tuple[int, int], image_format: str, mode: str = "RGB", color: Any = (200, 10, 10)) -> Path:
	Image.new(mode, size, color).save(path, format=image_format)
	return path


def write_icons(depot: Path, icons_dir: str, entries: dict[str, str], files: dict[str, bytes] | None = None) -> Path:
	directory = depot / icons_dir
	directory.mkdir(parents=True)
	(directory / "IconsList.txt").write_text("".join(f"{key}={value}\n" for key, value in entries.items()), encoding="utf-8")
	for name, data in (files or {}).items():
		(directory / name).write_bytes(data)
	return directory


def make_backend(products: list[tuple[str, str, str]], icons: list[tuple[str, str, str]] | None = None) -> MagicMock:
	backend = MagicMock()
	backend.product_getIdents.return_value = [{"id": pid, "productVersion": ver, "packageVersion": pkg} for pid, ver, pkg in products]
	backend.productIcon_getObjects.return_value = [
		ProductIcon(productId=pid, productVersion=ver, packageVersion=pkg, variant="default", mediaType="image/png")
		for pid, ver, pkg in icons or []
	]
	return backend


def created_icons(backend: MagicMock) -> dict[tuple[str, str, str], ProductIcon]:
	if not backend.productIcon_createObjects.called:
		return {}
	return {(icon.productId, icon.productVersion, icon.packageVersion): icon for icon in backend.productIcon_createObjects.call_args[0][0]}


def test_read_icons_list_parses_entries_and_ignores_invalid_ones(tmp_path: Path) -> None:
	directory = tmp_path / "icons"
	directory.mkdir()
	for name in ("a.png", "b.png", "c.png"):
		(directory / name).write_bytes(b"x")
	(directory / "outside.png").write_bytes(b"x")
	(directory / "link.png").symlink_to(tmp_path / "secret.png")
	(tmp_path / "secret.png").write_bytes(b"x")
	(directory / "IconsList.txt").write_bytes(
		"\ufeffProduct-A=a.png\nproduct-b = b.png \nshared=c.png\nSHARED2=C.PNG\nmissing=nofile.png\n"
		"traversal=../secret.png\nabsolute=/etc/passwd\nlink=link.png\nno separator\n=a.png\nempty=\nwin=sub\\a.png\n".encode()
	)

	result = read_icons_list(directory)

	assert result == {
		"product-a": (directory / "a.png").resolve(),
		"product-b": (directory / "b.png").resolve(),
		"shared": (directory / "c.png").resolve(),
	}


def test_read_icons_list_returns_empty_without_list(tmp_path: Path) -> None:
	assert read_icons_list(tmp_path) == {}


def test_read_icons_list_ignores_line_that_raises(tmp_path: Path) -> None:
	(tmp_path / "ok.png").write_bytes(b"x")
	(tmp_path / "IconsList.txt").write_text("bad=a\0b.png\nok=ok.png\n", encoding="utf-8")

	assert read_icons_list(tmp_path) == {"ok": (tmp_path / "ok.png").resolve()}


def test_read_icons_list_ignores_unreadable_list(tmp_path: Path) -> None:
	(tmp_path / "IconsList.txt").mkdir()
	assert read_icons_list(tmp_path) == {}

	(tmp_path / "IconsList.txt").rmdir()
	(tmp_path / "IconsList.txt").write_text("a=a.png\n", encoding="utf-8")
	with patch.object(Path, "read_bytes", side_effect=PermissionError("denied")):
		assert read_icons_list(tmp_path) == {}


def test_read_icons_list_decodes_latin1(tmp_path: Path) -> None:
	(tmp_path / "bild_ä.png").write_bytes(b"x")
	(tmp_path / "IconsList.txt").write_bytes("prod=bild_ä.png\n".encode("latin-1"))

	assert read_icons_list(tmp_path) == {"prod": (tmp_path / "bild_ä.png").resolve()}


def test_convert_returns_valid_png_unchanged(tmp_path: Path) -> None:
	path = tmp_path / "icon.png"
	path.write_bytes(make_png(256))

	assert convert_image_to_product_icon_png(path) == path.read_bytes()


@pytest.mark.parametrize(
	("file_name", "image_format", "size", "expected"),
	[
		("icon.jpg", "JPEG", (300, 300), 300),
		("icon.bmp", "BMP", (64, 64), 128),
		("icon.ico", "ICO", (48, 48), 128),
		("icon.gif", "GIF", (100, 100), 128),
		("wide.png", "PNG", (400, 200), 400),
		("small.png", "PNG", (32, 32), 128),
		("large.png", "PNG", (1000, 800), 512),
	],
)
def test_convert_creates_valid_square_png(tmp_path: Path, file_name: str, image_format: str, size: tuple[int, int], expected: int) -> None:
	path = save_image(tmp_path / file_name, size, image_format)

	png = convert_image_to_product_icon_png(path)

	info = get_png_info(png)
	assert (info.width, info.height) == (expected, expected)


def test_convert_pads_non_square_image_transparently(tmp_path: Path) -> None:
	path = save_image(tmp_path / "wide.png", (400, 200), "PNG", mode="RGBA", color=(255, 0, 0, 255))

	image = Image.open(BytesIO(convert_image_to_product_icon_png(path))).convert("RGBA")

	assert image.getchannel("A").getpixel((200, 0)) == 0
	assert image.getchannel("A").getpixel((200, 200)) == 255


def test_convert_reduces_noisy_image_to_maximum_size(tmp_path: Path) -> None:
	path = tmp_path / "noise.bmp"
	Image.frombytes("RGB", (512, 512), os.urandom(512 * 512 * 3)).save(path, format="BMP")

	png = convert_image_to_product_icon_png(path)

	assert len(png) <= PRODUCT_ICON_MAX_SIZE
	get_png_info(png)


@pytest.mark.parametrize("content", [b"", b"no image", b"GIF89a-truncated"])
def test_convert_raises_on_unreadable_image(tmp_path: Path, content: bytes) -> None:
	path = tmp_path / "broken.png"
	path.write_bytes(content)

	with pytest.raises(ProductIconError):
		convert_image_to_product_icon_png(path)


def test_convert_raises_on_oversized_source_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr("opsiconfd.setup.kiosk_icons.SOURCE_MAX_FILE_SIZE", 10)
	path = tmp_path / "icon.png"
	path.write_bytes(make_png(256))

	with pytest.raises(ProductIconError, match="too large"):
		convert_image_to_product_icon_png(path)


def test_import_creates_icon_for_every_version_without_icon(tmp_path: Path) -> None:
	write_icons(tmp_path, WINDOWS_DIR, {"firefox": "ff.png", "other": "ff.png"}, {"ff.png": make_png(256)})
	backend = make_backend(
		[("firefox", "1.0", "1"), ("firefox", "2.0", "1"), ("other", "1", "1"), ("unlisted", "1", "1")],
		icons=[("firefox", "2.0", "1")],
	)

	result = import_kiosk_icons(backend, tmp_path)

	icons = created_icons(backend)
	assert set(icons) == {("firefox", "1.0", "1"), ("other", "1", "1")}
	assert all(icon.variant == "default" and icon.mediaType == "image/png" for icon in icons.values())
	assert result.imported == 2
	assert result.invalid == []


def test_import_is_idempotent_and_does_not_overwrite_package_icons(tmp_path: Path) -> None:
	write_icons(tmp_path, WINDOWS_DIR, {"firefox": "ff.png"}, {"ff.png": make_png(256)})
	backend = make_backend([("firefox", "1.0", "1")], icons=[("firefox", "1.0", "1")])

	result = import_kiosk_icons(backend, tmp_path)

	backend.productIcon_createObjects.assert_not_called()
	assert result.imported == 0


def test_import_matches_product_ids_case_insensitively(tmp_path: Path) -> None:
	write_icons(tmp_path, WINDOWS_DIR, {"FireFox": "ff.png"}, {"ff.png": make_png(256)})
	backend = make_backend([("firefox", "1.0", "1")])

	import_kiosk_icons(backend, tmp_path)

	assert set(created_icons(backend)) == {("firefox", "1.0", "1")}


def test_import_prefers_windows_over_linux_over_macos_over_legacy(tmp_path: Path) -> None:
	write_icons(tmp_path, LEGACY_DIR, {"a": "i.png", "b": "i.png", "c": "i.png", "d": "i.png"}, {"i.png": make_png(256, 4)})
	write_icons(tmp_path, MACOS_DIR, {"a": "i.png", "b": "i.png", "c": "i.png"}, {"i.png": make_png(256, 3)})
	write_icons(tmp_path, LINUX_DIR, {"a": "i.png", "b": "i.png"}, {"i.png": make_png(256, 2)})
	write_icons(tmp_path, WINDOWS_DIR, {"a": "i.png"}, {"i.png": make_png(256, 1)})
	backend = make_backend([(pid, "1", "1") for pid in "abcd"])

	import_kiosk_icons(backend, tmp_path)

	icons = created_icons(backend)
	hashes = {pid: icons[(pid, "1", "1")].hash for pid in "abcd"}
	assert hashes == {pid: get_png_info(make_png(256, shade)).hash for pid, shade in zip("abcd", (1, 2, 3, 4), strict=True)}


def test_import_falls_back_to_next_source_and_reports_invalid_file(tmp_path: Path) -> None:
	write_icons(tmp_path, WINDOWS_DIR, {"prod": "broken.png", "broken-only": "broken.png"}, {"broken.png": b"no image"})
	write_icons(tmp_path, LINUX_DIR, {"prod": "ok.png"}, {"ok.png": make_png(256)})
	backend = make_backend([("prod", "1", "1"), ("broken-only", "1", "1")])

	result = import_kiosk_icons(backend, tmp_path)

	assert set(created_icons(backend)) == {("prod", "1", "1")}
	assert len(result.invalid) == 1
	assert result.invalid[0].endswith("broken.png")


def test_import_without_kiosk_icons_does_not_access_backend(tmp_path: Path) -> None:
	backend = make_backend([("prod", "1", "1")])

	result = import_kiosk_icons(backend, tmp_path)

	assert result.imported == 0
	backend.product_getIdents.assert_not_called()
	backend.productIcon_createObjects.assert_not_called()


def test_import_continues_with_next_list_if_a_list_cannot_be_read(tmp_path: Path) -> None:
	(tmp_path / WINDOWS_DIR).mkdir(parents=True)
	(tmp_path / WINDOWS_DIR / "IconsList.txt").mkdir()
	write_icons(tmp_path, LINUX_DIR, {"prod": "ok.png"}, {"ok.png": make_png(256)})
	backend = make_backend([("prod", "1", "1")])

	result = import_kiosk_icons(backend, tmp_path)

	assert set(created_icons(backend)) == {("prod", "1", "1")}
	assert result.imported == 1


def write_meta_data(depot: Path, product_id: str, icon_file_path: str | None, files: dict[str, bytes] | None = None) -> Path:
	directory = depot / product_id
	directory.mkdir(parents=True, exist_ok=True)
	content = "[[installers]]\npath = ''\n\n[specification]\nversion = '0.1'\n"
	if icon_file_path is not None:
		content += f"\n[product]\nproductIconFilePath = '{icon_file_path}'\n"
	(directory / "opsi-meta-data.toml").write_text(content, encoding="utf-8")
	for name, data in (files or {}).items():
		(directory / name).parent.mkdir(parents=True, exist_ok=True)
		(directory / name).write_bytes(data)
	return directory


def test_import_meta_data_icon_has_priority_over_kiosk_icons(tmp_path: Path) -> None:
	write_meta_data(tmp_path, "swaudit", "icons/swaudit.png", {"icons/swaudit.png": make_png(256, 1)})
	write_icons(tmp_path, WINDOWS_DIR, {"swaudit": "k.png", "kiosk-only": "k.png"}, {"k.png": make_png(256, 2)})
	backend = make_backend([("swaudit", "1", "1"), ("swaudit", "2", "1"), ("kiosk-only", "1", "1")])

	result = import_kiosk_icons(backend, tmp_path)

	icons = created_icons(backend)
	assert set(icons) == {("swaudit", "1", "1"), ("swaudit", "2", "1"), ("kiosk-only", "1", "1")}
	assert icons[("swaudit", "1", "1")].hash == get_png_info(make_png(256, 1)).hash
	assert icons[("kiosk-only", "1", "1")].hash == get_png_info(make_png(256, 2)).hash
	assert result.imported == 3


def test_import_meta_data_icon_does_not_overwrite_existing_icon(tmp_path: Path) -> None:
	write_meta_data(tmp_path, "swaudit", "swaudit.png", {"swaudit.png": make_png(256)})
	backend = make_backend([("swaudit", "1", "1")], icons=[("swaudit", "1", "1")])

	result = import_kiosk_icons(backend, tmp_path)

	backend.productIcon_createObjects.assert_not_called()
	assert result.imported == 0


def test_import_ignores_invalid_meta_data_and_continues(tmp_path: Path) -> None:
	outside = tmp_path / "outside.png"
	outside.write_bytes(make_png(256))
	depot = tmp_path / "depot"
	write_meta_data(depot, "traversal", "../../outside.png")
	write_meta_data(depot, "absolute", str(outside))
	write_meta_data(depot, "missing", "missing.png")
	write_meta_data(depot, "no-icon", None)
	write_meta_data(depot, "broken-image", "broken.png", {"broken.png": b"no image"})
	(depot / "broken-toml").mkdir()
	(depot / "broken-toml" / "opsi-meta-data.toml").write_text("[product\nproductIconFilePath =", encoding="utf-8")
	(depot / "wrong-type").mkdir()
	(depot / "wrong-type" / "opsi-meta-data.toml").write_text("[product]\nproductIconFilePath = 1\n", encoding="utf-8")
	(depot / "symlink").mkdir()
	(depot / "symlink" / "link.png").symlink_to(outside)
	write_meta_data(depot, "symlink", "link.png")
	write_meta_data(depot, "good", "good.png", {"good.png": make_png(256)})
	backend = make_backend([(pid, "1", "1") for pid in os.listdir(depot)])

	result = import_kiosk_icons(backend, depot)

	assert set(created_icons(backend)) == {("good", "1", "1")}
	assert result.imported == 1
	assert len(result.invalid) == 1
	assert result.invalid[0].endswith("broken.png")


def test_import_continues_if_storing_icons_fails(tmp_path: Path) -> None:
	write_meta_data(tmp_path, "a", "i.png", {"i.png": make_png(256)})
	write_meta_data(tmp_path, "b", "i.png", {"i.png": make_png(256)})
	backend = make_backend([("a", "1", "1"), ("b", "1", "1")])
	stored: list[str] = []

	def create_objects(icons: list[ProductIcon]) -> None:
		if len(icons) > 1 or icons[0].productId == "a":
			raise RuntimeError("failed")
		stored.append(icons[0].productId)

	backend.productIcon_createObjects.side_effect = create_objects

	result = import_kiosk_icons(backend, tmp_path)

	assert stored == ["b"]
	assert result.imported == 1
