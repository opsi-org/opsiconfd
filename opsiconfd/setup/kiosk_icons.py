# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.setup.kiosk_icons

Import of the product icons of the opsi-client-kiosk from the depot share into the database.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from opsi.opsi.package import (
	PRODUCT_ICON_DEFAULT_VARIANT,
	PRODUCT_ICON_MAX_DIMENSION,
	PRODUCT_ICON_MAX_SIZE,
	PRODUCT_ICON_MEDIA_TYPE_PNG,
	PRODUCT_ICON_MIN_DIMENSION,
	ProductIconError,
	create_product_icon,
	get_png_info,
)
from PIL import Image, UnidentifiedImageError

from opsiconfd.config import DEPOT_DIR
from opsiconfd.logging import logger

if TYPE_CHECKING:
	from opsi.opsi.service.model.object import ProductIcon

	from opsiconfd.backend.rpc.main import Backend

# Directories of the kiosk icons relative to the depot, ordered by priority.
# The last entry is the location of the opsi-client-agent that included the kiosk in older versions.
KIOSK_ICON_DIRS = (
	"opsi-client-kiosk/files/app/ock_custom/product_icons",
	"l-opsi-client-kiosk/files/app/ock_custom/product_icons",
	"m-opsi-client-kiosk/files/app/ock_custom/product_icons",
	"opsi-client-agent/files/opsi/opsiclientkiosk/app/ock_custom/product_icons",
)
ICONS_LIST_FILE_NAME = "IconsList.txt"
# Formats the kiosk can display and that are converted
SOURCE_IMAGE_FORMATS = ("PNG", "JPEG", "BMP", "ICO", "GIF", "WEBP", "TIFF")
SOURCE_MAX_FILE_SIZE = 16 * 1024 * 1024
SOURCE_MAX_PIXELS = 32 * 1024 * 1024
PREFERRED_DIMENSION = 256


@dataclass
class KioskIconImportResult:
	"""Counters of an import of kiosk icons."""

	imported: int = 0
	invalid: list[str] = field(default_factory=list)


def read_icons_list(icons_dir: Path) -> dict[str, Path]:
	"""
	Read the file IconsList.txt of a kiosk icon directory.

	Each line has the form `<product id>=<file name>`. The kiosk compares product ids case insensitively.
	Lines that do not fit are ignored. A list that cannot be read is ignored as a whole.

	Parameters
	----------
	icons_dir : Path
		The directory that contains IconsList.txt and the icon files.

	Returns
	-------
	dict[str, Path] : Paths of the existing icon files by lower case product id.
		Entries with a file name outside of the directory or without a file are ignored.
		Empty if the list does not exist or cannot be read.
	"""
	icons_list = icons_dir / ICONS_LIST_FILE_NAME
	try:
		if not icons_list.is_file():
			return {}
		raw = icons_list.read_bytes()
		icons_dir = icons_dir.resolve()
	except OSError as err:
		logger.warning("Cannot read kiosk icon list %s: %s", icons_list, err)
		return {}

	try:
		text = raw.decode("utf-8-sig")
	except UnicodeDecodeError:
		text = raw.decode("latin-1")

	result: dict[str, Path] = {}
	for line in text.splitlines():
		product_id, sep, file_name = line.partition("=")
		product_id = product_id.strip().lower()
		file_name = file_name.strip().replace("\\", "/")
		if not sep or not product_id or not file_name:
			continue
		if file_name in (".", "..") or PurePosixPath(file_name).name != file_name:
			logger.warning("Ignoring kiosk icon %r of product %r in %s: invalid file name", file_name, product_id, icons_list)
			continue
		try:
			path = (icons_dir / file_name).resolve()
			# Symlinks must not lead out of the icon directory
			if path.parent != icons_dir or not path.is_file():
				logger.debug("Kiosk icon file %r of product %r in %s not found", file_name, product_id, icons_list)
				continue
		except (OSError, ValueError) as err:
			logger.warning("Ignoring kiosk icon %r of product %r in %s: %s", file_name, product_id, icons_list, err)
			continue
		result[product_id] = path
	return result


def _encode_png(image: Image.Image, side: int) -> bytes:
	"""Encode a square image scaled to `side` pixels as PNG, quantized to a palette if it is too large otherwise."""
	scaled = image.resize((side, side), Image.Resampling.LANCZOS) if image.size != (side, side) else image
	buffer = BytesIO()
	scaled.save(buffer, format="PNG", optimize=True)
	if buffer.tell() <= PRODUCT_ICON_MAX_SIZE:
		return buffer.getvalue()

	buffer = BytesIO()
	scaled.quantize(colors=256, method=Image.Quantize.FASTOCTREE).save(buffer, format="PNG", optimize=True)
	return buffer.getvalue()


def convert_image_to_product_icon_png(path: Path) -> bytes:
	"""
	Convert an image file to a PNG that meets the requirements of a product icon.

	A PNG that is valid already is returned unchanged.
	Other images are centered on a transparent square.
	The edge length is limited to the allowed range and reduced further if the PNG is too large.
	Only the first frame of animated images and the largest image of an ICO file are used.

	Parameters
	----------
	path : Path
		The image file.

	Returns
	-------
	bytes : The PNG data.

	Raises
	------
	ProductIconError : If the file cannot be converted.
	"""
	size = path.stat().st_size
	if size > SOURCE_MAX_FILE_SIZE:
		raise ProductIconError(f"Image file is too large ({size} bytes, maximum {SOURCE_MAX_FILE_SIZE} bytes)")
	data = path.read_bytes()
	try:
		get_png_info(data)
		return data
	except ProductIconError:
		pass

	try:
		with Image.open(BytesIO(data), formats=SOURCE_IMAGE_FORMATS) as source:
			width, height = source.size
			if width < 1 or height < 1 or width * height > SOURCE_MAX_PIXELS:
				raise ProductIconError(f"Unsupported image dimensions {width}x{height}")
			source.seek(0)
			image = source.convert("RGBA")
	except (UnidentifiedImageError, OSError, SyntaxError, ValueError, Image.DecompressionBombError) as err:
		raise ProductIconError(f"Cannot read image: {err}") from err

	edge = max(image.size)
	if image.size != (edge, edge):
		square = Image.new("RGBA", (edge, edge), (0, 0, 0, 0))
		square.paste(image, ((edge - image.width) // 2, (edge - image.height) // 2))
		image = square

	side = min(max(edge, PRODUCT_ICON_MIN_DIMENSION), PRODUCT_ICON_MAX_DIMENSION)
	while True:
		png = _encode_png(image, side)
		if len(png) <= PRODUCT_ICON_MAX_SIZE:
			return png
		if side <= PRODUCT_ICON_MIN_DIMENSION:
			raise ProductIconError("Image cannot be reduced to the maximum icon size")
		side = max(PRODUCT_ICON_MIN_DIMENSION, side * 3 // 4)


def _get_missing_icons(backend: Backend) -> dict[str, list[tuple[str, str]]]:
	"""Product versions without icon of the default variant, by product id."""
	existing = {
		(icon.productId, icon.productVersion, icon.packageVersion)
		for icon in backend.productIcon_getObjects(
			attributes=["hash"], variant=PRODUCT_ICON_DEFAULT_VARIANT, mediaType=PRODUCT_ICON_MEDIA_TYPE_PNG
		)
	}
	missing: dict[str, list[tuple[str, str]]] = defaultdict(list)
	for product in backend.product_getIdents(returnType="dict"):
		assert isinstance(product, dict)
		if (product["id"], product["productVersion"], product["packageVersion"]) not in existing:
			missing[product["id"]].append((product["productVersion"], product["packageVersion"]))
	return missing


def import_kiosk_icons(backend: Backend, depot_dir: Path | str = DEPOT_DIR) -> KioskIconImportResult:
	"""
	Import the product icons of the opsi-client-kiosk from the depot into the database.

	The icons of the kiosk apply to a product regardless of its version.
	They are stored as icon of the default variant for each version of the product that has none.
	Icons from packages therefore have priority and existing icons are never overwritten.
	If several kiosk packages provide an icon for a product, the order of KIOSK_ICON_DIRS decides.

	Parameters
	----------
	backend : Backend
		The backend to read the products from and to write the icons to.

	depot_dir : Path | str, default: DEPOT_DIR
		The depot directory.

	Returns
	-------
	KioskIconImportResult : Number of imported icons and the files that could not be used.
	"""
	result = KioskIconImportResult()
	sources = [read_icons_list(Path(depot_dir) / icons_dir) for icons_dir in KIOSK_ICON_DIRS]
	if not any(sources):
		return result

	missing = _get_missing_icons(backend)
	converted: dict[Path, bytes | None] = {}
	icons: list[ProductIcon] = []

	for product_id, versions in missing.items():
		png = None
		for source in sources:
			path = source.get(product_id.lower())
			if not path:
				continue
			if path not in converted:
				try:
					converted[path] = convert_image_to_product_icon_png(path)
				except (ProductIconError, OSError) as err:
					logger.warning("Cannot use kiosk icon %s of product %r: %s", path, product_id, err)
					result.invalid.append(str(path))
					converted[path] = None
			png = converted[path]
			if png:
				break
		if not png:
			continue
		for product_version, package_version in versions:
			try:
				icons.append(create_product_icon(product_id, product_version, package_version, png))
			except ValueError as err:
				logger.warning("Cannot create kiosk icon of product %s %s-%s: %s", product_id, product_version, package_version, err)

	if icons:
		backend.productIcon_createObjects(icons)
		result.imported = len(icons)
	return result


def setup_kiosk_icons() -> None:
	"""
	Import the product icons of the opsi-client-kiosk from the depot into the database.

	A failure is logged and does not abort the setup.
	"""
	from opsiconfd.backend import get_unprotected_backend

	try:
		result = import_kiosk_icons(get_unprotected_backend())
	except Exception as err:
		logger.warning("Failed to import kiosk icons: %s", err, exc_info=True)
		return

	if result.imported or result.invalid:
		logger.notice(
			"Imported %d kiosk product icons, %d files could not be used%s",
			result.imported,
			len(result.invalid),
			f": {', '.join(result.invalid)}" if result.invalid else "",
		)
