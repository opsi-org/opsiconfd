# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.setup.kiosk_icons

Import of the product icons of the opsi-client-kiosk and of the opsi-meta-data.toml files from the depot share into the database.
"""

from __future__ import annotations

import tomllib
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
META_DATA_FILE_NAME = "opsi-meta-data.toml"
META_DATA_MAX_FILE_SIZE = 1024 * 1024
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


def read_meta_data_icon(product_dir: Path) -> Path | None:
	"""
	Read the icon file of a product from the file opsi-meta-data.toml in the depot directory of the product.

	The file name is the relative path `product.productIconFilePath`.

	Parameters
	----------
	product_dir : Path
		The depot directory of the product.

	Returns
	-------
	Path | None : Path of the existing icon file.
		None if there is no meta data file or no usable icon file.
		The icon file must be located in the directory of the product, also after resolving symbolic links.
	"""
	meta_data_file = product_dir / META_DATA_FILE_NAME
	try:
		if not meta_data_file.is_file():
			return None
		size = meta_data_file.stat().st_size
		if size > META_DATA_MAX_FILE_SIZE:
			raise ValueError(f"file is too large ({size} bytes, maximum {META_DATA_MAX_FILE_SIZE} bytes)")
		meta_data = tomllib.loads(meta_data_file.read_bytes().decode("utf-8-sig"))

		product = meta_data.get("product")
		icon_file_path = product.get("productIconFilePath") if isinstance(product, dict) else None
		if icon_file_path is None:
			return None
		if not isinstance(icon_file_path, str):
			raise TypeError(f"productIconFilePath must be a string, not {type(icon_file_path).__name__}")
		icon_file_path = icon_file_path.strip().replace("\\", "/")
		if not icon_file_path:
			return None
		if PurePosixPath(icon_file_path).is_absolute() or (len(icon_file_path) > 1 and icon_file_path[1] == ":"):
			raise ValueError(f"productIconFilePath {icon_file_path!r} is not a relative path")

		product_dir = product_dir.resolve()
		path = (product_dir / icon_file_path).resolve()
		# Neither ".." nor symlinks must lead out of the product directory
		if not path.is_relative_to(product_dir):
			raise ValueError(f"productIconFilePath {icon_file_path!r} is outside of the product directory")
		if not path.is_file():
			logger.debug("Icon file %r referenced in %s not found", icon_file_path, meta_data_file)
			return None
		return path
	except Exception as err:
		logger.warning("Ignoring icon of %s: %s", meta_data_file, err)
		return None


def read_meta_data_icons(depot_dir: Path) -> dict[str, Path]:
	"""
	Read the icon files from the opsi-meta-data.toml files of all product directories in the depot.

	Parameters
	----------
	depot_dir : Path
		The depot directory.

	Returns
	-------
	dict[str, Path] : Paths of the existing icon files by lower case product id.
		Products with an unusable meta data file are ignored.
	"""
	result: dict[str, Path] = {}
	try:
		product_dirs = sorted(path for path in depot_dir.iterdir() if path.is_dir())
	except OSError as err:
		logger.warning("Cannot read depot directory %s: %s", depot_dir, err)
		return result

	for product_dir in product_dirs:
		try:
			path = read_meta_data_icon(product_dir)
		except Exception as err:
			logger.warning("Ignoring icon of product directory %s: %s", product_dir, err)
			continue
		if path:
			result.setdefault(product_dir.name.lower(), path)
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
	Import the product icons from the depot into the database.

	Sources are the opsi-meta-data.toml of the product directories and the IconsList.txt of the opsi-client-kiosk.
	These icons apply to a product regardless of its version.
	They are stored as icon of the default variant for each version of the product that has none.
	Icons from packages therefore have priority and existing icons are never overwritten.
	If several sources provide an icon for a product, the opsi-meta-data.toml has priority.
	Then the order of KIOSK_ICON_DIRS decides.
	A source or product that causes an error is logged and skipped.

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
	depot_dir = Path(depot_dir)
	sources = [read_meta_data_icons(depot_dir), *(read_icons_list(depot_dir / icons_dir) for icons_dir in KIOSK_ICON_DIRS)]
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
				except Exception as err:
					logger.warning("Cannot use icon %s of product %r: %s", path, product_id, err)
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
			except Exception as err:
				logger.warning("Cannot create icon of product %s %s-%s: %s", product_id, product_version, package_version, err)

	if icons:
		try:
			backend.productIcon_createObjects(icons)
			result.imported = len(icons)
		except Exception as err:
			logger.warning("Failed to store %d icons at once, storing them one by one: %s", len(icons), err)
			for icon in icons:
				try:
					backend.productIcon_createObjects([icon])
					result.imported += 1
				except Exception as icon_err:
					logger.warning(
						"Failed to store icon of product %s %s-%s: %s", icon.productId, icon.productVersion, icon.packageVersion, icon_err
					)
	return result


def setup_kiosk_icons() -> None:
	"""
	Import the product icons from the depot (opsi-meta-data.toml and opsi-client-kiosk) into the database.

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
			"Imported %d product icons from the depot, %d files could not be used%s",
			result.imported,
			len(result.invalid),
			f": {', '.join(result.invalid)}" if result.invalid else "",
		)
