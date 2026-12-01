# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
opsiconfd.backend.rpc.obj_product_icon
"""

from __future__ import annotations

from binascii import Error as Base64Error
from typing import TYPE_CHECKING, Any, Protocol

from opsi.opsi.package import PRODUCT_ICON_MEDIA_TYPE_PNG, ProductIconError, get_png_info
from opsi.opsi.service.model.object import ProductIcon
from opsi.opsi.service.model.type import to_list, to_object_class

from . import rpc_method

if TYPE_CHECKING:
	from .protocol import BackendProtocol, IdentType


def prepare_product_icon(product_icon: dict | ProductIcon) -> ProductIcon:
	"""
	Validate the image data of a product icon and set the attributes derived from it.

	Width, height, size and hash are always determined by the server, passed values are overwritten.
	"""
	product_icon = to_object_class(product_icon, ProductIcon)
	if product_icon.data is None:
		raise ValueError(f"Product icon {product_icon} has no data")
	if product_icon.mediaType != PRODUCT_ICON_MEDIA_TYPE_PNG:
		raise ValueError(f"Product icon {product_icon} has unsupported media type '{product_icon.mediaType}'")
	try:
		info = get_png_info(product_icon.getRawData() or b"")
	except (ProductIconError, Base64Error) as err:
		raise ValueError(f"Invalid product icon {product_icon}: {err}") from err
	product_icon.setWidth(info.width)
	product_icon.setHeight(info.height)
	product_icon.setSize(info.size)
	product_icon.setHash(info.hash)
	return product_icon


class RPCProductIconMixin(Protocol):
	@rpc_method(check_acl=False)
	def productIcon_insertObject(self: BackendProtocol, productIcon: dict | ProductIcon) -> None:
		"""
		Creates a product icon in the backend or replaces an existing one.
		The image data must be passed. Width, height, size and hash are set by the server.
		"""
		ace = self._get_ace("productIcon_insertObject")
		productIcon = prepare_product_icon(productIcon)
		self._mysql.insert_object(table="PRODUCT_ICON", obj=productIcon, ace=ace, create=True, set_null=True)

	@rpc_method(check_acl=False)
	def productIcon_updateObject(self: BackendProtocol, productIcon: dict | ProductIcon) -> None:
		"""
		Replaces an existing product icon in the backend.
		The image data must be passed. Width, height, size and hash are set by the server.
		If the product icon does not exist, no change takes place, no product icon is created.
		"""
		ace = self._get_ace("productIcon_updateObject")
		productIcon = prepare_product_icon(productIcon)
		self._mysql.insert_object(table="PRODUCT_ICON", obj=productIcon, ace=ace, create=False, set_null=True)

	@rpc_method(check_acl=False)
	def productIcon_createObjects(self: BackendProtocol, productIcons: list[dict] | list[ProductIcon] | dict | ProductIcon) -> None:
		"""
		A product icon or a list of product icons can be passed.
		Each product icon will be created in the backend, existing product icons will be overwritten.
		The image data must be passed. Width, height, size and hash are set by the server.
		"""
		ace = self._get_ace("productIcon_createObjects")
		prepared = [prepare_product_icon(productIcon) for productIcon in to_list(productIcons)]
		with self._mysql.session() as session:
			for productIcon in prepared:
				self._mysql.insert_object(table="PRODUCT_ICON", obj=productIcon, ace=ace, create=True, set_null=True, session=session)

	@rpc_method(check_acl=False)
	def productIcon_updateObjects(self: BackendProtocol, productIcons: list[dict] | list[ProductIcon] | dict | ProductIcon) -> None:
		"""
		A product icon or a list of product icons can be passed.
		Each product icon will be updated if it exists or created if it does not exist yet.
		The image data must be passed. Width, height, size and hash are set by the server.
		"""
		ace = self._get_ace("productIcon_updateObjects")
		prepared = [prepare_product_icon(productIcon) for productIcon in to_list(productIcons)]
		with self._mysql.session() as session:
			for productIcon in prepared:
				self._mysql.insert_object(table="PRODUCT_ICON", obj=productIcon, ace=ace, create=True, set_null=True, session=session)

	@rpc_method(check_acl=False)
	def productIcon_getObjects(
		self: BackendProtocol,
		attributes: list[str] | None = None,
		**filter: Any,
	) -> list[ProductIcon]:
		"""
		Returns a list of product icons that match the specified filter.
		Without a list of attributes the image data (attribute 'data') is returned as well,
		so the attribute 'data' should be excluded from the list if it is not needed.
		The filter object consists of attribute-value pairs that are ANDed during the search.
		If the value is a list, the individual entries are ORed during the search.
		For strings, "*" can be used as a wildcard.
		"""
		ace = self._get_ace("productIcon_getObjects")
		return self._mysql.get_objects(table="PRODUCT_ICON", ace=ace, object_type=ProductIcon, attributes=attributes, filter=filter)

	@rpc_method(check_acl=False)
	def productIcon_getIdents(
		self: BackendProtocol,
		returnType: IdentType = "str",
		**filter: Any,
	) -> list[str] | list[dict] | list[list] | list[tuple]:
		ace = self._get_ace("productIcon_getObjects")
		return self._mysql.get_idents(table="PRODUCT_ICON", object_type=ProductIcon, ace=ace, ident_type=returnType, filter=filter)

	@rpc_method(check_acl=False)
	def productIcon_deleteObjects(self: BackendProtocol, productIcons: list[dict] | list[ProductIcon] | dict | ProductIcon) -> None:
		if not productIcons:
			return
		ace = self._get_ace("productIcon_deleteObjects")
		self._mysql.delete_objects(table="PRODUCT_ICON", object_type=ProductIcon, obj=productIcons, ace=ace)
