# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test opsiconfd.backend.rpc.obj_product_icon
"""

import base64
from typing import Any

import pytest
from blake3 import blake3
from opsi.opsi.service.model.object import LocalbootProduct, OpsiClient, ProductIcon
from sqlalchemy.exc import IntegrityError

from opsiconfd.backend.auth import RPCACE
from tests.utils import (  # noqa: F401
	ADMIN_PASS,
	ADMIN_USER,
	OpsiconfdTestClient,
	UnprotectedBackend,
	backend,
	clean_mysql,
	clean_redis,
	default_acl,
	make_png,
	test_client,
)


def create_icon_product(backend: UnprotectedBackend, product_id: str = "icon-product", product_version: str = "1.0") -> LocalbootProduct:  # noqa: F811
	product = LocalbootProduct(id=product_id, productVersion=product_version, packageVersion="1", setupScript="setup.opsiscript")
	backend.product_createObjects(product)
	return product


def icon_for(product: LocalbootProduct, data: bytes | str | None, **kwargs: Any) -> ProductIcon:
	return ProductIcon(
		productId=product.id,
		productVersion=product.productVersion,
		packageVersion=product.packageVersion,
		variant=kwargs.pop("variant", "default"),
		mediaType=kwargs.pop("mediaType", "image/png"),
		data=data,
		**kwargs,
	)


def test_product_icon_create_and_get(backend: UnprotectedBackend) -> None:  # noqa: F811
	product = create_icon_product(backend)
	png = make_png(256)

	# Attributes derived from the image are set by the server, passed values are overwritten
	backend.productIcon_createObjects(icon_for(product, png, width=1, height=1, size=1, hash="wrong"))

	icons = backend.productIcon_getObjects(productId=product.id)
	assert len(icons) == 1
	icon = icons[0]
	assert icon.getIdent() == "icon-product;1.0;1;default;image/png"
	assert (icon.width, icon.height, icon.size) == (256, 256, len(png))
	assert icon.hash == blake3(png).hexdigest()
	assert icon.getRawData() == png

	# Without the image data
	icons = backend.productIcon_getObjects(attributes=["hash", "width"], productId=product.id)
	assert len(icons) == 1
	assert icons[0].data is None
	assert icons[0].hash == blake3(png).hexdigest()
	assert icons[0].width == 256

	assert len(backend.productIcon_getObjects(hash=blake3(png).hexdigest())) == 1
	assert backend.productIcon_getObjects(hash="0" * 64) == []
	assert backend.productIcon_getObjects(productId="other-product") == []


def test_product_icon_replace(backend: UnprotectedBackend) -> None:  # noqa: F811
	product = create_icon_product(backend)
	png1 = make_png(256, shade=1)
	png2 = make_png(128, shade=2)
	png3 = make_png(512, shade=3)
	png4 = make_png(256, shade=4)

	backend.productIcon_insertObject(icon_for(product, png1))
	assert backend.productIcon_getObjects()[0].getRawData() == png1

	backend.productIcon_createObjects([icon_for(product, png2)])
	icons = backend.productIcon_getObjects()
	assert len(icons) == 1
	assert icons[0].getRawData() == png2
	assert (icons[0].width, icons[0].height) == (128, 128)

	backend.productIcon_updateObjects(icon_for(product, png3))
	icons = backend.productIcon_getObjects()
	assert len(icons) == 1
	assert icons[0].getRawData() == png3
	assert icons[0].hash == blake3(png3).hexdigest()

	backend.productIcon_updateObject(icon_for(product, png4))
	assert backend.productIcon_getObjects()[0].getRawData() == png4

	# Updating a product icon that does not exist does not create it
	other_product = create_icon_product(backend, "other-product")
	backend.productIcon_updateObject(icon_for(other_product, png1))
	assert backend.productIcon_getObjects(productId="other-product") == []


def test_product_icon_getIdents(backend: UnprotectedBackend) -> None:  # noqa: F811
	product = create_icon_product(backend)
	backend.productIcon_createObjects(icon_for(product, make_png()))

	assert backend.productIcon_getIdents() == ["icon-product;1.0;1;default;image/png"]
	assert backend.productIcon_getIdents(returnType="dict") == [
		{
			"productId": "icon-product",
			"productVersion": "1.0",
			"packageVersion": "1",
			"variant": "default",
			"mediaType": "image/png",
		}
	]


@pytest.mark.parametrize(
	"data, media_type, error",
	(
		(None, "image/png", "has no data"),
		(b"no png", "image/png", "not a PNG"),
		(make_png(64), "image/png", "dimensions must be between"),
		(make_png(), "image/svg+xml", "unsupported media type"),
		("!!!not-base64!!!", "image/png", "Invalid product icon"),
	),
)
def test_product_icon_invalid(backend: UnprotectedBackend, data: bytes | str | None, media_type: str, error: str) -> None:  # noqa: F811
	product = create_icon_product(backend)
	with pytest.raises(ValueError, match=error):
		backend.productIcon_createObjects(icon_for(product, data, mediaType=media_type))
	assert backend.productIcon_getObjects() == []


def test_product_icon_requires_product(backend: UnprotectedBackend) -> None:  # noqa: F811
	product = LocalbootProduct(id="not-created", productVersion="1.0", packageVersion="1")
	with pytest.raises(IntegrityError):
		backend.productIcon_createObjects(icon_for(product, make_png()))


def test_product_icon_delete(backend: UnprotectedBackend) -> None:  # noqa: F811
	product = create_icon_product(backend)
	other_product = create_icon_product(backend, "other-product")
	png = make_png()
	icon = icon_for(product, png)
	backend.productIcon_createObjects([icon, icon_for(other_product, png)])
	assert len(backend.productIcon_getObjects()) == 2

	backend.productIcon_deleteObjects([])
	assert len(backend.productIcon_getObjects()) == 2

	backend.productIcon_deleteObjects(icon.getIdent("dict"))
	assert [i.productId for i in backend.productIcon_getObjects()] == ["other-product"]


def test_product_icon_deleted_with_product(backend: UnprotectedBackend) -> None:  # noqa: F811
	product = create_icon_product(backend)
	other_product = create_icon_product(backend, "other-product")
	png = make_png()
	backend.productIcon_createObjects([icon_for(product, png), icon_for(other_product, png)])

	backend.product_deleteObjects(product)
	assert [i.productId for i in backend.productIcon_getObjects()] == ["other-product"]


def test_product_icon_jsonrpc(test_client: OpsiconfdTestClient, backend: UnprotectedBackend) -> None:  # noqa: F811
	test_client.auth = (ADMIN_USER, ADMIN_PASS)
	product = create_icon_product(backend)
	png = make_png(256, shade=7)
	icon_data = {
		"type": "ProductIcon",
		"productId": product.id,
		"productVersion": product.productVersion,
		"packageVersion": product.packageVersion,
		"variant": "default",
		"mediaType": "image/png",
		"data": base64.b64encode(png).decode("ascii"),
	}

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productIcon_createObjects", "params": [[icon_data]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "error" not in res

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productIcon_getObjects", "params": [[], {"productId": product.id}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert len(res["result"]) == 1
	result = res["result"][0]
	assert result["type"] == "ProductIcon"
	assert result["data"] == icon_data["data"]
	assert result["hash"] == blake3(png).hexdigest()
	assert (result["width"], result["height"], result["size"]) == (256, 256, len(png))

	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productIcon_getObjects", "params": [["hash"], {"productId": product.id}]}
	res = test_client.post("/rpc", json=rpc).json()
	assert res["result"][0]["data"] is None
	assert res["result"][0]["hash"] == blake3(png).hexdigest()

	icon_data["data"] = base64.b64encode(b"no png").decode("ascii")
	rpc = {"jsonrpc": "2.0", "id": 1, "method": "productIcon_createObjects", "params": [[icon_data]]}
	res = test_client.post("/rpc", json=rpc).json()
	assert "not a PNG" in res["error"]["message"]


def test_product_icon_acl(
	default_acl: dict[str, list[RPCACE]],  # noqa: F811
	test_client: OpsiconfdTestClient,  # noqa: F811
	backend: UnprotectedBackend,  # noqa: F811
) -> None:
	product = create_icon_product(backend)
	host_key = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	client = OpsiClient(id="icon-client.opsi.test", opsiHostKey=host_key)
	backend.host_createObjects(client)
	backend.productIcon_createObjects(icon_for(product, make_png()))

	# Clients may read icons but not change them
	test_client.auth = (client.id, host_key)
	res = test_client.jsonrpc20(method="productIcon_getObjects", params=[["hash"], {"productId": product.id}])
	assert "error" not in res
	assert [icon.hash for icon in res["result"]] == [blake3(make_png()).hexdigest()]

	res = test_client.jsonrpc20(method="productIcon_createObjects", params=[[icon_for(product, make_png(shade=1))]])
	assert "error" in res
	res = test_client.jsonrpc20(method="productIcon_deleteObjects", params=[[icon_for(product, make_png())]])
	assert "error" in res
	assert len(backend.productIcon_getObjects()) == 1
