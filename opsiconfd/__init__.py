# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
The opsi configuration service.
"""

from __future__ import annotations

__version__ = "4.3.60.1"


from collections.abc import Generator
from contextlib import contextmanager
from contextvars import Context, ContextVar
from time import perf_counter
from typing import TYPE_CHECKING, Any

from opsi import __version__ as python_opsi_version

if TYPE_CHECKING:
	from opsiconfd.session import OPSISession

contextvar_request_id: ContextVar[int | None] = ContextVar("request_id", default=None)
contextvar_client_session: ContextVar[OPSISession | None] = ContextVar("client_session", default=None)
contextvar_client_address: ContextVar[str | None] = ContextVar("client_address", default=None)
contextvar_server_timing: ContextVar[dict[str, float] | None] = ContextVar("server_timing", default=None)


def get_version_string() -> str:
	"""
	Return the opsiconfd version string.
	"""
	return f"{__version__} [python-opsi={python_opsi_version}]"


def get_contextvars() -> dict[str, Any]:
	return {
		var.name: var.get()
		for var in (
			contextvar_request_id,
			contextvar_client_session,
			contextvar_client_address,
			contextvar_server_timing,
		)
	}


def set_contextvars(values: dict[str, Any]) -> None:
	for var, val in values.items():
		try:
			globals()[f"contextvar_{var}"].set(val)
		except KeyError:
			pass


def set_contextvars_from_contex(context: Context) -> None:
	set_contextvars({var.name: val for var, val in context.items()})


@contextmanager
def server_timing(timing_name: str, accumulate: bool = False) -> Generator[dict[str, float]]:
	"""
	Measure the duration (ms) of the block and store it in the Server-Timing values of the request.
	With `accumulate` the duration is added to the value of earlier blocks instead of replacing it.
	"""
	val = contextvar_server_timing.get()
	if val is None:
		val = {}
	if not accumulate:
		val[timing_name] = 0.0
	else:
		val.setdefault(timing_name, 0.0)
	start = perf_counter()
	yield val
	end = perf_counter()
	val[timing_name] += (end - start) * 1000
	contextvar_server_timing.set(val)
