"""Combine the DACF algorithm and release routes in one process."""

from __future__ import annotations

import importlib
import sys
from contextlib import asynccontextmanager

from .app import CRYPTO_MODULE_DIR
from .data_access import app

if str(CRYPTO_MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(CRYPTO_MODULE_DIR))
DACF = importlib.import_module("DACF")

provider = app.state.encryption

algorithm_app = DACF.create_app(
    data_dir=provider.data_dir,
)
algorithm_service = algorithm_app.state.service
original_lifespan = app.router.lifespan_context


@asynccontextmanager
async def combined_lifespan(current_app):
    # Both route groups must use one _ApiService and one exclusive data-directory lock.
    algorithm_service.open()
    provider._module = DACF
    provider._service = algorithm_service
    try:
        async with original_lifespan(current_app):
            yield
    finally:
        provider._service = None
        provider._module = None
        algorithm_service.close()


app.router.lifespan_context = combined_lifespan
app.title = "DACF Release Integration API"
