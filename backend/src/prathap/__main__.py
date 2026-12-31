"""Run the server: ``python -m prathap``."""

from __future__ import annotations

import logging
import os

import uvicorn


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    uvicorn.run(
        "prathap.web:create_app",
        factory=True,
        host=os.environ.get("PRATHAP_HOST", "127.0.0.1"),
        port=int(os.environ.get("PRATHAP_PORT", "8000")),
        workers=1,  # sessions, jobs and uploaded files belong to this one process
        # The container is only reachable from the bundled proxy, which sets this header.
        proxy_headers=True,
        forwarded_allow_ips=os.environ.get("PRATHAP_TRUSTED_PROXIES", "127.0.0.1"),
        server_header=False,
        date_header=False,
        log_config=None,
        timeout_graceful_shutdown=5,
        limit_concurrency=200,
    )


if __name__ == "__main__":
    main()
