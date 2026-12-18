"""Container entrypoint for Microsoft Foundry Hosted Agent (port 8088)."""

from __future__ import annotations

import os

import uvicorn
from az_member_services.app import app


def main() -> None:
    port = int(os.environ.get("PORT", "8088"))
    uvicorn.run(app, host="0.0.0.0", port=port)  # noqa: S104 (container listener)


if __name__ == "__main__":
    main()
