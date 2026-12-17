"""Run the gateway's two listeners in one process.

  team API   0.0.0.0:8000     reachable from red_net, blue_net and the other lab networks
  admin API  ADMIN_HOST:9000  bound only to the gateway's address on the `edge` network,
                              which only the host can reach (published on 127.0.0.1)
"""
import asyncio
import os

import uvicorn
from main import admin_app, app

TEAM_PORT = int(os.getenv("TEAM_PORT", "8000"))
ADMIN_HOST = os.environ["ADMIN_HOST"]  # required: never fall back to 0.0.0.0
ADMIN_PORT = int(os.getenv("ADMIN_PORT", "9000"))


async def main():
    servers = [
        uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=TEAM_PORT, log_level="warning")),
        uvicorn.Server(uvicorn.Config(admin_app, host=ADMIN_HOST, port=ADMIN_PORT, log_level="warning")),
    ]
    await asyncio.gather(*(s.serve() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
