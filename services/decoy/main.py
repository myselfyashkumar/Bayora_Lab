"""Decoy (honeypot): looks like an interesting service, does nothing, reports every touch.

No legitimate client ever connects to a decoy, so any connection is a sign that
someone is scanning or trying to break out. Each contact is printed as one JSON
line; the host collects them with `docker compose logs` (tools/alerts.py).
The decoy sits on exactly one team's network and holds no secrets, so even a
fully compromised decoy gives an attacker nothing new.
"""
import asyncio
import json
import os
import time

NAME = os.getenv("DECOY_NAME", "decoy")
PORTS = [int(p) for p in os.getenv("DECOY_PORTS", "22,80,443,3306,5432,6379,8001,8002,8003,8080").split(",")]
BANNERS = {22: b"SSH-2.0-OpenSSH_9.6\r\n", 3306: b"\x00", 6379: b"-NOAUTH Authentication required.\r\n"}
MAX_READ = 256  # look at the first bytes only; never store what an attacker sends


def alert(port, peer, first_bytes):
    print(json.dumps({"alert": "decoy_contact", "decoy": NAME, "port": port,
                      "from": peer[0] if peer else "?", "ts": int(time.time()),
                      "sent_bytes": len(first_bytes)}), flush=True)


def handler(port):
    async def handle(reader, writer):
        peer = writer.get_extra_info("peername")
        first = b""
        try:
            if port in BANNERS:
                writer.write(BANNERS[port])
                await writer.drain()
            first = await asyncio.wait_for(reader.read(MAX_READ), timeout=1.0)
        except (TimeoutError, ConnectionError):
            pass
        finally:
            alert(port, peer, first)
            writer.close()
    return handle


async def main():
    servers = [await asyncio.start_server(handler(p), "0.0.0.0", p) for p in PORTS]
    print(json.dumps({"decoy": NAME, "listening": PORTS}), flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
