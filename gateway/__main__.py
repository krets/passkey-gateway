"""Run the public (forwardAuth + passkey pages) and admin servers in one process."""

from __future__ import annotations

import asyncio
import contextlib
import signal

import uvicorn

from . import admin, public
from .config import load
from .store import Store


class Server(uvicorn.Server):
    @contextlib.contextmanager
    def capture_signals(self):  # signals are handled once, for both servers, in main()
        yield


async def purge_loop(store: Store) -> None:
    while True:
        store.purge_expired()
        await asyncio.sleep(3600)


async def main() -> None:
    cfg = load()
    store = Store(cfg.db_path)
    servers = [Server(uvicorn.Config(public.create_app(cfg, store), host=cfg.listen[0],
                                     port=cfg.listen[1], access_log=False, proxy_headers=False))]
    if cfg.admin_lan_enabled:
        servers.append(Server(uvicorn.Config(
            admin.create_app(cfg, store), host=cfg.admin_lan_listen[0],
            port=cfg.admin_lan_listen[1], proxy_headers=False)))
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, lambda: [setattr(s, "should_exit", True) for s in servers])
    purger = asyncio.create_task(purge_loop(store))
    await asyncio.gather(*(s.serve() for s in servers))
    purger.cancel()


if __name__ == "__main__":
    asyncio.run(main())
