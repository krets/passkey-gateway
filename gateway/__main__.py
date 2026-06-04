"""Run the public (forwardAuth + passkey pages) and admin servers in one process."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal

import uvicorn

from . import admin, public
from .config import load, read_seed, refuse
from .discovery import Discovery
from .store import Store


class Server(uvicorn.Server):
    @contextlib.contextmanager
    def capture_signals(self):  # signals are handled once, for both servers, in main()
        yield


async def purge_loop(store: Store, cfg) -> None:
    while True:
        store.purge_expired(cfg.session_idle, cfg.admin_idle)
        await asyncio.sleep(3600)


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:     %(name)s: %(message)s")
    cfg = load()
    store = Store(cfg.db_path)
    try:
        if store.seed_policy(read_seed(cfg.seed_path), cfg):
            logging.info("Applied bootstrap seed from %s", cfg.seed_path)
    except ValueError as e:
        refuse([str(e)])
    refuse(store.policy_problems(cfg))
    servers = [Server(uvicorn.Config(public.create_app(cfg, store), host=cfg.listen[0],
                                     port=cfg.listen[1], access_log=False, proxy_headers=False))]
    if cfg.admin_host:
        servers.append(Server(uvicorn.Config(
            admin.create_app(cfg, store, "web"), host=cfg.admin_listen[0],
            port=cfg.admin_listen[1], proxy_headers=False)))
    if cfg.admin_lan_enabled:
        servers.append(Server(uvicorn.Config(
            admin.create_app(cfg, store, "lan"), host=cfg.admin_lan_listen[0],
            port=cfg.admin_lan_listen[1], proxy_headers=False)))
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, lambda: [setattr(s, "should_exit", True) for s in servers])
    tasks = [asyncio.create_task(purge_loop(store, cfg))]
    if cfg.traefik_api_url:
        tasks.append(asyncio.create_task(Discovery(cfg, store).run()))
    await asyncio.gather(*(s.serve() for s in servers))
    for t in tasks:
        t.cancel()


if __name__ == "__main__":
    asyncio.run(main())
