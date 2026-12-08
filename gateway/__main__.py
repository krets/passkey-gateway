"""Run the public (forwardAuth + passkey pages) and admin servers in one process."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets
import signal

import uvicorn

from . import __version__, admin, checks, public, setup, traefik
from .config import from_env, load, read_seed, refuse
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


def serve(app, listen: tuple[str, int], **kw) -> Server:
    return Server(uvicorn.Config(app, host=listen[0], port=listen[1], proxy_headers=False, **kw))


async def run() -> bool:
    """Run until shut down. True means restart: setup finished, load the new settings."""
    env = dict(os.environ)
    store = Store(from_env(env).db_path)
    try:
        cfg, problems = load(env, store.settings())
        restart = False

        def finish_setup() -> None:
            nonlocal restart
            restart = True
            stop()

        traefik.write(cfg, configured=not problems)
        if problems:
            token = secrets.token_urlsafe(32)
            setup.announce(cfg, problems, token)
            servers = [serve(setup.auth_app(cfg), cfg.listen, access_log=False),
                       serve(setup.wizard_app(env, cfg, store, problems, token, finish_setup),
                             cfg.admin_lan_listen, access_log=False)]
            tasks = []
        else:
            setup.remove_token(cfg)
            traefik.write_routes(cfg, store.routes())
            try:
                seed = read_seed(cfg.seed_path)
                if store.seed_policy(seed) and seed:  # an absent file still marks the DB seeded
                    logging.info("Applied bootstrap seed from %s", cfg.seed_path)
            except ValueError as e:
                refuse([str(e)])
            servers = [serve(public.create_app(cfg, store), cfg.listen, access_log=False)]
            if cfg.admin_host:
                servers.append(serve(admin.create_app(cfg, store, "web"), cfg.admin_listen))
            if cfg.admin_lan_enabled and (cfg.admin_password or store.has_lan_password()):
                servers.append(serve(admin.create_app(cfg, store, "lan"), cfg.admin_lan_listen))
            elif cfg.admin_lan_enabled:
                logging.info("Break-glass LAN admin is off: no ADMIN_PASSWORD and none set in setup")
            tasks = [asyncio.create_task(purge_loop(store, cfg))]
            if cfg.traefik_api_url:
                tasks.append(asyncio.create_task(Discovery(cfg, store).run()))
            if cfg.check_seconds:
                tasks.append(asyncio.create_task(checks.Checker(cfg, store).run()))

        def stop() -> None:
            for s in servers:
                s.should_exit = True

        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop)
        await asyncio.gather(*(s.serve() for s in servers))
        for t in tasks:
            t.cancel()
        return restart
    finally:
        store.db.close()


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:     %(name)s: %(message)s")
    logging.info("passkey-gateway %s", __version__)
    while await run():
        logging.info("Restarting with the new settings")


if __name__ == "__main__":
    asyncio.run(main())
