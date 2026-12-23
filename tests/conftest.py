"""Shared pytest fixtures: boot the mock target on an ephemeral port."""
from __future__ import annotations

import socket
import threading
import time

import pytest
from werkzeug.serving import make_server

from .mock_target import create_app


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _ServerThread(threading.Thread):
    def __init__(self, app, port):
        super().__init__(daemon=True)
        self.srv = make_server("127.0.0.1", port, app, threaded=True)
        self.ctx = app.app_context()
        self.ctx.push()

    def run(self):
        self.srv.serve_forever()

    def stop(self):
        self.srv.shutdown()


@pytest.fixture(scope="session")
def live_target():
    port = _free_port()
    t = _ServerThread(create_app(), port)
    t.start()
    base = f"http://127.0.0.1:{port}"
    # wait until it answers
    import requests
    for _ in range(50):
        try:
            requests.get(base + "/safe/home", timeout=1)
            break
        except Exception:
            time.sleep(0.05)
    yield base
    t.stop()


@pytest.fixture
def engine(live_target):
    from apifuzzlite.http_engine import HttpEngine
    return HttpEngine(live_target, rate_limit=0, timeout=5)
