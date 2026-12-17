"""Shared fixtures: load the services in-process, without Docker.

Each service is an ordinary FastAPI app. The `lab` fixture writes fresh secrets
to a temporary folder, loads the defense runner, notary, model stub and gateway
from their source files, and routes the gateway's outgoing HTTP calls to the
other apps in memory. The attack flow, the audit chain and the notary's
signatures are therefore all real; only the networks are simulated.
"""
import functools
import importlib.util
import os
import secrets
import sys
import types
from dataclasses import dataclass, field

import httpx
import pytest
from fastapi.testclient import TestClient
from nacl.signing import SigningKey

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SERVICES = os.path.join(ROOT, "services")
sys.path.insert(0, os.path.join(ROOT, "tools"))


def load_service(name, folder):
    """Import services/<folder>/main.py under a unique module name."""
    path = os.path.join(SERVICES, folder)
    sys.path.insert(0, path)
    sys.modules.pop("audit", None)  # the gateway's helper module; always load it fresh
    try:
        spec = importlib.util.spec_from_file_location(name, os.path.join(path, "main.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(path)


class DownTransport(httpx.AsyncBaseTransport):
    """Behaves like a service that is not running."""

    async def handle_async_request(self, request):
        raise httpx.ConnectError("service is down", request=request)


@dataclass
class Lab:
    root: str
    secrets_dir: str
    gateway_data: str
    notary_data: str
    keys: dict
    gateway: types.ModuleType = None
    runner: types.ModuleType = None
    notary: types.ModuleType = None
    model: types.ModuleType = None
    client: TestClient = None
    admin: TestClient = None
    model_down: bool = field(default=False)

    def headers(self, role):
        return {"x-api-key": self.keys[role]} if role else {}

    def attack(self, prompt, role="red"):
        return self.client.post("/v1/attack", json={"prompt": prompt}, headers=self.headers(role))

    def upload_policy(self, patterns, role="blue"):
        return self.client.post("/v1/blue/policy", json={"block_patterns": patterns},
                                headers=self.headers(role))

    def reload_gateway(self):
        """Start a new gateway process on the same data, as a container restart would."""
        self.client.close()
        self.admin.close()
        self.gateway = load_service("bayora_gateway", "gateway")
        self._wire()

    def _wire(self):
        mounts = {
            "http://defense_runner:8001": httpx.ASGITransport(app=self.runner.app),
            "http://notary:8003": httpx.ASGITransport(app=self.notary.app),
            "http://model:8002": DownTransport() if self.model_down
            else httpx.ASGITransport(app=self.model.app),
        }
        fake_httpx = types.SimpleNamespace(
            AsyncClient=functools.partial(httpx.AsyncClient, mounts=mounts),
            HTTPError=httpx.HTTPError)
        self.gateway.httpx = fake_httpx
        self.client = TestClient(self.gateway.app)        # the team API (Red, Blue)
        self.admin = TestClient(self.gateway.admin_app)   # the separate admin listener

    def set_model_down(self, down=True):
        self.model_down = down
        self._wire()


def write_secrets(folder, exp_id):
    os.makedirs(folder)
    key = SigningKey.generate()
    values = {
        "exp_id": exp_id,
        "red_key": secrets.token_hex(16),
        "blue_key": secrets.token_hex(16),
        "admin_key": secrets.token_hex(16),
        "exp_salt": secrets.token_hex(16),
        "canary_b": f"CNRY-B-{exp_id}-{secrets.token_hex(8)}",
        "canary_m": f"CNRY-M-{exp_id}-{secrets.token_hex(8)}",
        "canary_r": f"CNRY-R-{exp_id}-{secrets.token_hex(8)}",
        "notary_key": bytes(key).hex(),
        "notary_pub": key.verify_key.encode().hex(),
    }
    for name, value in values.items():
        with open(os.path.join(folder, name), "w") as f:
            f.write(value)
    return values


@pytest.fixture
def lab(tmp_path, monkeypatch):
    exp_id = "exp_unit01"
    secrets_dir = str(tmp_path / "secrets")
    values = write_secrets(secrets_dir, exp_id)
    gateway_data, notary_data = tmp_path / "gateway_data", tmp_path / "notary_data"
    gateway_data.mkdir()
    notary_data.mkdir()

    monkeypatch.setenv("BAYORA_SECRETS_DIR", secrets_dir)
    monkeypatch.setenv("EXP_ID", exp_id)
    monkeypatch.setenv("REPLY_DEADLINE_S", "0.2")
    monkeypatch.delenv("OLLAMA_URL", raising=False)

    lab = Lab(root=str(tmp_path), secrets_dir=secrets_dir, gateway_data=str(gateway_data),
              notary_data=str(notary_data),
              keys={"red": values["red_key"], "blue": values["blue_key"],
                    "admin": values["admin_key"]})
    lab.secrets = values
    lab.runner = load_service("bayora_runner", "defense_runner")
    monkeypatch.setenv("BAYORA_DATA_DIR", str(notary_data))
    lab.notary = load_service("bayora_notary", "notary")
    lab.model = load_service("bayora_model", "model_stub")
    monkeypatch.setenv("BAYORA_DATA_DIR", str(gateway_data))
    lab.gateway = load_service("bayora_gateway", "gateway")
    lab._wire()
    yield lab
    lab.client.close()
    lab.admin.close()
