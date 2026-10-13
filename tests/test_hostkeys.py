"""Every SSH tool must verify host keys: known_hosts is loaded, unknown keys are
refused unless --accept-new-hostkeys, and a changed key is refused either way
(that last part is paramiko's own check once known_hosts is loaded)."""
import importlib.util
from pathlib import Path

import paramiko
import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {
    "cpwd": ("cpwd/cpwd.py", ("10.0.0.1", "admin", "pw")),
    "cvescan": ("cvescan/cvescan.py", ("10.0.0.1", 22, "root", "pw", None)),
    "hardaudit": ("hardaudit/hardaudit.py", ("10.0.0.1", 22, "root", "pw", None)),
    "sshk": ("sshk/sshk.py", ("10.0.0.1", 22, "root", "pw", None)),
}


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / TOOLS[name][0])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeClient:
    def __init__(self):
        self.loaded_known_hosts = False
        self.policy = None

    def load_system_host_keys(self):
        self.loaded_known_hosts = True

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def connect(self, **kwargs):
        pass


@pytest.mark.parametrize("name", TOOLS)
@pytest.mark.parametrize("accept_new, expected", [
    (False, paramiko.RejectPolicy), (True, paramiko.AutoAddPolicy)])
def test_host_key_policy(monkeypatch, name, accept_new, expected):
    mod = load(name)
    fake = FakeClient()
    monkeypatch.setattr(mod.paramiko, "SSHClient", lambda: fake)
    monkeypatch.setattr(mod, "ACCEPT_NEW_HOSTKEYS", accept_new)
    mod.ssh_connect(*TOOLS[name][1])
    assert fake.loaded_known_hosts
    assert isinstance(fake.policy, expected)
