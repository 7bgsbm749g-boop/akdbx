import io
import sys

import pytest


@pytest.fixture(autouse=True)
def no_terminal_input(monkeypatch):
    """Every tested workflow must work without an accessible broker terminal."""
    def reject_input(*args, **kwargs):
        pytest.fail("broker attempted to read terminal input")

    class UnreadableStdin(io.StringIO):
        read = reject_input
        readline = reject_input

    monkeypatch.setattr(sys, "stdin", UnreadableStdin())
    monkeypatch.setattr("builtins.input", reject_input)
    monkeypatch.setattr("getpass.getpass", reject_input)


# The built-in card processor list is data that signed submissions change
# (docs/card-processors.md): a submission pull request holds only that file, and
# a removal ships at once. So tests never read it: they use this fixed list of
# the origins their fixture pages model, and a list change needs no test change.
TEST_PROCESSORS = ('https://checkoutshopper-live.adyen.com', 'https://js.stripe.com',
                   'https://www.computop-paygate.com')


@pytest.fixture(autouse=True)
def fixed_processor_list(monkeypatch):
    from akdbx import card_processor, processor_list
    monkeypatch.setattr(card_processor, 'PROCESSOR_ORIGINS', TEST_PROCESSORS)
    monkeypatch.setattr(processor_list, 'PROCESSOR_ORIGINS', TEST_PROCESSORS)


@pytest.fixture
def tmp_path(tmp_path_factory):
    # Evidence roots can be long. Keep AF_UNIX test sockets below sun_path.
    return tmp_path_factory.mktemp('t')


@pytest.fixture(autouse=True)
def private_state_home(tmp_path_factory, monkeypatch):
    """A Linux broker saves its unlock-link block under XDG_STATE_HOME: never the real home."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path_factory.mktemp("state-home")))


@pytest.fixture(autouse=True)
def no_agent_desktop_slot(monkeypatch):
    """An agent desktop's slot variable must not reach the tests' CLI requests."""
    monkeypatch.delenv("AGENT_DESKTOP_SLOT", raising=False)
    monkeypatch.delenv("AKDBX_BROWSER_PROFILE_ROOT", raising=False)


@pytest.fixture(autouse=True)
def no_android_devices(tmp_path_factory, monkeypatch):
    """The host's own Android device file must not reach a test broker."""
    monkeypatch.setenv("AKDBX_ANDROID_DEVICES", str(tmp_path_factory.mktemp("android") / "android-devices.json"))


@pytest.fixture(autouse=True)
def no_memory_guard(monkeypatch):
    """Tests run serve inside pytest: never lock the test process's own memory.

    tests/test_memory_guard.py sets the real block in child processes.
    """
    from akdbx import memory_guard
    monkeypatch.setattr(memory_guard, "block_memory_reads", lambda: None)


def pytest_configure(config):
    config.addinivalue_line('markers', 'isolate_origins(*origins): the synthetic card Chrome isolates these origins')


@pytest.fixture(autouse=True)
def no_real_codename(tmp_path_factory, monkeypatch):
    """Pages name the broker: never with a codename from the real account (Windows reads LOCALAPPDATA)."""
    from akdbx import broker_name
    folder = tmp_path_factory.mktemp("codename") / "broker-identity"
    monkeypatch.setattr(broker_name, "default_directory", lambda: folder)
