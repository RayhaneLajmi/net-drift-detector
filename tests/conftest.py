import shutil
from pathlib import Path

import pytest

from netdrift.config import load_inventory, load_rules

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def rules():
    return load_rules(ROOT / "config" / "rules.yaml")


@pytest.fixture
def project(tmp_path):
    """A throwaway copy of the example project, so tests may modify baselines."""
    for folder in ("config", "baselines", "mock_configs"):
        shutil.copytree(ROOT / folder, tmp_path / folder)
    return tmp_path


@pytest.fixture
def devices(project):
    return load_inventory(project / "config" / "inventory.yaml")


def cli_args(project, *args):
    return [
        "--inventory", str(project / "config" / "inventory.yaml"),
        "--rules", str(project / "config" / "rules.yaml"),
        "--db", str(project / "netdrift.db"),
        *args,
    ]
