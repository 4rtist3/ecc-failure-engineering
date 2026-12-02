import json
from pathlib import Path

import pytest

from lab.common.schemas import validate

FIXTURES = Path(__file__).resolve().parents[2] / "packages" / "schemas" / "fixtures"


def _cases(kind):
    return sorted((FIXTURES / kind).glob("*.json"))


@pytest.mark.parametrize("path", _cases("valid"), ids=lambda p: p.name)
def test_valid_fixture(path):
    errors = validate(path.name.split("__")[0], json.loads(path.read_text()))
    assert errors == []


@pytest.mark.parametrize("path", _cases("invalid"), ids=lambda p: p.name)
def test_invalid_fixture(path):
    errors = validate(path.name.split("__")[0], json.loads(path.read_text()))
    assert errors != []


def test_fixture_counts():
    assert len(_cases("valid")) == 5
    assert len(_cases("invalid")) == 10
