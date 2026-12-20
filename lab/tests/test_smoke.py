from pathlib import Path

from lab.common.environment import REPO_ROOT


def test_lab_package_imports():
    import lab

    # `lab.__name__ == "lab"` cannot fail — it is the name the import just bound. What has to hold is that the
    # package under test IS the repository's own `lab/` (not a copy installed elsewhere) and that the repository
    # it claims to be is really there.
    assert Path(lab.__file__).resolve().is_relative_to(REPO_ROOT), (lab.__file__, REPO_ROOT)
    assert (REPO_ROOT / "pyproject.toml").is_file()
    assert (REPO_ROOT / "lab" / "__init__.py").is_file()
