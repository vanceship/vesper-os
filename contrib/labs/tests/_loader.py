"""Dynamic module loader for archived `contrib/labs/` unit tests."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[3]
PYTHON_ROOT = REPO_ROOT / "python"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def load_vesper_module(module_alias: str, rel_path: str) -> ModuleType:
    """Dynamically load a pure-stdlib module from `REPO_ROOT / rel_path` (or `PYTHON_ROOT / rel_path`)."""
    if module_alias in sys.modules:
        return sys.modules[module_alias]
    target = (REPO_ROOT / rel_path).resolve()
    if not target.is_file():
        py_target = (PYTHON_ROOT / rel_path).resolve()
        if py_target.is_file():
            target = py_target
    if not target.is_file():
        raise FileNotFoundError(f"Module file not found: {target}")
    spec = importlib.util.spec_from_file_location(module_alias, str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create module spec for {target}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_alias] = module
    spec.loader.exec_module(module)
    return module
