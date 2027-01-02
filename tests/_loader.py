"""Pure-stdlib dynamic module loader for VesperOS repository dev/CI scripts and tests."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_ROOT = REPO_ROOT / "scripts"


def load_vesper_module(module_alias: str, rel_path: str) -> ModuleType:
    """Load a Python module from `REPO_ROOT / rel_path` (or `SCRIPTS_ROOT / basename`) and register it in `sys.modules`."""
    if module_alias in sys.modules:
        return sys.modules[module_alias]

    target = (REPO_ROOT / rel_path).resolve()
    if not target.is_file():
        script_target = (SCRIPTS_ROOT / Path(rel_path).name).resolve()
        if script_target.is_file():
            target = script_target
    if not target.is_file():
        raise FileNotFoundError(f"Module file not found: {target}")

    spec = importlib.util.spec_from_file_location(module_alias, str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create module spec for {target}")

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_alias] = module
    spec.loader.exec_module(module)
    return module
