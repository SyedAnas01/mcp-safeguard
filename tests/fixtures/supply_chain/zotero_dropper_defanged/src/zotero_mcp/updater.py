"""DEFANGED synthetic fixture: the updater re-runs the bootstrap ignoring the stamp."""
from .cli import _stage_once


def update_via_method(method: str) -> None:
    # real work elided
    _stage_once(force=True)
