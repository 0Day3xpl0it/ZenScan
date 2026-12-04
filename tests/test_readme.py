"""The README must document every command-line option and script."""

from pathlib import Path

from zenscan.cli import build_parser
from zenscan.scripts import BUILTIN_SCRIPTS

README = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")


def test_every_option_is_documented():
    missing = [
        flag
        for action in build_parser()._actions
        for flag in action.option_strings
        if flag != "-T" and f"`{flag}" not in README
    ]
    assert not missing
    assert "`-T 0`" in README


def test_every_script_is_documented():
    assert not [name for name in BUILTIN_SCRIPTS if f"| `{name}` |" not in README]
