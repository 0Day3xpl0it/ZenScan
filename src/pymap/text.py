"""Text sanitising shared by scripts and output formatters."""

import re

# C0/C1 controls (except tab and newline), surrogates and non-characters
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]")


def clean_text(value: str) -> str:
    """Strip characters that break XML or turn text reports into binary files."""
    return _UNSAFE.sub("", value.replace("\r\n", "\n"))


def one_line(value: str) -> str:
    """Clean a value that must not add lines or tab-separated fields to a report."""
    return " ".join(clean_text(value).split())
