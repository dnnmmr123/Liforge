from __future__ import annotations

import sys
from typing import TextIO

BANNER = r"""
 _     _       _____
| |   (_)     |  ___|__  _ __ __ _  ___
| |   | |_____| |_ / _ \| '__/ _` |/ _ \
| |___| |_____|  _| (_) | | | (_| |  __/
|_____|_|     |_|  \___/|_|  \__, |\___|
                             |___/
   LinkedIn & Domain OSINT Pipeline
"""

THEMES: dict[str, str] = {
    "cyan": "\033[96m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "magenta": "\033[95m",
    "red": "\033[91m",
    "white": "\033[97m",
}

RESET = "\033[0m"


def print_banner(
    no_banner: bool = False,
    theme: str = "cyan",
    stream: TextIO = sys.stderr,
) -> None:
    if no_banner:
        return
    use_color = hasattr(stream, "isatty") and stream.isatty()
    color = THEMES.get(theme, "") if use_color else ""
    reset = RESET if color else ""
    stream.write(f"{color}{BANNER}{reset}\n")
