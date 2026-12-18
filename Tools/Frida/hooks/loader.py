# Joins hook JS files in order so no Node build step is needed.
from pathlib import Path

HOOKS_DIR = Path(__file__).resolve().parent

HOOK_ORDER = (
    "state.js",
    "utils.js",
    "kernel32_hooks.js",
    "hid_hooks.js",
    "dll_hooks.js",
    "rpc.js",
)


def load_agent_source(delay_init: bool = True) -> str:
    parts = ["globalThis.__HID_MONITOR_DELAY_INIT__ = true;"] if delay_init else []
    for filename in HOOK_ORDER:
        parts.append((HOOKS_DIR / filename).read_text(encoding="utf-8"))
    return "\n\n".join(parts)
