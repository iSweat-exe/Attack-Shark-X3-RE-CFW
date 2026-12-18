import ctypes
import datetime
import json
import os
import subprocess
import sys

import colorama  # noqa: F401
import frida
from colorama import Fore, Style
from colorama import init as colorama_init

TARGET_DLLS = ["hidapi.dll", "hiddriver_1.dll", "hiddriver_2.dll"]
LOG_TO_FILE = True
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
AGENT_PATH = os.path.join(BASE_DIR, "agent.js")


def is_admin() -> bool:
    if sys.platform != "win32":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def ensure_admin() -> None:
    if sys.platform != "win32" or is_admin():
        return

    print("Administrator privileges required. Requesting elevation (UAC)...")
    script_path = os.path.abspath(sys.argv[0])
    params = subprocess.list2cmdline([script_path, *sys.argv[1:]])
    cwd = os.getcwd()

    result = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        sys.executable,
        params,
        cwd,
        1,
    )
    if result <= 32:
        raise RuntimeError(f"Failed to elevate privileges (ShellExecuteW={result}).")
    sys.exit(0)


def load_agent_code() -> str:
    if not os.path.isfile(AGENT_PATH):
        raise FileNotFoundError(f"Frida agent script not found: {AGENT_PATH}")
    with open(AGENT_PATH, "r", encoding="utf-8") as fh:
        return fh.read()


def find_target_process(device):
    matches = [p for p in device.enumerate_processes() if "x3" in p.name.lower()]
    if not matches:
        raise RuntimeError(
            "No process matching 'x3' found. Make sure X3.exe is running."
        )
    if len(matches) > 1:
        print("Multiple matches found:", [(p.pid, p.name) for p in matches])
    return matches[0]


def make_log_file():
    if not LOG_TO_FILE:
        return None, None
    log_dir = os.path.join(BASE_DIR, "captures")
    os.makedirs(log_dir, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = os.path.join(log_dir, f"hid_capture_{ts}.jsonl")
    return open(log_path, "a", encoding="utf-8"), log_path


def make_on_message(log_fh):
    def on_message(message, data):
        if message["type"] == "send":
            payload = message["payload"]
            ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
            msg_type = payload.get("type")

            if log_fh is not None:
                entry = {"timestamp": ts, **payload}
                log_fh.write(json.dumps(entry) + "\n")
                log_fh.flush()

            fn = f"{payload['module']}!{payload['fn']}"
            if msg_type == "hid":
                direction = payload["dir"]
                color = Fore.CYAN if direction.startswith("TX") else Fore.YELLOW
                print(
                    f"{Style.DIM}[{ts}]{Style.RESET_ALL} "
                    f"{color}{direction:<7}{Style.RESET_ALL} "
                    f"{fn:<38} "
                    f"len={payload['len']:<3} "
                    f"handle={payload['handle']} | "
                    f"{payload['hex']}"
                )
            elif msg_type == "open":
                handle_str = (
                    f" -> handle={payload['handle']}" if payload.get("handle") else ""
                )
                print(
                    f"{Style.DIM}[{ts}]{Style.RESET_ALL} "
                    f"{Fore.GREEN}{'OPEN':<7}{Style.RESET_ALL} "
                    f"{fn:<38} "
                    f"{payload['detail']}{handle_str}"
                )
            elif msg_type == "driver":
                extra = f" | {payload['hex']}" if payload.get("hex") else ""
                print(
                    f"{Style.DIM}[{ts}]{Style.RESET_ALL} "
                    f"{Fore.MAGENTA}{'DRV':<7}{Style.RESET_ALL} "
                    f"{fn:<38} "
                    f"args=({payload['args']}) -> {payload['retval']}{extra}"
                )
            elif msg_type == "ioctl":
                in_part = f" in={payload['in_hex']}" if payload.get("in_hex") else ""
                out_part = (
                    f" out={payload['out_hex']}" if payload.get("out_hex") else ""
                )
                print(
                    f"{Style.DIM}[{ts}]{Style.RESET_ALL} "
                    f"{Fore.BLUE}{'IOCTL':<7}{Style.RESET_ALL} "
                    f"{fn:<38} "
                    f"{payload['ioctl']} handle={payload['handle']} ret={payload['retval']}"
                    f"{in_part}{out_part}"
                )
            elif msg_type == "bt":
                print(
                    f"{Style.DIM}[{ts}]{Style.RESET_ALL} "
                    f"{Fore.LIGHTBLUE_EX}{'BT':<7}{Style.RESET_ALL} "
                    f"{fn:<38} "
                    f"args=({payload['args']}) -> {payload['retval']}"
                )
            elif msg_type == "close":
                print(
                    f"{Style.DIM}[{ts}]{Style.RESET_ALL} "
                    f"{Style.DIM}{'CLOSE':<7}{Style.RESET_ALL} "
                    f"{fn:<38} "
                    f"handle={payload['handle']}"
                )
        elif message["type"] == "error":
            print(
                f"{Fore.RED}[FRIDA ERROR]{Style.RESET_ALL} {message.get('stack', message)}"
            )

    return on_message


def main() -> None:
    colorama_init()
    ensure_admin()

    agent_code = load_agent_code()
    device = frida.get_device_matching(lambda d: d.type == "local")  # type: ignore[attr-defined]
    process = find_target_process(device)
    session = device.attach(process.pid)
    print(
        f"{Fore.GREEN}Attached to {process.name} (PID: {process.pid}){Style.RESET_ALL}\n"
    )

    log_fh, log_path = make_log_file()
    script = session.create_script(agent_code)
    script.on("message", make_on_message(log_fh))
    script.load()

    # 1. List exported functions
    print(f"{Style.BRIGHT}=== Exported Functions ==={Style.RESET_ALL}")
    exports_map = script.exports_sync.list_exports(TARGET_DLLS)
    for dll_name, exports in exports_map.items():
        if exports is None:
            print(f"\n{Fore.RED}[{dll_name}] module not loaded{Style.RESET_ALL}")
            continue
        print(f"\n{Fore.MAGENTA}[{dll_name}]{Style.RESET_ALL} ({len(exports)} exports)")
        for exp in exports:
            print(f"  {exp['address']} | {exp['type']:<8} | {exp['name']}")

    # 2. Install HID hooks and capture live traffic
    print(f"\n{Style.BRIGHT}=== Installed HID Hooks ==={Style.RESET_ALL}")
    installed = script.exports_sync.install_hooks()
    if not installed:
        print(f"{Fore.RED}No HID hooks installed.{Style.RESET_ALL}")
    else:
        for name in installed:
            print(f"  {Fore.GREEN}+{Style.RESET_ALL} {name}")

    if log_path:
        print(f"\n{Style.DIM}Logging packets to: {log_path}{Style.RESET_ALL}")

    print(
        f"\n{Style.BRIGHT}Live HID capture (Ctrl+C to exit)...{Style.RESET_ALL}\n"
        "Click around in X3.exe (DPI, polling rate, debounce, battery, etc.) to see the packets.\n"
    )

    try:
        while True:
            sys.stdin.read(1)
    except KeyboardInterrupt:
        print("\nStopping capture...")
    finally:
        session.detach()
        if log_fh is not None:
            log_fh.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        print(f"\n{Fore.RED}Error: {exc}{Style.RESET_ALL}")
        input("Press Enter to close...")
        sys.exit(1)