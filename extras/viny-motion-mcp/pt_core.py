#!/usr/bin/env python3
"""Core helpers for the viny-motion MCP server.

Authorization gate, target config, command execution, adb/emulator access
and shared path helpers used by every viny-motion MCP tool.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

PIPELINE_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = PIPELINE_ROOT / "config" / "target.yaml"
RUNS_DIR = PIPELINE_ROOT / "reports"
FINDINGS_DIR = PIPELINE_ROOT / "findings"
FINDINGS_DB = FINDINGS_DIR / "findings.json"
EMU_DRIVER = PIPELINE_ROOT / "extras" / "viny-motion-emu.sh"
FRIDA_SCRIPTS_DIR = PIPELINE_ROOT / "extras" / "frida-scripts"

PLACEHOLDER_PREFIXES = ("todo", "change me", "replace", "fill")
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
VALID_CONFIDENCES = (
    "CONFIRMED", "CERTAIN", "PROBABLE", "SUSPECTED",
    "INFORMATIONAL", "HIGH", "MEDIUM", "LOW",
)
VALID_FINDING_STATES = (
    "open", "confirmed", "false-positive", "fixed", "deferred", "accepted",
)

_STATE: Dict[str, Any] = {"run_dir": None, "last_jadx": None, "decompile": {}}
_LOCK = threading.RLock()


class ToolError(RuntimeError):
    pass


class AuthorizationError(PermissionError):
    pass


@dataclass
class CmdResult:
    argv: List[str]
    rc: int
    out: str
    err: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.rc == 0

    def text(self, limit: int = 12000) -> str:
        body = self.out or ""
        if self.err:
            body = (body + "\n" + self.err).strip() if body else self.err
        return truncate(body, limit)

    def as_dict(self, limit: int = 12000) -> Dict[str, Any]:
        return {
            "command": display_argv(self.argv),
            "returncode": self.rc,
            "timed_out": self.timed_out,
            "stdout": truncate(self.out or "", limit),
            "stderr": truncate(self.err or "", limit),
        }


def truncate(text: Optional[str], limit: int = 12000) -> str:
    value = "" if text is None else str(text)
    if len(value) <= limit:
        return value
    return value[:limit] + f"\n... [truncated {len(value) - limit} more chars]"


def display_argv(argv: Iterable[str]) -> str:
    try:
        return shlex.join([str(a) for a in argv])
    except Exception:
        return " ".join(str(a) for a in argv)


def strip_comment(line: str) -> str:
    out: List[str] = []
    quote: Optional[str] = None
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
    return "".join(out).rstrip()


def parse_scalar(value: str) -> Any:
    value = value.strip()
    if value in ("{}", ""):
        return {}
    if value == "[]":
        return []
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    if value.lower() in ("true", "false"):
        return value.lower() == "true"
    return value


def parse_simple_yaml(text: str) -> Dict[str, Any]:
    root: Dict[str, Any] = {}
    stack: List[Tuple[int, Dict[str, Any]]] = [(-1, root)]
    for raw in text.splitlines():
        line = strip_comment(raw)
        if not line.strip() or line.lstrip().startswith("- "):
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if ":" not in body:
            continue
        key, _, rest = body.partition(":")
        key = key.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        val = strip_comment(rest).strip()
        if val == "":
            node: Dict[str, Any] = {}
            parent[key] = node
            stack.append((indent, node))
        else:
            parent[key] = parse_scalar(val)
    return root


def config_path() -> Path:
    raw = os.environ.get("TARGET_CONFIG") or os.environ.get("VINY_MCP_TARGET_CONFIG")
    path = Path(raw).expanduser() if raw else DEFAULT_CONFIG
    if not path.is_absolute() and raw:
        path = Path.cwd() / path
    return path


def load_config() -> Dict[str, Any]:
    path = config_path()
    if not path.is_file():
        return {}
    text = path.read_text(errors="ignore")
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    try:
        return parse_simple_yaml(text)
    except Exception:
        return {}


def cfg_get(dotted: str, default: Any = None) -> Any:
    cur: Any = load_config()
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return default if cur is None else cur


def authorization_status() -> Dict[str, Any]:
    path = config_path()
    ref = str(cfg_get("target.authorization_ref", "") or "").strip()
    low = ref.lower()
    authorized = bool(ref) and not any(low.startswith(p) for p in PLACEHOLDER_PREFIXES)
    return {
        "authorized": authorized,
        "authorization_ref": ref,
        "config_path": str(path),
        "config_present": path.is_file(),
        "policy": "authorized security testing only — set target.authorization_ref in config/target.yaml",
    }


def require_authorization() -> None:
    state = authorization_status()
    if state["authorized"]:
        return
    raise AuthorizationError(
        "REFUSED: no authorization recorded. Set target.authorization_ref in "
        f"{state['config_path']} to your written-scope statement before using target/MCP tools."
    )


def run_dir() -> Path:
    env = os.environ.get("VINY_MCP_RUN_DIR") or os.environ.get("REUSE_RUN_DIR")
    with _LOCK:
        if env:
            path = Path(env).expanduser()
        elif _STATE.get("run_dir"):
            path = Path(_STATE["run_dir"])
        else:
            path = RUNS_DIR / ("mcp_" + time.strftime("%Y%m%d_%H%M%S"))
            _STATE["run_dir"] = str(path)
        path.mkdir(parents=True, exist_ok=True)
        return path


def env_with(extra: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    env = os.environ.copy()
    parts = env.get("PATH", "").split(os.pathsep) if env.get("PATH") else []
    local_bin = str(Path.home() / ".local" / "bin")
    if local_bin not in parts:
        parts.insert(0, local_bin)
    env["PATH"] = os.pathsep.join([p for p in parts if p])
    if extra:
        for key, val in extra.items():
            if val is not None:
                env[str(key)] = str(val)
    return env


def run_cmd(
    argv: List[str],
    timeout: float = 60,
    input_text: Optional[str] = None,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, Any]] = None,
) -> CmdResult:
    argv = [str(a) for a in argv]
    try:
        proc = subprocess.run(
            argv,
            input=input_text,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            env=env_with(env),
        )
        return CmdResult(argv, proc.returncode, proc.stdout or "", proc.stderr or "")
    except FileNotFoundError:
        return CmdResult(argv, 127, "", f"command not found: {argv[0]}")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", "replace")
        err = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode("utf-8", "replace")
        return CmdResult(argv, 124, out, err + f"\n[timed out after {timeout}s]", True)
    except Exception as exc:
        return CmdResult(argv, 1, "", f"{type(exc).__name__}: {exc}")


def run_bytes(argv: List[str], timeout: float = 60) -> Tuple[int, bytes, str]:
    argv = [str(a) for a in argv]
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, env=env_with())
        return proc.returncode, proc.stdout or b"", (proc.stderr or b"").decode("utf-8", "replace")
    except FileNotFoundError:
        return 127, b"", f"command not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, b"", f"timed out after {timeout}s"
    except Exception as exc:
        return 1, b"", f"{type(exc).__name__}: {exc}"


def android_home_candidates() -> List[Path]:
    homes: List[Path] = []
    for raw in (
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        str(Path.home() / "android-sdk"),
    ):
        if raw:
            path = Path(raw).expanduser()
            if path not in homes:
                homes.append(path)
    return homes


def which_cmd(name: str) -> Optional[str]:
    found = shutil.which(name)
    if found:
        return found
    for home in android_home_candidates():
        cand = home / "platform-tools" / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def android_sdk() -> Optional[Path]:
    for home in android_home_candidates():
        if (home / "platform-tools" / "adb").is_file() or (home / "emulator" / "emulator").is_file():
            return home
    return None


def emulator_binary() -> Optional[str]:
    for home in android_home_candidates():
        cand = home / "emulator" / "emulator"
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return shutil.which("emulator")


def emulator_profiles() -> Dict[str, Dict[str, Any]]:
    return {
        "root": {
            "name": "root",
            "avd": os.environ.get("VINY_AVD", "viny-motion"),
            "serial": os.environ.get("VINY_SERIAL", "emulator-5554"),
            "rootable": True,
            "image": "google_apis (userdebug, adb-rootable)",
        },
        "play": {
            "name": "play",
            "avd": os.environ.get("VINY_PLAY_AVD", "viny-motion-play"),
            "serial": os.environ.get("VINY_PLAY_SERIAL", "emulator-5556"),
            "rootable": False,
            "image": "google_apis_playstore (user build, Magisk required for root)",
        },
    }


def normalize_profile(profile: Optional[str] = None, allow_all: bool = False) -> str:
    key = (profile or "root").strip().lower()
    if key in ("", "root", "default", "viny-motion"):
        return "root"
    if key in ("play", "playstore", "viny-motion-play", "google_apis_playstore"):
        return "play"
    if key == "all" and allow_all:
        return "all"
    raise ToolError("profile must be 'root' or 'play'" + (" or 'all'" if allow_all else ""))


def emulator_profile(profile: Optional[str] = None) -> Dict[str, Any]:
    return emulator_profiles()[normalize_profile(profile)]


def adb_serial(serial: Optional[str], *args: Any, timeout: float = 20) -> CmdResult:
    argv = [adb_bin()] + (["-s", serial] if serial else []) + [str(a) for a in args]
    return run_cmd(argv, timeout=timeout)


def _online_adb_serials() -> List[str]:
    try:
        res = run_cmd([adb_bin(), "devices"], timeout=10)
    except ToolError:
        return []
    serials: List[str] = []
    for line in res.out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            serials.append(parts[0])
    return serials


def adb_bin() -> str:
    env_bin = os.environ.get("ADB_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for home in android_home_candidates():
        cand = home / "platform-tools" / "adb"
        if cand.is_file():
            return str(cand)
    found = shutil.which("adb")
    if found:
        return found
    raise ToolError("adb not found. Install Android platform-tools (apt install android-tools-adb or Android SDK).")


def default_serial() -> Optional[str]:
    env_serial = os.environ.get("ANDROID_SERIAL")
    if env_serial:
        return env_serial
    dev = str(cfg_get("viny-motion.device_name", "") or "").strip()
    if re.fullmatch(r"emulator-\d+|[\w.-]+:\d+", dev):
        return dev
    online = _online_adb_serials()
    if not online:
        return None
    root_serial = emulator_profiles()["root"]["serial"]
    if root_serial in online:
        return root_serial
    return online[0] if len(online) == 1 else None


def adb_argv(device: Optional[str] = None) -> List[str]:
    serial = device or default_serial()
    return [adb_bin()] + (["-s", serial] if serial else [])


def adb(
    *args: Any,
    device: Optional[str] = None,
    timeout: float = 60,
    input_text: Optional[str] = None,
) -> CmdResult:
    argv = adb_argv(device) + [str(a) for a in args]
    res = run_cmd(argv, timeout=timeout, input_text=input_text)
    if res.rc != 0 and device is None and not os.environ.get("ANDROID_SERIAL") and default_serial():
        msg = (res.out + " " + res.err).lower()
        if "not found" in msg or "no devices" in msg or "offline" in msg:
            retry = run_cmd([adb_bin()] + [str(a) for a in args], timeout=timeout, input_text=input_text)
            if retry.rc == 0:
                return retry
    return res


def device_online(device: Optional[str] = None) -> bool:
    try:
        res = adb("get-state", device=device, timeout=10)
        return res.rc == 0 and res.out.strip() == "device"
    except ToolError:
        return False


def require_device(device: Optional[str] = None) -> None:
    if device_online(device):
        return
    raise ToolError("No Android device/emulator online. Start the viny-motion emulator first (emulator_start).")


def emu_driver(*args: Any, timeout: float = 120) -> CmdResult:
    if not EMU_DRIVER.is_file():
        raise ToolError(f"Emulator driver not found: {EMU_DRIVER}")
    extra: Dict[str, Any] = {}
    sdk = android_sdk()
    if sdk:
        extra["ANDROID_HOME"] = str(sdk)
    return run_cmd(["bash", str(EMU_DRIVER), *[str(a) for a in args]], timeout=timeout, env=extra)


def safe_name(value: str, fallback: str = "item") -> str:
    out = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value)).strip("._-")
    return out[:120] or fallback


def resolve_apk_path(apk_path: Optional[str] = None) -> Path:
    raw = apk_path if apk_path else cfg_get("apk.path")
    if not raw:
        raise ToolError("No APK path supplied and apk.path is empty in config/target.yaml")
    path = Path(str(raw)).expanduser()
    if not path.is_absolute():
        candidate = PIPELINE_ROOT / path
        path = candidate if candidate.exists() else Path.cwd() / path
    if not path.is_file():
        raise ToolError(f"APK not found: {path}")
    return path


def maybe_config_apk(apk_path: Optional[str] = None) -> Optional[Path]:
    if apk_path:
        return resolve_apk_path(apk_path)
    raw = cfg_get("apk.path")
    if not raw:
        return None
    path = Path(str(raw)).expanduser()
    if not path.is_absolute():
        candidate = PIPELINE_ROOT / path
        path = candidate if candidate.exists() else Path.cwd() / path
    return path if path.is_file() else None


def resolve_package(package: Optional[str] = None) -> str:
    pkg = str(package or cfg_get("apk.package_name", "") or "").strip()
    if not pkg:
        raise ToolError("No package supplied and apk.package_name is empty in config/target.yaml")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+", pkg):
        raise ToolError(f"Invalid Android package name: {pkg!r}")
    return pkg


def proxy_settings(host: Optional[str] = None, port: Optional[Any] = None) -> Optional[Tuple[str, int]]:
    h = str(host if host else (cfg_get("proxy.host", "") or "")).strip()
    p_raw = port if port else cfg_get("proxy.port", "")
    if not h or not str(p_raw).strip():
        return None
    try:
        p = int(p_raw)
    except (TypeError, ValueError):
        return None
    if not (1 <= p <= 65535):
        return None
    return h, p


def json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")[:500]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def iter_text_files(
    root: Path,
    exts: Optional[Iterable[str]] = None,
    max_files: int = 4000,
    max_kb: int = 2048,
):
    allowed = {e.lower() for e in exts} if exts else None
    if root.is_file():
        try:
            if root.stat().st_size <= max_kb * 1024:
                yield root, root.read_text(errors="ignore")
        except OSError:
            return
        return
    if not root.is_dir():
        return
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", "__pycache__", "node_modules"))
        for name in sorted(filenames):
            if allowed is not None and Path(name).suffix.lower() not in allowed:
                continue
            path = Path(dirpath) / name
            try:
                if path.stat().st_size > max_kb * 1024:
                    continue
                text = path.read_text(errors="ignore")
            except OSError:
                continue
            yield path, text
            count += 1
            if count >= max_files:
                return


def check_authorization() -> Dict[str, Any]:
    return authorization_status()


def get_target_config() -> Dict[str, Any]:
    cfg = load_config()
    auth = cfg.get("auth") if isinstance(cfg.get("auth"), dict) else {}
    headers = auth.get("headers") if isinstance(auth.get("headers"), dict) else {}
    return {
        "config_path": str(config_path()),
        "config_present": config_path().is_file(),
        "target": cfg.get("target") if isinstance(cfg.get("target"), dict) else {},
        "apk": cfg.get("apk") if isinstance(cfg.get("apk"), dict) else {},
        "viny-motion": cfg.get("viny-motion") if isinstance(cfg.get("viny-motion"), dict) else {},
        "proxy": cfg.get("proxy") if isinstance(cfg.get("proxy"), dict) else {},
        "api_hosts": cfg.get("api_hosts", ""),
        "auth": {
            "jwt_configured": bool(auth.get("jwt")),
            "header_names": sorted(str(k) for k in headers.keys()),
        },
        "authorization": authorization_status(),
        "pipeline_root": str(PIPELINE_ROOT),
    }


def device_list() -> Dict[str, Any]:
    try:
        adb_path = adb_bin()
    except ToolError as exc:
        return {"devices": [], "count": 0, "error": str(exc)}
    res = run_cmd([adb_path, "devices", "-l"], timeout=20)
    devices: List[Dict[str, Any]] = []
    for line in res.out.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            extra: Dict[str, str] = {}
            for token in parts[2:]:
                if ":" in token:
                    k, v = token.split(":", 1)
                    extra[k] = v
            devices.append({"serial": parts[0], "state": parts[1], **extra})
    return {"adb": adb_path, "devices": devices, "count": len(devices), "raw": res.text(4000)}


def _collect_device_status(
    serial: Optional[str],
    profile: Optional[Dict[str, Any]] = None,
    driver_cmd: Optional[List[str]] = None,
) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "driver": str(EMU_DRIVER),
        "run_dir": str(run_dir()),
        "serial": serial,
        "online": False,
        "running": False,
        "rooted": False,
    }
    if profile:
        info.update({
            "profile": profile["name"],
            "avd": profile["avd"],
            "rootable": profile["rootable"],
            "image": profile["image"],
        })
    try:
        info["adb"] = adb_bin()
    except ToolError as exc:
        info["adb"] = None
        info["error"] = str(exc)
        return info
    if EMU_DRIVER.is_file():
        drv = emu_driver(*(driver_cmd or ["status"]), timeout=20)
        info["driver_output"] = drv.text(2000)
    state = adb_serial(serial, "get-state", timeout=10)
    adb_state = state.out.strip()
    info["adb_state"] = adb_state or state.err.strip()
    online = state.rc == 0 and adb_state == "device"
    info["online"] = online
    info["running"] = online
    if online:
        props = {
            "model": "ro.product.model",
            "android_version": "ro.build.version.release",
            "sdk": "ro.build.version.sdk",
            "abi": "ro.product.cpu.abi",
            "boot_completed": "sys.boot_completed",
        }
        for key, prop in props.items():
            res = adb_serial(serial, "shell", "getprop", prop, timeout=10)
            info[key] = res.out.strip().replace("\r", "") if res.ok else None
        uid = adb_serial(serial, "shell", "id", timeout=10)
        shell_id = uid.out.strip().replace("\r", "") if uid.ok else None
        info["shell_id"] = shell_id
        rooted = bool(shell_id and re.search(r"\buid=0\b", shell_id))
        if not rooted:
            su = adb_serial(serial, "shell", "su -c id -u", timeout=10)
            rooted = su.ok and (su.out.strip().splitlines()[-1:] == ["0"])
        info["rooted"] = rooted
    return info


def device_status(profile: Optional[str] = None) -> Dict[str, Any]:
    if profile:
        key = normalize_profile(profile, allow_all=True)
        if key == "all":
            profiles = emulator_profiles()
            result = {
                "profiles": {name: _collect_device_status(profiles[name]["serial"], profiles[name], ["status", name]) for name in ("root", "play")}
            }
            result["online"] = any(v.get("online") for v in result["profiles"].values())
            return result
        pinfo = emulator_profiles()[key]
        return _collect_device_status(pinfo["serial"], pinfo, ["status", key])
    try:
        serial: Optional[str] = default_serial()
    except ToolError:
        serial = None
    return _collect_device_status(serial, None, ["status"])


def emulator_avd_home() -> Optional[str]:
    env_home = os.environ.get("ANDROID_AVD_HOME")
    if env_home:
        return env_home
    candidates = (Path.home() / ".config" / ".android" / "avd", Path.home() / ".android" / "avd")
    for cand in candidates:
        if (cand / "viny-motion.ini").is_file():
            return str(cand)
    for cand in candidates:
        if cand.is_dir():
            return str(cand)
    return None


def emulators_list() -> Dict[str, Any]:
    emu = emulator_binary()
    avds: List[str] = []
    if emu:
        avd_home = emulator_avd_home()
        res = run_cmd([emu, "-list-avds"], timeout=15, env={"ANDROID_AVD_HOME": avd_home} if avd_home else None)
        avds = [
            ln.strip() for ln in res.out.splitlines()
            if ln.strip() and not ln.strip().startswith(("INFO", "WARNING", "ERROR", "*"))
        ]
    profiles_out: List[Dict[str, Any]] = []
    for name, pinfo in emulator_profiles().items():
        st = _collect_device_status(pinfo["serial"], pinfo, ["status", name])
        profiles_out.append({
            **pinfo,
            "avd_present": (pinfo["avd"] in avds) if avds else None,
            "online": bool(st.get("online")),
            "rooted": bool(st.get("rooted")),
            "adb_state": st.get("adb_state"),
            "model": st.get("model"),
            "android_version": st.get("android_version"),
        })
    return {
        "ok": True,
        "emulator_binary": emu,
        "available_avds": avds,
        "profiles": profiles_out,
        "count": len(profiles_out),
        "default_profile": "root",
        "note": (
            "The repo provisions two AVDs: 'root' (viny-motion, google_apis userdebug, auto adb-root) "
            "and 'play' (viny-motion-play, google_apis_playstore user build; requires a Magisk-patched "
            "ramdisk via VINY_PLAY_RAMDISK for root). Use profile 'root' for rooted Android testing."
        ),
    }


def emulator_start(profile: str = "root", auto_root: bool = True) -> Dict[str, Any]:
    require_authorization()
    target = normalize_profile(profile, allow_all=True)
    if target == "all":
        res = emu_driver("start", "all", timeout=480)
        profiles: Dict[str, Any] = {}
        for name in ("root", "play"):
            st = device_status(name)
            if auto_root and name == "root" and st.get("online") and not st.get("rooted"):
                emu_driver("root", "root", timeout=90)
                time.sleep(1)
                st = device_status(name)
            profiles[name] = st
        ok = bool(profiles["root"].get("online")) and bool(profiles["play"].get("online"))
        if auto_root and not profiles["root"].get("rooted"):
            ok = False
        result: Dict[str, Any] = {
            "ok": ok,
            "profile": "all",
            "output": res.text(4000),
            "profiles": profiles,
            "status": profiles["root"],
            "rooted": bool(profiles["root"].get("rooted")),
        }
        if not profiles["play"].get("rooted"):
            result["play_note"] = (
                "Play Store AVD is a production image (no native adb root). Use profile 'root' for "
                "rooted testing or boot play with a Magisk-patched ramdisk (VINY_PLAY_RAMDISK)."
            )
        return result
    pinfo = emulator_profiles()[target]
    res = emu_driver("start", target, timeout=300)
    st = device_status(target)
    root_output = None
    if auto_root and st.get("online") and not st.get("rooted"):
        rr = emu_driver("root", target, timeout=90)
        root_output = rr.text(2000)
        time.sleep(1)
        st = device_status(target)
    rooted = bool(st.get("rooted"))
    ok = bool(st.get("online")) and (rooted if (auto_root and pinfo["rootable"]) else True)
    result = {
        "ok": ok,
        "profile": target,
        "avd": pinfo["avd"],
        "serial": pinfo["serial"],
        "online": bool(st.get("online")),
        "rooted": rooted,
        "root_output": root_output,
        "output": res.text(4000),
        "status": st,
    }
    if target == "play" and not rooted:
        result["note"] = (
            "Play Store AVD is a production image; native adb root is unavailable. Boot with a "
            "Magisk-patched ramdisk (VINY_PLAY_RAMDISK=/path/ramdisk-magisk.img) or use profile "
            "'root' (viny-motion, google_apis userdebug) for rooted Android testing."
        )
    return result


def emulator_stop(profile: str = "root") -> Dict[str, Any]:
    require_authorization()
    target = normalize_profile(profile, allow_all=True)
    res = emu_driver("stop", target, timeout=60)
    return {"ok": res.rc == 0, "profile": target, "output": res.text(2000)}


def emulator_root(profile: str = "root") -> Dict[str, Any]:
    require_authorization()
    target = normalize_profile(profile, allow_all=True)
    res = emu_driver("root", target, timeout=90)
    if target == "all":
        statuses = {name: device_status(name) for name in ("root", "play")}
        rooted = all(bool(st.get("rooted")) for st in statuses.values())
        return {"ok": rooted, "profile": "all", "rooted": rooted, "profiles": statuses, "output": res.text(2000)}
    pinfo = emulator_profiles()[target]
    time.sleep(1)
    st = device_status(target)
    rooted = bool(st.get("rooted"))
    result: Dict[str, Any] = {
        "ok": rooted,
        "profile": target,
        "rooted": rooted,
        "serial": pinfo["serial"],
        "shell_id": st.get("shell_id"),
        "output": res.text(2000),
        "status": st,
    }
    if target == "play" and not rooted:
        result["note"] = (
            "Play Store AVD is a production image; native adb root is unavailable. Boot with a "
            "Magisk-patched ramdisk (VINY_PLAY_RAMDISK=/path/ramdisk-magisk.img) or use profile 'root'."
        )
    return result


def emulator_info() -> Dict[str, Any]:
    res = emu_driver("info", timeout=20) if EMU_DRIVER.is_file() else None
    return {"driver_info": res.text(2000) if res else None, "status": device_status()}


def emulator_fix_keyboard(reset: bool = False) -> Dict[str, Any]:
    require_authorization()
    args = ["fix-keyboard"] + (["--reset"] if reset else [])
    res = emu_driver(*args, timeout=60)
    return {"ok": res.rc == 0, "reset": bool(reset), "output": res.text(2000)}


def emulator_screenshot(path: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    if path:
        out = Path(path).expanduser()
        if not out.is_absolute():
            out = run_dir() / "screenshots" / out
    else:
        out = run_dir() / "screenshots" / ("screen_" + time.strftime("%Y%m%d_%H%M%S") + ".png")
    out.parent.mkdir(parents=True, exist_ok=True)
    res = emu_driver("screenshot", str(out), timeout=60)
    if res.rc != 0 or not out.is_file():
        raise ToolError(f"Screenshot failed: {res.text(2000)}")
    return {"ok": True, "path": str(out), "size_bytes": out.stat().st_size, "output": res.text(1000)}


def emulator_snapshot_save(name: str) -> Dict[str, Any]:
    require_authorization()
    if not re.fullmatch(r"[\w.-]+", name or ""):
        raise ToolError("Snapshot name must match [A-Za-z0-9._-]+")
    res = emu_driver("snap", "save", name, timeout=120)
    return {"ok": res.rc == 0, "name": name, "output": res.text(2000)}


def emulator_snapshot_load(name: str) -> Dict[str, Any]:
    require_authorization()
    if not re.fullmatch(r"[\w.-]+", name or ""):
        raise ToolError("Snapshot name must match [A-Za-z0-9._-]+")
    res = emu_driver("snap", "load", name, timeout=120)
    return {"ok": res.rc == 0, "name": name, "output": res.text(2000)}
