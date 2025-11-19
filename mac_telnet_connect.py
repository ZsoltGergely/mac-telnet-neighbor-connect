import argparse
import paramiko
import time
import re
import socket
import os
import json
from pathlib import Path
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from paramiko.ssh_exception import AuthenticationException, SSHException


def _load_env_file(filename: str = ".env") -> None:
    """Minimal .env loader so local MACTELNET_CREDS and friends work."""
    try:
        base_dir = Path(__file__).resolve().parent
        env_path = base_dir / filename
        if not env_path.is_file():
            return
        with env_path.open("r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                if not key:
                    continue
                value = value.strip()
                if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
                    value = value[1:-1]
                os.environ.setdefault(key, value)
    except Exception:
        # Never break the script if .env parsing fails.
        pass


_load_env_file()


def _get_env(
    key: str,
    default: str | None = None,
    *,
    aliases: tuple[str, ...] = (),
) -> str | None:
    """Return the first non-None environment value among key and aliases."""
    for name in (key, *aliases):
        value = os.getenv(name)
        if value is not None:
            return value
    return default


def _get_bool(
    key: str,
    default: bool = False,
    *,
    aliases: tuple[str, ...] = (),
) -> bool:
    """Return a boolean from environment with common truthy/falsey strings."""
    raw = _get_env(key, None, aliases=aliases)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    return default


def _get_int(
    key: str,
    default: int,
    *,
    aliases: tuple[str, ...] = (),
) -> int:
    """Return an integer from environment, falling back to default on errors."""
    raw = _get_env(key, None, aliases=aliases)
    if raw is None:
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default

# Main SSH target (can be overridden via env or CLI)
SSH_HOST = _get_env("SSH_HOST", "") or ""
SSH_USER = _get_env("SSH_USER", "") or ""
SSH_PASS = _get_env("SSH_PASS", "") or ""

# Default MAC-Telnet credential combinations; can be overridden via
# the MACTELNET_CREDS environment variable (format: user:pass,user:pass,...)
MACTELNET_CREDS_DEFAULT = [
    ("admin", ""),
]


def _load_mactelnet_creds_from_env():
    raw = os.getenv("MACTELNET_CREDS", "").strip()
    if not raw:
        return MACTELNET_CREDS_DEFAULT
    pairs = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" in item:
            user, pwd = item.split(":", 1)
        else:
            user, pwd = item, ""
        user = user.strip()
        pwd = pwd.strip()
        if user:
            pairs.append((user, pwd))
    return pairs or MACTELNET_CREDS_DEFAULT


def get_mactelnet_creds():
    """Return the current MAC-Telnet credential combinations.

    This is evaluated against the live environment (including any values
    loaded from `.env`) each time it is called.
    """
    return _load_mactelnet_creds_from_env()


MACTELNET_CREDS = get_mactelnet_creds()


PING_TARGET = _get_env("PING_TARGET", "8.8.8.8") or "8.8.8.8"
READ_TIMEOUT = 8
# --- Logging configuration -------------------------------------------------
# Minimal logging by default; enable verbose with DEBUG=1 or LOG_LEVEL=DEBUG.
# Support the historical alias MTC_DEBUG for backwards compatibility.
_DEBUG_ENV = _get_bool("DEBUG", False, aliases=("MTC_DEBUG",))
_LEVELS = {"DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40}
_default_level_name = (_get_env("LOG_LEVEL", "DEBUG" if _DEBUG_ENV else "INFO") or "INFO").upper()
LOG_LEVEL = _LEVELS.get(_default_level_name, _LEVELS["INFO"])
DEBUG = LOG_LEVEL <= _LEVELS["DEBUG"]

_USE_COLOR = os.getenv("NO_COLOR") is None and sys.stdout.isatty()
_COLOR_RESET = "\033[0m"
_COLOR_DEBUG = "\033[36m"  # cyan
_COLOR_INFO = "\033[32m"  # green
_COLOR_WARN = "\033[33m"  # yellow
_COLOR_ERROR = "\033[31m"  # red
_COLOR_DIM = "\033[2m"


def _set_log_level(name: str) -> None:
    """Set global log level by name (e.g. DEBUG, INFO)."""
    global LOG_LEVEL, DEBUG
    upper = (name or "").upper()
    if upper not in _LEVELS:
        upper = "INFO"
    LOG_LEVEL = _LEVELS[upper]
    DEBUG = LOG_LEVEL <= _LEVELS["DEBUG"]


def _log(level_name: str, msg: str) -> None:
    """Low-level logger with optional ANSI colors."""
    level_value = _LEVELS[level_name]
    if level_value < LOG_LEVEL:
        return
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if _USE_COLOR:
        if level_name == "DEBUG":
            color = _COLOR_DEBUG
        elif level_name == "INFO":
            color = _COLOR_INFO
        elif level_name == "WARN":
            color = _COLOR_WARN
        else:
            color = _COLOR_ERROR
        line = f"{_COLOR_DIM}[{ts}]{_COLOR_RESET} {color}[{level_name}]{_COLOR_RESET} {msg}"
    else:
        line = f"[{ts}] [{level_name}] {msg}"
    print(line)


def log_debug(msg: str) -> None:
    _log("DEBUG", msg)


def log_info(msg: str) -> None:
    _log("INFO", msg)


def log_warn(msg: str) -> None:
    _log("WARN", msg)


def log_error(msg: str) -> None:
    _log("ERROR", msg)

# Credentials/skip persistence
SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
CREDS_JSON_PATH = _get_env(
    "CREDS_JSON",
    os.path.join(SCRIPTS_DIR, "mac_telnet_creds.json"),
    aliases=("MTC_CREDS_JSON",),
) or os.path.join(SCRIPTS_DIR, "mac_telnet_creds.json")

AUTO_SAVE_CREDS = _get_bool("AUTO_SAVE_CREDS", True)
SKIP_ON_FAILURE = _get_bool("SKIP_ON_FAILURE", True, aliases=("MTC_SKIP_ON_FAILURE",))
RESPECT_SKIP = _get_bool("RESPECT_SKIP", True)
RESPECT_BLACKLIST = _get_bool("RESPECT_BLACKLIST", True)

EXTRA_BLACKLIST_BOARDS = set(
    filter(
        None,
        [
            s.strip()
            for s in (_get_env("BLACKLIST_BOARDS", "", aliases=("MTC_BLACKLIST_BOARDS",)) or "").split(",")
        ],
    )
)
EXTRA_BLACKLIST_IDENTITIES = set(
    filter(
        None,
        [
            s.strip()
            for s in (
                _get_env("BLACKLIST_IDENTITIES", "", aliases=("MTC_BLACKLIST_IDENTITIES",)) or ""
            ).split(",")
        ],
    )
)

RETRY_FIRST_PREF = _get_bool("RETRY_FIRST", True, aliases=("MTC_RETRY_FIRST",))
ATTEMPT_ORDER = (_get_env("ATTEMPT_ORDER", "pref-first") or "pref-first").strip().lower()
USE_INTERFACE = _get_bool("USE_INTERFACE", False)
DEDUP_BY_IDENTITY = _get_bool("DEDUP_BY_IDENTITY", True, aliases=("MTC_DEDUP_BY_IDENTITY",))
START_RETRIES = _get_int("START_RETRIES", 1)  # extra re-issues of mac-telnet start if no Login:
START_DELAY_MS = _get_int("START_DELAY_MS", 120)  # small delay after sending start command


def d(msg):
    log_debug(msg)


def connect_router(ssh_host: str | None = None, ssh_user: str | None = None, ssh_pass: str | None = None):
    host = ssh_host or SSH_HOST
    user = ssh_user or SSH_USER
    passwd = ssh_pass or SSH_PASS
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    log_info(f"Connecting to {host} as {user} via SSH")
    client.connect(
        host,
        username=user,
        password=passwd,
        allow_agent=False,
        look_for_keys=False,
        timeout=10,
        auth_timeout=10,
    )
    d("SSH connection established.")
    return client


def read_until(shell, targets, timeout=READ_TIMEOUT):
    """
    Read from shell until one of 'targets' substrings is seen or timeout.
    Returns (buffer, matched_target_or_None).
    """
    buf = ""
    end = time.time() + timeout
    while time.time() < end:
        if shell.recv_ready():
            chunk = shell.recv(65535).decode(errors="ignore")
            if not chunk:
                break
            buf += chunk
            d(f"read_until chunk: {repr(chunk)}")
            for t in targets:
                if t in buf:
                    d(f"read_until matched: {repr(t)}")
                    return buf, t
        time.sleep(0.1)
    d("read_until timeout reached")
    return buf, None


def get_neighbors_via_exec(client):
    cmd = "/ip neighbor print detail without-paging"
    d(f"Running neighbor discovery via exec: {cmd}")
    stdin, stdout, stderr = client.exec_command(cmd)
    out = stdout.read().decode(errors="ignore")
    err = stderr.read().decode(errors="ignore")

    d("----- EXEC NEIGHBOR OUTPUT START -----")
    d(out)
    if err.strip():
        d(f"STDERR: {err}")
    d("----- EXEC NEIGHBOR OUTPUT END -----")

    macs = re.findall(r'mac-address=([0-9A-Fa-f:]{17})', out)
    # Deduplicate while preserving order
    unique_macs = list(dict.fromkeys(macs))
    d(f"Parsed {len(macs)} neighbors, unique={len(unique_macs)}: {unique_macs}")
    return unique_macs


def get_neighbors_details_via_exec(client):
    """Return (mac_list, details_map) from neighbor detail print.

    Robustly parses key=value tokens, where values may be quoted and span
    multiple lines per neighbor, separated by blank lines.
    """
    cmd = "/ip neighbor print detail without-paging"
    log_info(f"Running neighbor discovery via exec: {cmd}")
    stdin, stdout, stderr = client.exec_command(cmd)
    out = stdout.read().decode(errors="ignore")
    err = stderr.read().decode(errors="ignore")

    d("----- EXEC NEIGHBOR OUTPUT START -----")
    d(out)
    if err.strip():
        d(f"STDERR: {err}")
    d("----- EXEC NEIGHBOR OUTPUT END -----")

    # Accumulate tokens per entry until blank line
    details_map = {}
    current = {}
    token_re = re.compile(r"(\S+?)=(\".*?\"|\S+)")
    for raw_line in out.splitlines():
        line = raw_line.strip()
        if not line:
            if current.get("mac-address"):
                mac = current.get("mac-address", "").strip('"').upper()
                ip = current.get("address") or current.get("address4") or ""
                identity = (current.get("identity") or "").strip('"')
                version = (current.get("version") or "").strip('"')
                board = (current.get("board") or "").strip('"')
                platform = (current.get("platform") or "").strip('"')
                interface = (current.get("interface") or "").strip('"')
                details_map[mac] = {
                    "mac": mac,
                    "ip": ip.strip('"'),
                    "identity": identity,
                    "version": version,
                    "board": board,
                    "platform": platform,
                    "interface": interface,
                }
            current = {}
            continue
        for k, v in token_re.findall(line):
            current[k] = v
    # Finalize last entry if any
    if current.get("mac-address"):
        mac = current.get("mac-address", "").strip('"').upper()
        ip = current.get("address") or current.get("address4") or ""
        identity = (current.get("identity") or "").strip('"')
        version = (current.get("version") or "").strip('"')
        board = (current.get("board") or "").strip('"')
        platform = (current.get("platform") or "").strip('"')
        interface = (current.get("interface") or "").strip('"')
        details_map[mac] = {
            "mac": mac,
            "ip": ip.strip('"'),
            "identity": identity,
            "version": version,
            "board": board,
            "platform": platform,
            "interface": interface,
        }

    macs = list(details_map.keys())
    d(f"Parsed neighbors: {len(macs)} -> {macs}")
    return macs, details_map


def dedup_macs_by_identity(macs, details_map):
    """Return a filtered MAC list keeping only the first MAC per identity.

    Only collapses entries where identity is non-empty; unknown identity entries
    are kept to avoid merging distinct devices lacking identity.
    """
    seen = set()
    filtered = []
    for mac in macs:
        info = details_map.get(mac, {})
        ident = (info.get("identity") or "").strip()
        key = ident.lower()
        if ident and key in seen:
            continue
        if ident:
            seen.add(key)
        filtered.append(mac)
    return filtered


def _norm_mac(mac: str) -> str:
    return mac.strip().upper()


def _load_creds_config(path: str = CREDS_JSON_PATH) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {"by_mac": {}, "by_ip": {}}
    except Exception as e:
        d(f"Failed to load creds config: {e}")
        return {"by_mac": {}, "by_ip": {}}


def _get_blacklists(cfg: dict) -> tuple[set, set]:
    boards = set(cfg.get("blacklist_boards", []) or [])
    idents = set(cfg.get("blacklist_identities", []) or [])
    # Merge env-provided extras
    boards |= EXTRA_BLACKLIST_BOARDS
    idents |= EXTRA_BLACKLIST_IDENTITIES
    return boards, idents


def _save_creds_config(cfg: dict, path: str = CREDS_JSON_PATH) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, sort_keys=True)
    except Exception as e:
        d(f"Failed to save creds config: {e}")


def _get_preferred_creds(cfg: dict, mac: str, ip: str = "") -> tuple:
    """Return (preferred creds list, skip_flag) for device."""
    mac = _norm_mac(mac)
    prefs = []  # type: list[tuple[str, str]]
    skip = False
    by_mac = cfg.get("by_mac", {})
    by_ip = cfg.get("by_ip", {})
    entry = None
    if ip and ip in by_ip:
        entry = by_ip.get(ip)
    if not entry:
        entry = by_mac.get(mac)
    if isinstance(entry, dict):
        skip = bool(entry.get("skip"))
        # Accept either single pair or a list under "creds"
        if "creds" in entry and isinstance(entry["creds"], list):
            for c in entry["creds"]:
                u = c.get("username", "")
                p = c.get("password", "")
                if u:
                    prefs.append((u, p))
        else:
            u = entry.get("username", "")
            p = entry.get("password", "")
            if u:
                prefs.append((u, p))
    return prefs, skip


def _record_success_creds(cfg: dict, mac: str, ip: str, username: str, password: str) -> None:
    mac = _norm_mac(mac)
    by_mac = cfg.setdefault("by_mac", {})
    entry = by_mac.get(mac)
    if entry and (entry.get("username") or entry.get("creds")):
        return  # already configured; do not overwrite unless explicit
    by_mac[mac] = {"username": username, "password": password}
    _save_creds_config(cfg)


def _record_failure_skip(cfg: dict, mac: str) -> None:
    mac = _norm_mac(mac)
    by_mac = cfg.setdefault("by_mac", {})
    entry = by_mac.get(mac, {})
    entry["skip"] = True
    by_mac[mac] = entry
    _save_creds_config(cfg)


def _extract_ping_summary(text: str) -> str:
    """Return a one-line ping summary from RouterOS output.

    Looks for common summary tokens first; otherwise picks the last
    meaningful line.
    """
    lines = [ln.strip() for ln in text.replace("\r", "").splitlines()]
    # Prefer explicit summary lines
    for ln in lines:
        if ("packet-loss" in ln) or ("sent=" in ln and "received=" in ln) or (ln.startswith("packets:") or "packets:" in ln):
            return ln
    # Next, lines carrying rtt summaries
    for ln in lines:
        if any(tok in ln for tok in ("min-rtt", "avg-rtt", "max-rtt")):
            return ln
    # Fallback to last non-empty line that is not just the prompt echo
    for ln in reversed(lines):
        if ln and not ln.endswith("] >"):
            return ln
    return text.strip()


def _parse_attempts_from_message(msg: str) -> tuple[int | None, int | None]:
    """Extract (used, total) credential attempts from a result message, if present."""
    m = re.search(r"tried\s+(\d+)/(\d+)", msg)
    if not m:
        return None, None
    try:
        used = int(m.group(1))
        total = int(m.group(2))
        return used, total
    except ValueError:
        return None, None


class MacTelnetRouter:
    """High-level helper representing the main router.

    Provides:
    - neighbor discovery (mac, identity, board, version, interface, ip)
    - ping / exec / export operations on specific, multiple, or all neighbors.
    """

    def __init__(
        self,
        ssh_host: str | None = None,
        ssh_user: str | None = None,
        ssh_pass: str | None = None,
        ping_target: str | None = None,
        creds_json: str | None = None,
        debug: bool | None = None,
    ):
        self._client = None
        self._neighbors_cache: dict[str, dict] = {}
        self.ssh_host = ssh_host or SSH_HOST
        self.ssh_user = ssh_user or SSH_USER
        self.ssh_pass = ssh_pass or SSH_PASS
        self.ping_target = ping_target or PING_TARGET
        self.creds_json = creds_json or CREDS_JSON_PATH
        self.debug = DEBUG if debug is None else bool(debug)
        if self.debug:
            _set_log_level("DEBUG")

    def _get_client(self):
        """Return a live SSH client, creating it if needed."""
        if self._client is not None:
            # Best-effort check; if it is dead, the next use will raise and
            # callers can force a reconnect.
            return self._client
        self._client = connect_router(
            ssh_host=self.ssh_host,
            ssh_user=self.ssh_user,
            ssh_pass=self.ssh_pass,
        )
        return self._client

    def close(self):
        """Close the underlying SSH client, if any."""
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def _extract_macs(self, targets) -> list[str] | None:
        """Normalize a targets argument into a list of MAC strings."""
        if targets is None:
            return None
        if isinstance(targets, (str, bytes)):
            targets = [targets]
        macs: list[str] = []
        for item in targets:
            if isinstance(item, dict):
                mac = item.get("mac") or item.get("MAC") or item.get("Mac")
            else:
                mac = str(item)
            if mac:
                macs.append(mac)
        return macs or None

    def neighbors(self, dedup_by_identity: bool | None = None) -> list[dict]:
        """Return neighbor list with mac, identity, board, version, interface, ip."""
        log_info("Fetching neighbor list from main router")
        client = connect_router(
            ssh_host=self.ssh_host,
            ssh_user=self.ssh_user,
            ssh_pass=self.ssh_pass,
        )
        try:
            macs, details_map = get_neighbors_details_via_exec(client)
            if dedup_by_identity is None:
                dedup_flag = DEDUP_BY_IDENTITY
            else:
                dedup_flag = bool(dedup_by_identity)
            if dedup_flag:
                macs = dedup_macs_by_identity(macs, details_map)
            neighbors = []
            for mac in macs:
                info = details_map.get(_norm_mac(mac), {})
                # Normalize MAC key for quick lookup later
                norm_mac = _norm_mac(mac)
                info_mac = {
                    "mac": norm_mac,
                    "identity": info.get("identity") or "",
                    "board": info.get("board") or info.get("platform") or "",
                    "version": info.get("version") or "",
                    "interface": info.get("interface") or "",
                    "ip": info.get("ip") or "",
                }
                neighbors.append(
                    info_mac
                )
                self._neighbors_cache[norm_mac] = info_mac
            return neighbors
        finally:
            try:
                client.close()
            except Exception:
                pass

    def ping(self, targets=None) -> list[dict]:
        """Run ping from each selected neighbor and return results."""
        macs = self._extract_macs(targets)
        if macs is None:
            log_info("Running ping on all neighbors")
        else:
            log_info(f"Running ping on {len(macs)} selected neighbors")
        return run_neighbors(
            command="ping",
            ssh_host=self.ssh_host,
            ssh_user=self.ssh_user,
            ssh_pass=self.ssh_pass,
            ping_target=self.ping_target,
            creds_json=self.creds_json,
            debug=self.debug,
            cmd_list=None,
            export_dir=None,
            export_command=None,
            macs=macs,
        )

    def run_commands(self, cmd_list: list[str], targets=None) -> list[dict]:
        """Run RouterOS commands on selected neighbors and return results."""
        macs = self._extract_macs(targets)
        if macs is None:
            log_info(f"Running commands on all neighbors: {cmd_list}")
        else:
            log_info(f"Running commands on {len(macs)} selected neighbors: {cmd_list}")
        return run_neighbors(
            command="exec",
            ssh_host=self.ssh_host,
            ssh_user=self.ssh_user,
            ssh_pass=self.ssh_pass,
            ping_target=self.ping_target,
            creds_json=self.creds_json,
            debug=self.debug,
            cmd_list=cmd_list,
            export_dir=None,
            export_command=None,
            macs=macs,
        )

    def export_configs(
        self,
        targets=None,
        export_dir: str = "configs",
        export_command: str = "/export terse",
    ) -> list[dict]:
        """Export configuration from selected neighbors and return results."""
        macs = self._extract_macs(targets)
        if macs is None:
            log_info(f"Exporting configs from all neighbors into {export_dir!r}")
        else:
            log_info(f"Exporting configs from {len(macs)} selected neighbors into {export_dir!r}")
        return run_neighbors(
            command="config-export",
            ssh_host=self.ssh_host,
            ssh_user=self.ssh_user,
            ssh_pass=self.ssh_pass,
            ping_target=self.ping_target,
            creds_json=self.creds_json,
            debug=self.debug,
            cmd_list=None,
            export_dir=export_dir,
            export_command=export_command,
            macs=macs,
        )

    def create_session(self, mac: str):
        """Return a MacTelnetSession for a neighbor MAC.

        Raises ValueError if the MAC is not present in the most recent
        neighbor list of this router.
        """
        if not self._neighbors_cache:
            # Populate neighbors cache on first use
            self.neighbors()
        norm_mac = _norm_mac(mac)
        if norm_mac not in self._neighbors_cache:
            raise ValueError(
                f"MAC {mac} is not in neighbor list; call neighbors() first or refresh topology."
            )
        return MacTelnetSession(self, norm_mac)


class MacTelnetSession:
    """Lightweight object representing a MAC-Telnet connection target.

    Each call to `run_commands` uses a single MAC-Telnet session for all
    commands in the list, mirroring the behavior of the CLI `exec` mode.
    """

    def __init__(self, router: MacTelnetRouter, mac: str):
        self.router = router
        self.mac = _norm_mac(mac)
        # Ensure the MAC exists in the router's neighbor cache
        if self.mac not in self.router._neighbors_cache:
            raise ValueError(
                f"MAC {mac} is not in neighbor list of this router instance."
            )
        self.info = self.router._neighbors_cache[self.mac]

    def ping(self, target: str | None = None) -> dict | None:
        """Run a ping from this neighbor towards the given target.

        Performs a single MAC-Telnet login for this call and then exits.
        Returns a result dict with keys: mac, identity, board, version,
        status, message.
        """
        info = self.router._neighbors_cache.get(self.mac, {})
        # Configure ping target (fall back to router's configured one)
        global PING_TARGET
        old_ping_target = PING_TARGET
        PING_TARGET = target or self.router.ping_target

        # Ensure we have a live SSH client; reconnect on failure once.
        try:
            client = self.router._get_client()
            shell = open_shell(client)
        except Exception:
            self.router.close()
            client = self.router._get_client()
            shell = open_shell(client)

        cfg = _load_creds_config()
        try:
            result_str = mac_telnet_on_shell(
                shell,
                self.mac,
                device_info=info,
                creds_cfg=cfg,
                mode="ping",
            )
        finally:
            try:
                shell.close()
            except Exception:
                pass
            PING_TARGET = old_ping_target

        if result_str is None:
            return None

        return {
            "mac": self.mac,
            "identity": info.get("identity") or "",
            "board": info.get("board") or "",
            "version": info.get("version") or "",
            "status": "ok" if "FAIL" not in (result_str or "") else "fail",
            "message": result_str,
        }

    def run_commands(self, cmd_list: list[str]) -> dict | None:
        """Run one or more commands for this MAC.

        Uses the router's persistent SSH connection and the cached neighbor
        info, without re-running neighbor discovery on the main router.
        Each call performs a fresh MAC-Telnet login and then exits.
        Returns a single result dict (matching `run_neighbors` output) or None.
        """
        info = self.router._neighbors_cache.get(self.mac, {})
        # Ensure we have a live SSH client; reconnect on failure once.
        try:
            client = self.router._get_client()
            shell = open_shell(client)
        except Exception:
            # Force reconnect once
            self.router.close()
            client = self.router._get_client()
            shell = open_shell(client)

        cfg = _load_creds_config()
        try:
            result_str = mac_telnet_on_shell(
                shell,
                self.mac,
                device_info=info,
                creds_cfg=cfg,
                mode="exec",
                cmd_list=cmd_list or [],
            )
        finally:
            try:
                shell.close()
            except Exception:
                pass

        if result_str is None:
            return None

        return {
            "mac": self.mac,
            "identity": info.get("identity") or "",
            "board": info.get("board") or "",
            "version": info.get("version") or "",
            "status": "ok" if "FAIL" not in (result_str or "") else "fail",
            "message": result_str,
        }


def open_shell(client):
    """Open a fresh interactive shell and flush banner/prompt."""
    shell = client.invoke_shell()
    time.sleep(1)
    if shell.recv_ready():
        banner = shell.recv(65535).decode(errors="ignore")
        d("----- NEW SHELL BANNER -----")
        d(banner)
        d("-----------------------------")
    # poke it to ensure we have a prompt
    # Send a single CR to solicit the prompt (avoid CRLF which can act as two enters)
    shell.send("\r")
    read_until(shell, ["] >", "> ", "# "], timeout=3)
    return shell


def flush_prompt(shell, label=""):
    """Flush until RouterOS prompt or timeout."""
    d(f"Flushing prompt {label}...")
    # Send a single CR to flush; avoid double-enter effects
    shell.send("\r")
    out, _ = read_until(shell, ["] >", "> ", "# ", "busy correcting", "Connection closed"], timeout=3)
    d(f"Flush output: {repr(out)}")


def drain_buffer(shell, max_loops=20, sleep_s=0.05):
    """Drain any pending data from the channel to avoid leftover noise."""
    drained = ""
    loops = 0
    while loops < max_loops and shell.recv_ready():
        chunk = shell.recv(65535).decode(errors="ignore")
        if not chunk:
            break
        drained += chunk
        loops += 1
        time.sleep(sleep_s)
    if drained:
        d("----- DRAINED BUFFER -----")
        d(drained)
        d("--------------------------")
    return drained


def mac_telnet_on_shell(
    shell,
    mac,
    device_info=None,
    creds_cfg=None,
    mode: str = "ping",
    cmd_list=None,
    export_dir: str | None = None,
    export_command: str = "/export terse",
):
    """
    Do one MAC-telnet session in this shell using proper state machine.
    Assumes shell is fresh for each MAC.
    """
    d(f"Starting MAC-Telnet to {mac}")

    # Determine preferred credentials from config (by IP first, then MAC)
    ip = (device_info or {}).get("ip", "") if device_info else ""
    cfg = creds_cfg or _load_creds_config()
    preferred, skip_flag = _get_preferred_creds(cfg, mac, ip)
    if skip_flag and RESPECT_SKIP:
        return f"{mac}: SKIPPED (flagged)"

    global MACTELNET_CREDS
    # Refresh MACTELNET_CREDS from the current environment on each run so
    # changes to MACTELNET_CREDS (including via .env) are respected.
    MACTELNET_CREDS = get_mactelnet_creds()

    attempt_list = []  # type: list[tuple[str, str]]
    seen = set()
    base = MACTELNET_CREDS + preferred if ATTEMPT_ORDER == "combos-first" else preferred + MACTELNET_CREDS
    for u, p in base:
        key = (u, p)
        if key in seen:
            continue
        seen.add(key)
        attempt_list.append(key)
    # Some devices appear to reject the very first attempt. Optionally retry
    # the first preferred credentials once more at the end.
    if preferred and RETRY_FIRST_PREF:
        attempt_list.append(preferred[0])

    total_attempts = len(attempt_list)
    attempts_done = 0

    # Safety guard: if there are no credential combinations at all, report a
    # clear error instead of "tried 0/0".
    if total_attempts == 0:
        d(
            f"No credential combinations available for {mac}; "
            f"MACTELNET_CREDS={MACTELNET_CREDS!r}, preferred={preferred!r}"
        )
        return (
            f"{mac}: FAIL no credentials configured "
            f"(check MACTELNET_CREDS env and {CREDS_JSON_PATH})"
        )

    for attempt_idx, (user, passwd) in enumerate(attempt_list, start=1):
        attempts_done = attempt_idx
        d(
            f"Trying credentials user={user!r} pass={passwd} "
            f"(attempt {attempt_idx}/{total_attempts})"
        )

        # Ensure we start clean each attempt
        drain_buffer(shell)
        flush_prompt(shell, label="pre-try")

        # Start mac-telnet without creds to catch prompts
        # Use CR (not CRLF). CRLF can be interpreted as two separate Enter presses
        # by RouterOS/mac-telnet, which may prematurely submit empty credentials.
        iface = (device_info or {}).get("interface") if device_info else None
        used_iface = False
        if USE_INTERFACE and iface:
            shell.send(f"/tool mac-telnet {mac} interface={iface}\r")
            used_iface = True
        else:
            shell.send(f"/tool mac-telnet {mac}\r")

        # Give RouterOS a brief moment to open MAC-Telnet before reading
        time.sleep(max(0, START_DELAY_MS) / 1000.0)

        initial_out, match = read_until(
            shell,
            [
                # Only treat the explicit login prompt as success to proceed
                "Login:",
                # Bail fast on obvious failures
                "login failed",
                "timed out",
                "timeout",
                "Connection closed",
                # Fallback: if we landed back on main prompt, MAC-Telnet didn’t start
                "] >",
                "> ",
                "# ",
            ],
            timeout=READ_TIMEOUT,
        )

        d("----- MAC-TELNET INITIAL OUTPUT -----")
        d(initial_out)
        d("--------------------------------------")

        low_initial = initial_out.lower()

        # Immediate failure
        if "login failed" in low_initial or "connection closed" in low_initial:
            d("Immediate login failed - continue to next credential.")
            flush_prompt(shell)
            continue

        if "timed out" in low_initial or "timeout" in low_initial:
            d("MAC-Telnet timed out trying to start.")
            flush_prompt(shell)
            return f"{mac}: FAIL connect (tried {attempts_done}/{total_attempts})"

        if "Login:" not in initial_out:
            # Possibly no password on target or silent drop to prompt
            d("Did not see Login: prompt after start.")
            # If we tried with interface, fall back to without interface once
            if used_iface:
                d("Retrying MAC-Telnet start without interface parameter…")
                drain_buffer(shell)
                flush_prompt(shell)
                shell.send(f"/tool mac-telnet {mac}\r")
                time.sleep(max(0, START_DELAY_MS) / 1000.0)
                initial_out2, _ = read_until(
                    shell,
                    ["Login:", "login failed", "timed out", "timeout", "Connection closed", "] >", "> ", "# "],
                    timeout=READ_TIMEOUT,
                )
                d("----- MAC-TELNET INITIAL OUTPUT (fallback) -----")
                d(initial_out2)
                d("-------------------------------------------------")
                if "Login:" not in initial_out2:
                    d("Fallback start also did not reach Login:.")
                    drain_buffer(shell)
                    flush_prompt(shell)
                    continue
            else:
                # Retry start a few times to handle first-start flakiness
                retry_ok = False
                for r in range(max(0, START_RETRIES)):
                    d(f"Re-issuing MAC-Telnet start (retry {r+1}/{START_RETRIES})…")
                    drain_buffer(shell)
                    flush_prompt(shell)
                    shell.send(f"/tool mac-telnet {mac}\r")
                    time.sleep(max(0, START_DELAY_MS) / 1000.0)
                    initial_out2, _ = read_until(
                        shell,
                        ["Login:", "login failed", "timed out", "timeout", "Connection closed", "] >", "> ", "# "],
                        timeout=READ_TIMEOUT,
                    )
                    d("----- MAC-TELNET INITIAL OUTPUT (retry) -----")
                    d(initial_out2)
                    d("----------------------------------------------")
                    if "Login:" in initial_out2:
                        retry_ok = True
                        break
                if not retry_ok:
                    d("Assuming MAC-Telnet did not start properly after retries.")
                    drain_buffer(shell)
                    flush_prompt(shell)
                    continue

        # Login prompt detected
        d("Sending username...")
        # Only one return after username
        shell.send(user + "\r")

        # Wait for Password prompt explicitly
        out2, match2 = read_until(
            shell,
            ["login failed", "Password:", "timed out", "timeout", "Connection closed"],
            timeout=READ_TIMEOUT,
        )

        d("----- AFTER USERNAME OUTPUT -----")
        d(out2)
        d("----------------------------------")

        low2 = out2.lower()

        if "login failed" in low2 or "connection closed" in low2:
            d("Login failed after username.")
            flush_prompt(shell)
            continue

        if "Password:" not in out2:
            d("Did not see 'Password:' prompt. Probably out of sync. Cleaning up.")
            drain_buffer(shell)
            flush_prompt(shell)
            continue

        # Send password:
        d("Sending password...")
        time.sleep(0.2)  # slight delay for RouterOS input buffer readiness
        # Only one return after password
        shell.send(passwd + "\r")

        # Wait for connection outcome:
        out3, match3 = read_until(
            shell,
            [
                # Prefer detecting failures first if both appear in buffer
                "login failed",
                "incorrect",
                "Connection closed",
                "Connected to ",
                "timed out",
                "timeout",
                "] >",
                "> ",
                "# ",
            ],
            timeout=READ_TIMEOUT,
        )

        d("----- AFTER PASSWORD HANDSHAKE OUTPUT -----")
        d(out3)
        d("-------------------------------------------")

        low3 = out3.lower()

        if "connected to" not in low3:
            d("Did not get 'Connected to'. Authentication failed or no session.")
            drain_buffer(shell)
            flush_prompt(shell)
            continue

        # After seeing the connection banner, ensure we either reach a remote
        # prompt or detect an auth error.
        post_conn, _ = read_until(
            shell,
            [
                "] >",
                "> ",
                "# ",
                "login failed",
                "incorrect",
                "Connection closed",
            ],
            timeout=max(3, READ_TIMEOUT),
        )
        d("----- POST-CONNECT OUTPUT -----")
        d(post_conn)
        d("--------------------------------")
        low_post = post_conn.lower()
        if "login failed" in low_post or "incorrect" in low_post or "connection closed" in low_post:
            d("Authentication ultimately failed after connection banner.")
            drain_buffer(shell)
            flush_prompt(shell)
            continue

        d(f"MAC-Telnet session successfully connected to {mac}!")
        # Wait for final prompt before running any remote commands
        read_until(shell, ["] >", "> ", "# "], timeout=READ_TIMEOUT)

        ident = (device_info or {}).get("identity") or ""

        # --- Action: ping (default) ---
        if mode == "ping":
            ping_cmd = f"ping {PING_TARGET} count=3"
            d(f"Running remote ping: {ping_cmd}")
            shell.send(ping_cmd + "\r")

            # Prefer to wait for a summary rather than early prompt echo
            ping_out, msum = read_until(
                shell,
                ["packet-loss", "sent=", "ping interrupted"],
                timeout=READ_TIMEOUT + 6,
            )
            if not msum:
                # Fallback: read until prompt then parse
                more, _ = read_until(shell, ["] >", "> ", "# "], timeout=max(3, READ_TIMEOUT))
                ping_out += more

            d("----- PING OUTPUT (REMOTE) -----")
            d(ping_out)
            d("---------------------------------")

            # Exit remote session:
            shell.send("quit\r")
            flush_prompt(shell, label="post-ping quit")

            summary = _extract_ping_summary(ping_out)
            # Save creds if allowed and not preconfigured
            if AUTO_SAVE_CREDS and not preferred:
                try:
                    _record_success_creds(cfg, mac, ip, user, passwd)
                except Exception as e:
                    d(f"Failed to auto-save creds: {e}")

            if ident:
                return (
                    f"{mac} [{ident}]: OK -> {summary} "
                    f"(tried {attempt_idx}/{total_attempts})"
                )
            return f"{mac}: OK -> {summary} (tried {attempt_idx}/{total_attempts})"

        # --- Action: execute one or more commands ---
        if mode == "exec":
            cmd_list = cmd_list or []
            outputs = []
            for cmd in cmd_list:
                d(f"Running remote command: {cmd}")
                shell.send(cmd + "\r")
                out, _ = read_until(
                    shell,
                    ["] >", "> ", "# "],
                    timeout=READ_TIMEOUT + 10,
                )
                d("----- REMOTE CMD OUTPUT -----")
                d(out)
                d("--------------------------------")
                outputs.append(f"$ {cmd}\n{out.strip()}")

            # Exit remote session:
            shell.send("quit\r")
            flush_prompt(shell, label="post-cmd quit")

            if AUTO_SAVE_CREDS and not preferred:
                try:
                    _record_success_creds(cfg, mac, ip, user, passwd)
                except Exception as e:
                    d(f"Failed to auto-save creds: {e}")

            joined = "\n\n".join(outputs) if outputs else "(no commands run)"
            if ident:
                return (
                    f"{mac} [{ident}]: OK commands ({len(cmd_list)} cmds) "
                    f"(tried {attempt_idx}/{total_attempts})\n{joined}"
                )
            return (
                f"{mac}: OK commands ({len(cmd_list)} cmds) "
                f"(tried {attempt_idx}/{total_attempts})\n{joined}"
            )

        # --- Action: export configuration ---
        if mode == "config-export":
            export_dir = export_dir or "configs"
            export_path = Path(export_dir)
            export_path.mkdir(parents=True, exist_ok=True)

            d(f"Running remote export: {export_command}")
            shell.send(export_command + "\r")

            # Stream export output until channel has been idle for a short
            # grace period. Configs can be large, so we don't rely on the
            # first prompt appearance alone.
            buf = ""
            overall_end = time.time() + (READ_TIMEOUT + 120)
            last_data = time.time()
            idle_grace = 2.0
            while time.time() < overall_end:
                if shell.recv_ready():
                    chunk = shell.recv(65535).decode(errors="ignore")
                    if not chunk:
                        break
                    buf += chunk
                    last_data = time.time()
                else:
                    if time.time() - last_data > idle_grace:
                        break
                time.sleep(0.1)

            raw_out = buf
            d("----- CONFIG EXPORT RAW OUTPUT -----")
            d(raw_out)
            d("-------------------------------------")

            # Strip the echoed command line (prompt + /export) and leading
            # blank lines so the saved file contains only the RouterOS export
            # contents.
            lines = raw_out.replace("\r", "").splitlines()
            cleaned_lines = []
            for ln in lines:
                if "/export" in ln and "] >" in ln:
                    # Drop prompt+command echo line
                    continue
                cleaned_lines.append(ln)
            # Drop leading empty lines
            while cleaned_lines and not cleaned_lines[0].strip():
                cleaned_lines.pop(0)
            cfg_out = "\n".join(cleaned_lines).rstrip() + ("\n" if cleaned_lines else "")

            # Exit remote session:
            shell.send("quit\r")
            flush_prompt(shell, label="post-export quit")

            if AUTO_SAVE_CREDS and not preferred:
                try:
                    _record_success_creds(cfg, mac, ip, user, passwd)
                except Exception as e:
                    d(f"Failed to auto-save creds: {e}")

            # Build a safe filename from identity and MAC so multiple devices
            # with the same identity remain distinct.
            if ident:
                base_name = f"{ident}_{mac}"
            else:
                base_name = mac.replace(":", "")
            safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", base_name) or mac.replace(":", "")
            file_path = export_path / f"{safe_name}.rsc"
            with file_path.open("w", encoding="utf-8") as f:
                f.write(cfg_out)

            if ident:
                return (
                    f"{mac} [{ident}]: EXPORTED -> {file_path} "
                    f"(tried {attempt_idx}/{total_attempts})"
                )
            return f"{mac}: EXPORTED -> {file_path} (tried {attempt_idx}/{total_attempts})"

        # Default: just report successful login and quit
        shell.send("quit\r")
        flush_prompt(shell, label="post-login quit")
        if ident:
            return f"{mac} [{ident}]: OK login (tried {attempt_idx}/{total_attempts})"
        return f"{mac}: OK login (tried {attempt_idx}/{total_attempts})"

    # Exhausted all credentials
    if SKIP_ON_FAILURE:
        try:
            _record_failure_skip(cfg, mac)
        except Exception as e:
            d(f"Failed to mark device skipped: {e}")
    return f"{mac}: FAIL auth/no access (tried {attempts_done}/{total_attempts})"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="MAC-Telnet Neighbor Connect: run ping, commands, or config exports on MikroTik neighbors.",
    )

    # Global options
    parser.add_argument("--ssh-host", help="Main MikroTik SSH host/IP (overrides SSH_HOST env)")
    parser.add_argument("--ssh-user", help="SSH username (overrides SSH_USER env)")
    parser.add_argument("--ssh-pass", help="SSH password (overrides SSH_PASS env)")
    parser.add_argument(
        "--creds-json",
        help="Path to credentials JSON (overrides CREDS_JSON env)",
    )
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug logging")
    # Parallelism: number of concurrent SSH sessions to the main router
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="Number of parallel SSH connections to the main router (default: 1)",
    )

    subparsers = parser.add_subparsers(dest="command", help="Action to perform")

    # ping (default)
    p_ping = subparsers.add_parser("ping", help="Run ping from each neighbor (default)")
    p_ping.add_argument("--ping-target", help="Ping target IP/host (overrides PING_TARGET env)")

    # exec: run arbitrary commands on each neighbor
    p_exec = subparsers.add_parser("exec", help="Run one or more RouterOS commands on each neighbor")
    p_exec.add_argument(
        "--cmd",
        action="append",
        required=True,
        help="RouterOS command to run on each neighbor (can be provided multiple times)",
    )

    # config-export: export configuration from each neighbor
    p_export = subparsers.add_parser("config-export", help="Export configuration from each neighbor")
    p_export.add_argument(
        "--export-dir",
        default="configs",
        help="Local directory to store exported configs (default: configs)",
    )
    p_export.add_argument(
        "--export-command",
        default="/export terse",
        help="RouterOS export command to run (default: /export terse)",
    )

    return parser


def run_neighbors(
    command: str = "ping",
    ssh_host: str | None = None,
    ssh_user: str | None = None,
    ssh_pass: str | None = None,
    ping_target: str | None = None,
    creds_json: str | None = None,
    debug: bool | None = None,
    cmd_list: list[str] | None = None,
    export_dir: str | None = None,
    export_command: str | None = None,
    macs: list[str] | None = None,
    workers: int | None = None,
):
    """Library entry point to run MAC-Telnet actions for all neighbors.

    Returns a list of per-device result dictionaries with keys like:
    mac, identity, board, version, status, message.
    """
    global PING_TARGET, CREDS_JSON_PATH, DEBUG

    if debug is not None:
        _set_log_level("DEBUG" if debug else "INFO")
    if ping_target is not None:
        PING_TARGET = ping_target
    if creds_json is not None:
        CREDS_JSON_PATH = creds_json

    effective_host = ssh_host or SSH_HOST
    effective_user = ssh_user or SSH_USER
    effective_pass = ssh_pass or SSH_PASS

    if not effective_host or not effective_user or not effective_pass:
        raise ValueError("SSH_HOST, SSH_USER, and SSH_PASS must be provided")

    log_info(
        f"Starting run_neighbors command={command!r} on router {effective_host} as {effective_user}"
    )

    client = connect_router(
        ssh_host=effective_host,
        ssh_user=effective_user,
        ssh_pass=effective_pass,
    )

    try:
        all_macs, details_map = get_neighbors_details_via_exec(client)
        if DEDUP_BY_IDENTITY:
            all_macs = dedup_macs_by_identity(all_macs, details_map)

        # If a subset of MACs is provided, restrict to those.
        if macs is not None:
            wanted = {_norm_mac(m) for m in macs}
            mac_list = [m for m in all_macs if _norm_mac(m) in wanted]
        else:
            mac_list = all_macs

        log_info(f"Total neighbors discovered: {len(all_macs)}; selected: {len(mac_list)}")

        if not mac_list:
            return []

        cfg = _load_creds_config()
        bl_boards, bl_idents = _get_blacklists(cfg)

        # When workers > 1, process neighbors in parallel with one SSH
        # connection per worker. The discovery SSH connection above is only
        # used for neighbor listing.
        if workers and workers > 1:
            max_workers = max(1, int(workers))
            log_info(f"Running neighbors in parallel with {max_workers} workers")

            def worker_process(mac: str):
                info = details_map.get(_norm_mac(mac), {})
                ident = info.get("identity") or "?"
                board = info.get("board") or info.get("platform") or "?"
                ver = info.get("version") or "?"

                if RESPECT_BLACKLIST and ((board in bl_boards) or (ident in bl_idents)):
                    log_info(f"Skipping {mac} ({ident} | {board} | {ver}) due to blacklist")
                    return {
                        "mac": mac,
                        "identity": ident,
                        "board": board,
                        "version": ver,
                        "status": "skipped-blacklist",
                        "message": f"{mac}: SKIPPED (blacklist)",
                    }

                client_local = None
                shell = None
                result_str = None
                status = "error"
                try:
                    client_local = connect_router(
                        ssh_host=effective_host,
                        ssh_user=effective_user,
                        ssh_pass=effective_pass,
                    )
                    try:
                        try:
                            shell = open_shell(client_local)
                        except Exception as e_open:
                            d(f"open_shell failed for {mac} (worker): {e_open}; attempting reconnect once.")
                            try:
                                client_local.close()
                            except Exception:
                                pass
                            client_local = connect_router(
                                ssh_host=effective_host,
                                ssh_user=effective_user,
                                ssh_pass=effective_pass,
                            )
                            shell = open_shell(client_local)

                        log_info(f"Processing {mac} ({ident} | {board} | {ver}) with command={command}")
                        if command == "ping":
                            result_str = mac_telnet_on_shell(
                                shell,
                                mac,
                                device_info=info,
                                creds_cfg=cfg,
                                mode="ping",
                            )
                        elif command == "exec":
                            result_str = mac_telnet_on_shell(
                                shell,
                                mac,
                                device_info=info,
                                creds_cfg=cfg,
                                mode="exec",
                                cmd_list=cmd_list or [],
                            )
                        elif command == "config-export":
                            result_str = mac_telnet_on_shell(
                                shell,
                                mac,
                                device_info=info,
                                creds_cfg=cfg,
                                mode="config-export",
                                export_dir=export_dir or "configs",
                                export_command=export_command or "/export terse",
                            )
                        else:
                            result_str = mac_telnet_on_shell(
                                shell,
                                mac,
                                device_info=info,
                                creds_cfg=cfg,
                                mode="ping",
                            )
                        status = "ok" if "FAIL" not in (result_str or "") else "fail"
                    except Exception as e:
                        msg = f"{mac}: FAIL session error: {e}"
                        d(f"Exception during MAC-Telnet to {mac}: {e}")
                        result_str = msg
                        status = "error"
                    finally:
                        if shell is not None:
                            try:
                                shell.close()
                            except Exception:
                                pass
                finally:
                    if client_local is not None:
                        try:
                            client_local.close()
                        except Exception:
                            pass

                used_attempts, total_attempts = _parse_attempts_from_message(result_str or "")
                attempts_info = ""
                if used_attempts is not None and total_attempts is not None:
                    attempts_info = f" (creds {used_attempts}/{total_attempts})"

                if status in ("ok", "skipped-blacklist"):
                    log_info(
                        f"{mac} ({ident} | {board} | {ver}) -> {status.upper()}"
                        f"{attempts_info}: {result_str}"
                    )
                else:
                    log_error(
                        f"{mac} ({ident} | {board} | {ver}) -> {status.upper()}"
                        f"{attempts_info}: {result_str}"
                    )

                return {
                    "mac": mac,
                    "identity": ident,
                    "board": board,
                    "version": ver,
                    "status": status,
                    "message": result_str,
                }

            results_map = {}
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_map = {executor.submit(worker_process, mac): mac for mac in mac_list}
                for future in as_completed(future_map):
                    mac = future_map[future]
                    try:
                        res = future.result()
                    except Exception as e:
                        # Extremely defensive: should not happen because worker_process already catches.
                        msg = f"{mac}: FAIL worker error: {e}"
                        log_error(msg)
                        info = details_map.get(_norm_mac(mac), {})
                        results_map[mac] = {
                            "mac": mac,
                            "identity": info.get("identity") or "?",
                            "board": info.get("board") or info.get("platform") or "?",
                            "version": info.get("version") or "?",
                            "status": "error",
                            "message": msg,
                        }
                    else:
                        results_map[mac] = res

            # Preserve original MAC order
            return [results_map[m] for m in mac_list]

        # Sequential path: single SSH session reused for all neighbors.
        results = []

        for mac in mac_list:
            info = details_map.get(_norm_mac(mac), {})
            ident = info.get("identity") or "?"
            board = info.get("board") or info.get("platform") or "?"
            ver = info.get("version") or "?"

            if RESPECT_BLACKLIST and ((board in bl_boards) or (ident in bl_idents)):
                log_info(f"Skipping {mac} ({ident} | {board} | {ver}) due to blacklist")
                results.append(
                    {
                        "mac": mac,
                        "identity": ident,
                        "board": board,
                        "version": ver,
                        "status": "skipped-blacklist",
                        "message": f"{mac}: SKIPPED (blacklist)",
                    }
                )
                continue

            shell = None
            result_str = None
            status = "error"
            try:
                # Wrap open_shell so transport/channel errors (e.g. connection reset)
                # are handled per-device instead of crashing the whole run.
                try:
                    shell = open_shell(client)
                except Exception as e_open:
                    d(f"open_shell failed for {mac}: {e_open}; attempting reconnect once.")
                    try:
                        client.close()
                    except Exception:
                        pass
                    client = connect_router(
                        ssh_host=effective_host,
                        ssh_user=effective_user,
                        ssh_pass=effective_pass,
                    )
                    shell = open_shell(client)

                log_info(f"Processing {mac} ({ident} | {board} | {ver}) with command={command}")
                if command == "ping":
                    result_str = mac_telnet_on_shell(
                        shell,
                        mac,
                        device_info=info,
                        creds_cfg=cfg,
                        mode="ping",
                    )
                elif command == "exec":
                    result_str = mac_telnet_on_shell(
                        shell,
                        mac,
                        device_info=info,
                        creds_cfg=cfg,
                        mode="exec",
                        cmd_list=cmd_list or [],
                    )
                elif command == "config-export":
                    result_str = mac_telnet_on_shell(
                        shell,
                        mac,
                        device_info=info,
                        creds_cfg=cfg,
                        mode="config-export",
                        export_dir=export_dir or "configs",
                        export_command=export_command or "/export terse",
                    )
                else:
                    result_str = mac_telnet_on_shell(
                        shell,
                        mac,
                        device_info=info,
                        creds_cfg=cfg,
                        mode="ping",
                    )
                status = "ok" if "FAIL" not in (result_str or "") else "fail"
            except Exception as e:
                msg = f"{mac}: FAIL session error: {e}"
                d(f"Exception during MAC-Telnet to {mac}: {e}")
                result_str = msg
                status = "error"
            finally:
                if shell is not None:
                    try:
                        shell.close()
                    except Exception:
                        pass

            # Log final outcome for this neighbor at INFO/ERROR level,
            # including how many credential combinations were tried.
            used_attempts, total_attempts = _parse_attempts_from_message(result_str or "")
            attempts_info = ""
            if used_attempts is not None and total_attempts is not None:
                attempts_info = f" (creds {used_attempts}/{total_attempts})"

            if status in ("ok", "skipped-blacklist"):
                log_info(
                    f"{mac} ({ident} | {board} | {ver}) -> {status.upper()}"
                    f"{attempts_info}: {result_str}"
                )
            else:
                log_error(
                    f"{mac} ({ident} | {board} | {ver}) -> {status.upper()}"
                    f"{attempts_info}: {result_str}"
                )

            results.append(
                {
                    "mac": mac,
                    "identity": ident,
                    "board": board,
                    "version": ver,
                    "status": status,
                    "message": result_str,
                }
            )

        return results
    finally:
        client.close()


def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # Default command is ping if none specified
    command = args.command or "ping"

    ssh_host = args.ssh_host or SSH_HOST
    ssh_user = args.ssh_user or SSH_USER
    ssh_pass = args.ssh_pass or SSH_PASS
    ping_target = getattr(args, "ping_target", None) or PING_TARGET
    creds_json = args.creds_json or CREDS_JSON_PATH
    debug = bool(args.debug)
    workers = getattr(args, "workers", 1) or 1

    if not ssh_host or not ssh_user or not ssh_pass:
        parser.error("SSH_HOST, SSH_USER, and SSH_PASS must be set (via CLI or environment).")

    cmd_list = getattr(args, "cmd", None)
    export_dir = getattr(args, "export_dir", None)
    export_command = getattr(args, "export_command", None)

    try:
        results = run_neighbors(
            command=command,
            ssh_host=ssh_host,
            ssh_user=ssh_user,
            ssh_pass=ssh_pass,
            ping_target=ping_target,
            creds_json=creds_json,
            debug=debug,
            cmd_list=cmd_list,
            export_dir=export_dir,
            export_command=export_command,
            workers=workers,
        )
    except KeyboardInterrupt:
        log_warn("Interrupted by user, exiting.")
        return
    except AuthenticationException as e:
        log_error(f"SSH authentication failed: {e}")
        sys.exit(1)
    except (SSHException, socket.error, OSError) as e:
        log_error(f"SSH connection error: {e}")
        sys.exit(1)
    except Exception as e:
        # Unexpected failure; in debug mode, re-raise for a traceback.
        log_error(f"Unexpected error: {e}")
        if DEBUG:
            raise
        sys.exit(1)

    if not results:
        print("No neighbors found via exec. Check debug above.")
        return

    for entry in results:
        mac = entry.get("mac", "?")
        ident = entry.get("identity") or "?"
        board = entry.get("board") or "?"
        ver = entry.get("version") or "?"
        msg = entry.get("message", "")

        print(f"Checking {mac} ({ident} | {board} | {ver}) …")
        print(msg)
        print("-" * 40)

    # Summary of failures at the end
    failed = [
        e
        for e in results
        if e.get("status") not in ("ok", "skipped-blacklist")
    ]
    if failed:
        print("\nSummary of failed devices:")
        for entry in failed:
            mac = entry.get("mac", "?")
            ident = entry.get("identity") or "?"
            board = entry.get("board") or "?"
            ver = entry.get("version") or "?"
            status = entry.get("status") or "unknown"
            msg = (entry.get("message") or "").splitlines()[0]
            print(
                f"- {mac} ({ident} | {board} | {ver}) "
                f"status={status}: {msg}"
            )


if __name__ == "__main__":
    main()
