import argparse
import paramiko
import time
import re
from datetime import datetime
from paramiko.ssh_exception import AuthenticationException, SSHException
import socket
import os
import json
from pathlib import Path

# Main SSH target (can be overridden via env or CLI)
SSH_HOST = os.getenv("SSH_HOST", "")
SSH_USER = os.getenv("SSH_USER", "")
SSH_PASS = os.getenv("SSH_PASS", "")

# Default MAC-Telnet credential combinations; can be overridden via
# the MACTELNET_CREDS environment variable (format: user:pass,user:pass,...)
MACTELNET_CREDS_DEFAULT = [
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


MACTELNET_CREDS = _load_mactelnet_creds_from_env()


PING_TARGET = os.getenv("PING_TARGET", "8.8.8.8")
READ_TIMEOUT = 8
# Minimal logging by default; enable verbose with DEBUG=1
DEBUG = os.getenv("DEBUG", "0") == "1"

# Credentials/skip persistence
SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
CREDS_JSON_PATH = os.getenv("CREDS_JSON", os.path.join(SCRIPTS_DIR, "mac_telnet_creds.json"))
AUTO_SAVE_CREDS = os.getenv("AUTO_SAVE_CREDS", "1") == "1"
SKIP_ON_FAILURE = os.getenv("SKIP_ON_FAILURE", "1") == "1"
RESPECT_SKIP = os.getenv("RESPECT_SKIP", "1") == "1"
RESPECT_BLACKLIST = os.getenv("RESPECT_BLACKLIST", "1") == "1"
EXTRA_BLACKLIST_BOARDS = set(filter(None, [s.strip() for s in os.getenv("BLACKLIST_BOARDS", "").split(",")]))
EXTRA_BLACKLIST_IDENTITIES = set(filter(None, [s.strip() for s in os.getenv("BLACKLIST_IDENTITIES", "").split(",")]))
RETRY_FIRST_PREF = os.getenv("RETRY_FIRST", "1") == "1"
ATTEMPT_ORDER = os.getenv("ATTEMPT_ORDER", "pref-first").strip().lower()  # combos-first|pref-first
USE_INTERFACE = os.getenv("USE_INTERFACE", "0") == "1"
DEDUP_BY_IDENTITY = os.getenv("DEDUP_BY_IDENTITY", "1") == "1"
START_RETRIES = int(os.getenv("START_RETRIES", "1"))  # extra re-issues of mac-telnet start if no Login:
START_DELAY_MS = int(os.getenv("START_DELAY_MS", "120"))  # small delay after sending start command


def d(msg):
    if DEBUG:
        print(f"[DEBUG] {msg}")


def connect_router():
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    d(f"Connecting to {SSH_HOST} as {SSH_USER}...")
    client.connect(
        SSH_HOST,
        username=SSH_USER,
        password=SSH_PASS,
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
    d(f"Running neighbor discovery via exec: {cmd}")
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
    parser.add_argument("--creds-json", help="Path to credentials JSON (overrides MTC_CREDS_JSON)")
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug logging")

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


def main(argv=None):
    global SSH_HOST, SSH_USER, SSH_PASS, PING_TARGET, CREDS_JSON_PATH, DEBUG

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # Default command is ping if none specified
    command = args.command or "ping"

    if args.debug:
        DEBUG = True

    # Apply CLI overrides on top of environment/defaults
    if args.ssh_host:
        SSH_HOST = args.ssh_host
    if args.ssh_user:
        SSH_USER = args.ssh_user
    if args.ssh_pass:
        SSH_PASS = args.ssh_pass
    if getattr(args, "ping_target", None):
        PING_TARGET = args.ping_target
    if args.creds_json:
        CREDS_JSON_PATH = args.creds_json

    if not SSH_HOST or not SSH_USER or not SSH_PASS:
        parser.error("SSH_HOST, SSH_USER, and SSH_PASS must be set (via CLI or environment).")

    client = connect_router()

    macs, details_map = get_neighbors_details_via_exec(client)
    if DEDUP_BY_IDENTITY:
        macs = dedup_macs_by_identity(macs, details_map)
    if not macs:
        print("No neighbors found via exec. Check debug above.")
        client.close()
        return

    cfg = _load_creds_config()
    bl_boards, bl_idents = _get_blacklists(cfg)

    for mac in macs:
        info = details_map.get(_norm_mac(mac), {})
        ident = info.get("identity") or "?"
        board = info.get("board") or info.get("platform") or "?"
        ver = info.get("version") or "?"
        # Respect blacklist rules
        if RESPECT_BLACKLIST and ((board in bl_boards) or (ident in bl_idents)):
            print(f"Checking {mac} ({ident} | {board} | {ver}) …")
            print(f"{mac}: SKIPPED (blacklist)")
            print("-" * 40)
            continue
        print(f"Checking {mac} ({ident} | {board} | {ver}) …")
        shell = open_shell(client)  # NEW shell per device
        try:
            if command == "ping":
                result = mac_telnet_on_shell(shell, mac, device_info=info, creds_cfg=cfg, mode="ping")
            elif command == "exec":
                result = mac_telnet_on_shell(
                    shell,
                    mac,
                    device_info=info,
                    creds_cfg=cfg,
                    mode="exec",
                    cmd_list=getattr(args, "cmd", []) or [],
                )
            elif command == "config-export":
                result = mac_telnet_on_shell(
                    shell,
                    mac,
                    device_info=info,
                    creds_cfg=cfg,
                    mode="config-export",
                    export_dir=getattr(args, "export_dir", "configs"),
                    export_command=getattr(args, "export_command", "/export terse"),
                )
            else:
                result = mac_telnet_on_shell(shell, mac, device_info=info, creds_cfg=cfg, mode="ping")
        except Exception as e:
            result = f"{mac}: FAIL session error: {e}"
            d(f"Exception during MAC-Telnet to {mac}: {e}")
        finally:
            try:
                shell.close()
            except Exception:
                pass

        print(result)
        print("-" * 40)

    client.close()


if __name__ == "__main__":
    main()
