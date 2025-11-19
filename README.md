MAC-Telnet Neighbor Connect
===========================

> **Note:** This tool has been tested on a limited set of MikroTik
> devices and RouterOS versions. Review commands and behavior before
> running it in critical environments and always keep recent backups.

MAC-Telnet Neighbor Connect is a small automation tool for MikroTik networks.

It logs into a "main" RouterOS device over SSH, discovers its Layer‑2
neighbors, MAC‑Telnet hops to each reachable device, runs a short ping test,
and prints a one‑line summary per device.

It is designed for operators, not programmers: you edit a simple JSON file
with device credentials, set a few environment variables, and run one
command.

---

Quick start
-----------

1. **Install Python 3.10+**
   - On most Linux systems `python3 --version` should show 3.10 or newer.

2. **Clone the repository**

   ```bash
   git clone https://github.com/<your-user>/mac-telnet-neighbor-connect.git
   cd mac-telnet-neighbor-connect
   ```

3. **Create a virtualenv and install dependencies**

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

4. **Configure SSH access and credentials**

   The tool first SSHes into a single "main" router (usually a core/edge
   device), then runs `/ip neighbor print` from there.

   The easiest way is to copy the example env file and edit it:

   ```bash
   cp .env.example .env
   ```

   Then open `.env` in an editor and set at least:

   ```env
   SSH_HOST=192.0.2.1
   SSH_USER=admin
   SSH_PASS=password123

   # Optional: override default ping target
   PING_TARGET=8.8.8.8

   # Global MAC-Telnet credential combinations
   # Format: user:pass,user:pass,...
   MACTELNET_CREDS=admin:pass1,admin:pass2,admin:pass3
   ```

   If you prefer not to use a `.env` file, you can still set these as
   environment variables in your shell or pass SSH settings via CLI options.

5. **Create your credentials file**

   - Start from the example:

     ```bash
     cp mac_telnet_creds.example.json mac_telnet_creds.json
     ```

   - Edit `mac_telnet_creds.json` and add entries for devices you know. A
     minimal example:

     ```json
     {
       "blacklist_boards": [
         "CSS106-5G-1S",
         "CSS106-1G-4P-1S"
       ],
       "blacklist_identities": [],
       "by_ip": {},
       "by_mac": {
         "AA:BB:CC:DD:EE:FF": {
           "username": "admin",
           "password": "example-password"
         }
       }
     }
     ```

   - By default the script looks for `mac_telnet_creds.json` in the same
     directory. You can override this with the `CREDS_JSON` environment
     variable.

6. **Run a neighbor check**

   ```bash
   source .venv/bin/activate
   # If using .env, load it (with your preferred tool like `dotenv` or manually export)
   python mac_telnet_connect.py ping
   ```

   Example output:

   ```text
   Checking AA:BB:CC:DD:EE:FF (Test | RB750Gr3 | 7.19.3 (stable) 2025-07-03 11:23:04) …
   AA:BB:CC:DD:EE:FF [Test]: OK -> sent=3 received=3 packet-loss=0% min-rtt=363us avg-rtt=446us (tried 1/4)
   ----------------------------------------
   ```

---

How it works
------------

- Connects to your main router via SSH using `paramiko`.
- Runs `/ip neighbor print detail without-paging` to discover neighbors.
- For each neighbor (deduplicated by identity so each device is checked once):
  - Optionally skips devices by board/identity blacklist.
  - Uses `/tool mac-telnet <mac>` from the main router to open a MAC‑Telnet
    session to the neighbor.
  - Tries credentials from `mac_telnet_creds.json` first (by IP and MAC), then
    falls back to a small set of built‑in username/password combinations.
  - When login succeeds, runs `ping <PING_TARGET> count=3` on the **remote
    device** and extracts a one‑line summary.
  - Prints an `OK` or `FAIL` line including how many credential combinations
    were attempted.

The tool never changes router configuration; it only logs in and runs
read‑only diagnostics commands.

---

Available commands
------------------

All commands share the same global options (`--ssh-host`, `--ssh-user`,
`--ssh-pass`, `--creds-json`, `--debug`). The main subcommands are:

- `ping` – (default) MAC‑Telnet to each neighbor and run a short ping
  test:

  ```bash
  python mac_telnet_connect.py ping --ping-target 8.8.8.8
  ```

- `exec` – run one or more RouterOS commands on each neighbor and print
  their output:

  ```bash
  python mac_telnet_connect.py exec \
    --cmd "/system resource print" \
    --cmd "/interface print"
  ```

- `config-export` – export configuration from each neighbor and save it to
  files under a directory:

  ```bash
  python mac_telnet_connect.py config-export \
    --export-dir configs \
    --export-command "/export terse"
  ```

---

Configuration
-------------

Minimal settings you should know about:

- `SSH_HOST`, `SSH_USER`, `SSH_PASS`  
  Main router SSH connection.

- `PING_TARGET` (optional)  
  Where to ping from each neighbor. Defaults to the same address used in the
  original script; you can set `PING_TARGET` in the environment to override.

- `CREDS_JSON` (optional)  
  Path to the credentials JSON file. Defaults to `mac_telnet_creds.json` in
  the project directory.

- `DEBUG` (optional)  
  Set to `1` to print detailed `[DEBUG]` logs of the interactive MAC‑Telnet
  session. Leave unset/`0` for cleaner output.

The script also supports some advanced environment variables for power users:

- `AUTO_SAVE_CREDS` – when `1`, successful logins for devices without
  existing creds are written back into the JSON file.
- `SKIP_ON_FAILURE` – when `1`, devices that exhaust all credentials are
  marked with `"skip": true` in the JSON.
- `RESPECT_SKIP` – when `1` (default), entries with `"skip": true` are
  not attempted.
- `BLACKLIST_BOARDS`, `BLACKLIST_IDENTITIES` – comma‑separated lists
  of additional board names / identities to skip.
- `ATTEMPT_ORDER` – `pref-first` (default) or `combos-first` to control
  whether JSON credentials or built‑in combinations are tried first.
- `USE_INTERFACE` – when `1`, passes `interface=<neighbor-interface>` to
  `/tool mac-telnet`. The script automatically falls back if this fails.
- `DEDUP_BY_IDENTITY` – when `1` (default), only the first MAC seen for
  each RouterOS identity is checked.
- `START_RETRIES`, `START_DELAY_MS` – fine‑tune how MAC‑Telnet
  startups are retried if the first attempt doesn’t show a `Login:` prompt.

For backwards compatibility, the script also understands the older `MTC_*`
variants of some flags (for example `MTC_SKIP_ON_FAILURE`, `MTC_DEBUG`,
`MTC_DEDUP_BY_IDENTITY`, `MTC_RETRY_FIRST`, and `MTC_CREDS_JSON`), but the
non‑prefixed names shown above are preferred.

You do not need to touch these advanced knobs for normal use.

See `docs/usage.md` for more detailed configuration notes.

---

Credential JSON format
----------------------

The credentials file `mac_telnet_creds.json` is a plain JSON object with four
top‑level keys:

- `blacklist_boards`: list of board names to skip.
- `blacklist_identities`: list of RouterOS identities to skip.
- `by_ip`: optional per‑IP credentials.
- `by_mac`: per‑MAC credentials and skip flags.

Examples live in `mac_telnet_creds.example.json`. A typical entry under
`by_mac` looks like:

```json
"AA:BB:CC:DD:EE:FF": {
  "username": "admin",
  "password": "example-password",
  "skip": false
}
```

You can also store multiple credential candidates for a MAC using `creds`:

```json
"AA:BB:CC:DD:EE:FF": {
  "creds": [
    {"username": "admin", "password": "adminpass"},
    {"username": "tech",  "password": "techpass"}
  ]
}
```

The script will try, in order:

1. Credentials from `by_ip` (if the neighbor’s IP matches).
2. Credentials from `by_mac`.
3. Built‑in fallback combinations (`MACTELNET_CREDS` in the script).

If all fail and `SKIP_ON_FAILURE=1` (or the legacy `MTC_SKIP_ON_FAILURE=1`),
the device can be marked as skipped
for future runs.

---

Security notes
--------------

- The tool stores and uses clear‑text passwords (both in environment
  variables and JSON). Treat this repository and JSON file as sensitive.
- For a public GitHub repository you should **not commit real passwords**.
  Use `mac_telnet_creds.example.json` as a template and add
  `mac_telnet_creds.json` to `.gitignore` (already provided).
- Consider using a low‑privilege user on the main router that is allowed to
  run `/ip neighbor print` and `/tool mac-telnet`, but nothing destructive.

---

Contributing
------------

This project started as an internal troubleshooting tool and evolved into a
small open‑source utility. Contributions are welcome, especially for:

- Additional RouterOS prompt patterns or edge‑case handling.
- Documentation improvements and examples.
- Packaging as a proper Python module / `pip` installable CLI.

Before contributing, please remove or redact any real IPs, MACs, and
credentials from shared files.
