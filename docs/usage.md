Usage guide
===========

This document gives a bit more detail than the top‑level README for people
operating MAC‑Telnet Neighbor Connect on real networks.

Running the tool
----------------

1. Activate your virtualenv:

   ```bash
   cd mac-telnet-neighbor-connect
   source .venv/bin/activate
   ```

2. Ensure `SSH_HOST`, `SSH_USER`, `SSH_PASS` are set in your shell.

3. Ensure `mac_telnet_creds.json` exists and contains only **sanitized**
   credentials (do not commit real passwords to Git).

4. Run, choosing a command:

   ```bash
   # Ping from each neighbor
   python mac_telnet_connect.py ping

   # Run commands on each neighbor
   python mac_telnet_connect.py exec --cmd "/system resource print"

   # Export configs from each neighbor
   python mac_telnet_connect.py config-export --export-dir configs
   ```

5. Optionally, enable debug logging if something looks off:

   ```bash
   DEBUG=1 python mac_telnet_connect.py ping
   ```

You will see a series of "Checking …" lines followed by one‑line results.

Credential resolution
---------------------

For each neighbor, credentials are resolved in this order:

1. `by_ip[neighbor_ip]` from the JSON file (if present).
2. `by_mac[neighbor_mac]` from the JSON file.
3. Built‑in fallback combinations listed in `MACTELNET_CREDS` at the top of
   `mac_telnet_connect.py`.

Within JSON entries you can specify either a single `username`/`password` or a
list of `creds` objects. The script de‑duplicates pairs and will report how
many were attempted:

```text
B8:69:F4:73:70:04 [PrimeMNG]: OK -> sent=3 received=3 packet-loss=0% … (tried 2/5)
```

Skipping devices
----------------

There are several ways a device can be skipped:

- Board/identity blacklist via JSON:

  ```json
  "blacklist_boards": ["CSS106-5G-1S"],
  "blacklist_identities": ["Lab-Switch-Old"]
  ```

- Per‑MAC skip flag:

  ```json
  "B8:69:F4:73:70:03": {"skip": true}
  ```

- Automatic skip after repeated failures when `SKIP_ON_FAILURE=1`
  (or the legacy `MTC_SKIP_ON_FAILURE=1`).

When a device is skipped you will see:

```text
AA:BB:CC:DD:EE:FF: SKIPPED (blacklist)
``` or

```text
AA:BB:CC:DD:EE:FF: SKIPPED (flagged)
```

Identity‑based deduplication
----------------------------

By default the tool only checks the first MAC seen for each RouterOS
`identity`. This avoids running the same login + ping sequence on multiple
ports of the same device.

- Controlled by `DEDUP_BY_IDENTITY` (default `1`).
- If you want to probe every neighbor port individually, set
  `DEDUP_BY_IDENTITY=0`. The legacy name `MTC_DEDUP_BY_IDENTITY` is also
  accepted for backwards compatibility.

Advanced tuning
---------------

Only adjust these if you see odd behavior.

- `ATTEMPT_ORDER`  
  `pref-first` (default) or `combos-first`.

- `USE_INTERFACE`  
  When `1`, the script passes `interface=<name>` to `/tool mac-telnet`. On
  some networks this is necessary; on others it is safer to leave it off.

- `START_RETRIES`, `START_DELAY_MS`  
  Some devices are slow to present the `Login:` prompt on the first
  MAC‑Telnet attempt. These settings control how many times and how quickly
  the script re‑issues the start command when that happens.

Troubleshooting
---------------

1. **No neighbors found**
   - Ensure `/ip neighbor print detail without-paging` shows entries when run
     manually on the main router.
   - Check that your SSH user has permission to run the command.

2. **Always FAIL auth/no access**
   - Double‑check usernames/passwords in `mac_telnet_creds.json`.
   - Try enabling `DEBUG=1` to see the interactive prompts (the legacy
     `MTC_DEBUG=1` is also understood).
   - If pre‑saved creds appear to fail but the second or third attempt works,
     leave `RETRY_FIRST=1` so the first pair gets a second chance (or the
     legacy `MTC_RETRY_FIRST=1`).

3. **Tool is too noisy**
   - Ensure `DEBUG` is not set.
   - Consider disabling automatic skip (`SKIP_ON_FAILURE=0`, or
     `MTC_SKIP_ON_FAILURE=0`) to avoid clutter in the JSON.
