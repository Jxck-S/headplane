# App Connectors — pfSense connector

Emulates Tailscale app connectors on a pfSense box running the Tailscale
package, for Headscale (which cannot yet deliver app-connector config).

- `appchook.py` — Unbound python module. Using in-place reply callbacks
  (cache hits included), it reports A/AAAA answers for configured names, **only
  for tailnet clients** (100.64.0.0/10, fd7a:115c:a1e0::/48), to UDP
  127.0.0.1:5360. Hot-reloads `appc.json`. All globals are `appc_`-prefixed
  because Unbound python modules share one namespace.
- `appc-tsd.py` — daemon: keeps learned IPs (3-day expiry) and runs
  `tailscale set --advertise-routes=<package routes + /32s/128s>`, re-applying
  if the package resets routes. With `/usr/local/etc/appc-remote.json`
  (`{"url": "http://<headplane>/admin/api/appc", "token": "<from the App
  Connectors page>"}`) it pulls the app list from Headplane every 60s and
  reports learned IPs per app; Headplane decides which devices get which routes.
- `appc_tsd.sh` — rc script (pfSense runs `/usr/local/etc/rc.d/*.sh` at boot).
- `install.php` / `rollback.php` — outbound NAT for tailnet sources and the
  Unbound custom-options block (`# appc-begin … # appc-end`).

Requirements: Unbound with python module enabled; tailnet DNS pointed at the
connector's tailnet IP so Unbound sees real client addresses; Headscale
`autoApprovers` for the app ranges (Headplane manages these).

Caveat: `unbound-checkconf` rejects `module-config: "python python ..."` as
"not known to work", but Unbound runs it fine. Remove the custom-options block
before disabling the python module in the GUI, or Unbound will not start.
