# App Connectors (native)

The App Connectors page drives Tailscale's native app connectors through a
Headscale build that supports `nodeAttrs[].app["tailscale.com/app-connectors"]`
(Jxck-S/headscale, branch `appconnector-v0.29.8`). No scripts or hooks are
needed on the connector.

Headscale:

- `policy.mode: database`, so Headplane can write the policy through the API.
- Explicit ACL sources (e.g. `autogroup:member`) instead of `"src": ["*"]`; a
  wildcard source hands every approved route, app routes included, to every node.
- If the connectors mode is a tag, declare it in `tagOwners` and tag the
  connector node with it.
- Set the auto-approver on the App Connectors page (the user or tag owning the
  connector) so its learned /32 and /128 routes are approved automatically.

Connector (any Linux/BSD box, pfSense with the Tailscale package included):

```sh
tailscale set --advertise-connector
```

Pick the node under "Connector" on the page (or use a tag). It receives the app
config, learns the apps' IPs from the DNS answers it resolves for devices and
announces them as routes. On pfSense the connector does not need
`--accept-dns`. Devices that are switched on get DNS routes for the app domains
pointing at the connector and, through the managed ACL rule, the learned routes.
Devices switched off are untouched.
