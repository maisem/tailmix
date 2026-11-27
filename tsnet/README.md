# tailmix tsnet fork

This package was forked from
[`tailscale/tailscale@fad8b9b8a957c3d4d81d1d9f61c09090dd8d0ba3`](https://github.com/tailscale/tailscale/commit/fad8b9b8a957c3d4d81d1d9f61c09090dd8d0ba3),
published as `tailscale.com v1.101.0-pre.0.20260630140925-fad8b9b8a957`.
The machine-readable source record is in [UPSTREAM](UPSTREAM).

Two later upstream changes are applied verbatim on top of that snapshot, each
taken from the named release:

- the SSH authorization callback API, its forwarding, and the `ListenSSH`
  trust model documentation, as released in
  [`tailscale/tailscale@27047635f237d1f3e0b08c0f487674757f30d2f7`](https://github.com/tailscale/tailscale/commit/27047635f237d1f3e0b08c0f487674757f30d2f7)
  (`tailscale.com v1.104.4`); and
- the `Server.Close` guard for a server whose start failed before its system
  was set up, as released in
  [`tailscale/tailscale@cbc74fe48ef1b1649f69a4d9a602319427e25102`](https://github.com/tailscale/tailscale/commit/cbc74fe48ef1b1649f69a4d9a602319427e25102)
  (`tailscale.com v1.104.7`).

tailmix carries the fork to expose the embedded `LocalBackend` to Tailscale's
`ipnserver`. This lets each profile provide the native LocalAPI, including the
same peer-credential authentication and read/write permission checks as
`tailscaled`.

The fork also changes remote logging behavior:

- logtail upload is disabled by default;
- `Server.LogUpload` explicitly enables it; and
- `Server.LogUploadURL` can replace the default upload base URL.

On restart, the fork retains preferences written through the native Tailscale
LocalAPI. An explicitly configured `Server.Hostname` or `Server.ControlURL`
still overrides the saved value. Unlike upstream, an unset `Server.Hostname`
does not default the advertised hostname to the program name: the saved
preference is kept, and a new node leaves it empty so Tailscale reports the
OS hostname. tailmix never sets `Server.Hostname`; users rename a profile's
node with `tailmix ts set --hostname`.

`Server.DisableAuthKeyEnv` lets profile managers opt out of the upstream
`TS_AUTHKEY` and `TS_AUTH_KEY` fallback while retaining explicit auth-key
login. tailmix enables this for every managed profile so ambient process
environment cannot enroll multiple profiles with one key.

On Darwin, the fork publishes the interface index owning the underlying `/0`
route through tailmix's [`netns` fork](../netns/README.md) before the aggregate
tunnel installs split default routes. It refreshes that value on link changes.
The netns fork publishes the corresponding interface into Tailscale netmon's
shared OS-default state. This keeps control, DERP, magicsock, port mapping, and
DNS fallback sockets bound to the physical underlay even when the effective
default is tailmix's pair of `/1` routes. The Darwin host router supplies the
matching interface-scoped physical default that those bound sockets resolve
through.

OAuth-secret and workload-identity auth-key minting are omitted because their
registration hooks live in an internal Tailscale package that cannot be
imported by this module. Device auth keys and interactive login remain
supported.

The copied files retain their upstream copyright headers and are distributed
under the accompanying BSD 3-Clause license.
