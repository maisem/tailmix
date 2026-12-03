# tailmix systray fork

This package was forked from
[`tailscale/tailscale@7e9999a533f50c39f18919e1879bc48cd963036c`](https://github.com/tailscale/tailscale/commit/7e9999a533f50c39f18919e1879bc48cd963036c),
published as `tailscale.com v1.106.3`, from the `client/systray` source path.
The machine-readable source record is in [UPSTREAM](UPSTREAM).

`tailmix ts --profile <profile> systray` runs this fork in place of the
upstream `tailscale systray` command. With one tray per profile, the upstream
items are indistinguishable: each is titled only with its state, such as
"Connected to example.com", and each uses the StatusNotifierItem ID
`tailscale`.

The fork differs from upstream in these ways:

- `Menu.Label` names the menu. When set, tray titles read
  "Tailscale · <label>: <state>" and the StatusNotifierItem ID is
  `tailscale-<label>`, so tray hosts can tell the items apart and keep
  separate settings for each. tailmix sets it to the profile name.
- `Menu.Run` exports the tray item to D-Bus before building the menu.
  Upstream runs `fyne.io/systray`'s `onReady` callback concurrently with the
  export, and the exported properties are a snapshot of the icon and title
  taken partway through. An icon or title set inside that window was lost
  until the next state change, leaving, for example, a disconnected icon on
  a connected profile. Because `Menu.Run` drives the systray loop itself,
  quitting from the menu or receiving SIGINT or SIGTERM stops it directly
  rather than through `systray.Quit`.
- The Linux test uses `nodecap.SuggestExitNodeUI` in place of the deprecated
  `tailcfg.NodeAttrSuggestExitNodeUI`, which staticcheck rejects.

The copied files are otherwise unchanged, retain their upstream copyright
headers, and are distributed under the accompanying BSD 3-Clause license.
