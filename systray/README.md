# tailmix systray fork

This package was forked from
[`tailscale/tailscale@cbc74fe48ef1b1649f69a4d9a602319427e25102`](https://github.com/tailscale/tailscale/commit/cbc74fe48ef1b1649f69a4d9a602319427e25102),
published as `tailscale.com v1.104.7`, from the `client/systray` source path.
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
  a connected profile.
- Quitting from the menu or receiving SIGINT or SIGTERM makes `Menu.Run`
  return.

The copied files are otherwise unchanged, retain their upstream copyright
headers, and are distributed under the accompanying BSD 3-Clause license.
