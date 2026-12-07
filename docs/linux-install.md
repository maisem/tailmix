# Install tailmix on Linux

You need systemd, `curl`, and root access.

## Do this

1. Disconnect the regular Tailscale client. It competes with tailmix for
   routes and DNS, so tailmix does not work properly while it is connected:

   ```sh
   sudo tailscale down
   ```

   It stays down after a reboot. To remove it completely instead, run
   `sudo systemctl disable --now tailscaled`. The installer and
   `tailmix status` warn while Tailscale is still running or connected.

2. Download the stable-release installer, inspect it, then install and start
   the service:

   ```sh
   curl -fLO https://tailmix.net/install.sh
   sudo sh install.sh
   ```

3. Log in to your first tailnet:

   ```sh
   sudo tailmix ts login
   ```

   Open the login link it prints. tailmix creates a profile named `default`.

4. Check it:

   ```sh
   tailmix status
   tailmix ts status
   ```

If `default` is listed and the second command shows the tailnet, you are done.
To connect another tailnet, run `sudo tailmix profiles add work` and then
`sudo tailmix ts -p work login`.

The installer enables `tailmixd` at boot and starts it immediately. It keeps
state in `/var/lib/tailmix` and runtime sockets in `/run/tailmix`.

## If something goes wrong

Check the service, then follow its logs:

```sh
sudo systemctl status tailmixd
sudo journalctl -u tailmixd -f
```

Restart it after fixing the problem:

```sh
sudo systemctl restart tailmixd
```

## Updates

```sh
tailmix update status
sudo tailmix update check
sudo tailmix update apply
```

Automatic updates are enabled by default. After a randomized startup delay
and then daily, the daemon asks tailmix.net which release to run, downloads
that release from GitHub, verifies its checksum, switches `tailmix` and
`tailmixd` together, and restarts itself. tailmix.net rolls releases out
gradually and may also name an older release to roll back. No systemd timer
is installed. Each check sends the running version, a random installation ID,
and Tailscale's host information (including the hostname); see
[Updates](../README.md#updates). Use `sudo tailmix update disable` to opt out
and stop the check-ins, and `sudo tailmix update enable` to turn automatic
updates back on.

## Change daemon flags

Most users can skip this section. Run:

```sh
sudo systemctl edit tailmixd
```

Add a drop-in such as:

```ini
[Service]
Environment="TAILMIXD_FLAGS=-synthetic-pool=10.250.0.0/16 -verbose"
```

Then apply it:

```sh
sudo systemctl restart tailmixd
```

The service already sets the state path and socket directory. Development and
packaging options are documented in [DEVELOPMENT.md](../DEVELOPMENT.md).
