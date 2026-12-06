# Checklist on the real host

Run this on the host after each phase, and after any change to the installer, `compose/compose.yaml` or a discovery source.
It takes about half an hour, most of it waiting for the collector's sources to run a few times.
Each phase adds its own section at the end; run the sections for every phase done so far.

Record what you find in a dated section of [`spike.md`](spike.md) or a new file in `docs/`, but only what's surprising.
Leave out addresses, MACs, hostnames and device names (see `AGENTS.md`).

## Before you start

- [ ] The host is wired to the LAN, with Docker and the Compose plugin, and Python 3.12 or later.
- [ ] You know an IPv4 address outside the router's DHCP pool for the collector.
- [ ] CI has built the image for the commit you'll install (the `sha-<commit>` tag on GHCR), or you'll add `--build`.
- [ ] For a clean start, remove any earlier install with `sudo ./install/install.py --uninstall --purge`.

## Install from a fresh checkout

- [ ] Clone the repository into a new directory and check out the commit to test.
- [ ] `sudo ./install/install.py --dry-run` detects the right interface, subnets and gateway, and changes nothing (`/etc/opt/netrecon` and `/opt/netrecon` don't exist afterwards).
- [ ] `sudo ./install/install.py` asks for the collector's address, takes a single address as a /32, and reports that nothing answers ARP on it.
- [ ] It prints the `netadmin` user's initial password once; save it somewhere for the next step.
- [ ] `systemctl status netrecon` shows the service active (exited), and `sudo docker compose -p netrecon ps` shows `web` healthy and `collector` running.
- [ ] `/var/opt/netrecon/db` holds `netrecon.sqlite3`, its `-wal` and `-shm` files, all mode `0660` and group `10001`, in a directory with mode `2770`.

## Collector

The containers log to the journal through Docker, so their lines are under the container's name rather than the `netrecon` unit, which only shows Compose starting and stopping the stack.

- [ ] `journalctl CONTAINER_NAME=netrecon-migrate-1` shows the migrations applied and the `netadmin` user created, with no tracebacks.
- [ ] `journalctl -f CONTAINER_NAME=netrecon-collector-1` shows a `Source <name>: N observations, M new interfaces` line for each of `neigh`, `arp-scan` and `ipv6_sweep`, and no `ERROR` lines or tracebacks.
- [ ] After ten minutes, every source has run more than once (`neigh` every minute, the other two every five by default).
- [ ] The collector's own MAC and IPv6 address are the ones in `/etc/opt/netrecon/netrecon.env` (`NETRECON_LAN_MAC`, `NETRECON_LAN_IP6`): check with `sudo docker exec netrecon-collector-1 ip addr`.

## Web UI

- [ ] From another machine, `ssh -L 8000:127.0.0.1:8000 <host>`, then <http://localhost:8000> shows the admin login.
- [ ] Log in as `netadmin` with the printed password, and change the password.
- [ ] From another machine on the LAN, without the tunnel, the web port can't be reached on the host's address or the collector's.
- [ ] **Scan runs** lists runs of all three sources, all with status OK.
- [ ] **Events** has no unacknowledged collector errors.
- [ ] **Collector heartbeat** was updated within the last minute.

## Devices

- [ ] **Devices** lists devices you recognise, and the "online" filter matches what's switched on.
- [ ] Wired and Wi-Fi devices both appear, and most have both IPv4 and IPv6 sightings under their interfaces.
- [ ] Interfaces seen only over IPv6 (for example a phone's link-local address before it has used IPv4) are tied to the same device as their IPv4 sightings, through the MAC.
- [ ] Phones with private Wi-Fi addresses show as locally administered.
- [ ] Give a few devices a friendly name, owner and category; the names stick after a page reload and after the next scans.
- [ ] Known gaps, not failures: the host itself doesn't appear, because macvlan can't see it ([#42](https://github.com/skissane/netrecon/issues/42)); clients behind a mesh point are untested ([#41](https://github.com/skissane/netrecon/issues/41)); sleeping phones may be missing until a later phase adds passive discovery.

## Restart, upgrade and roll back

- [ ] `sudo systemctl restart netrecon` brings everything back; the devices and their names are still there, and the collector keeps the same MAC and IPv6 address.
- [ ] Rebooting the host brings the stack back up on its own.
- [ ] After `git pull` (or checking out a newer commit), `sudo ./install/install.py` keeps the settings, switches `NETRECON_IMAGE` to the new commit's tag, and restarts the stack.
- [ ] Running it again with nothing changed leaves the service running as it is.
- [ ] If the upgrade had migrations, `/var/opt/netrecon/db/backups` has a new `pre-migrate-…` copy.
- [ ] Optionally, follow the README's "Rolling back an upgrade" steps to go back to the previous commit, then upgrade again.

## Uninstall

Only when you mean to start again, since `--purge` deletes the database.

- [ ] `sudo ./install/install.py --uninstall` removes the service and `/opt/netrecon`, and keeps `/etc/opt/netrecon` and `/var/opt/netrecon`.
- [ ] `sudo ./install/install.py --uninstall --purge` asks first, then deletes those too.
