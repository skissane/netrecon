# netrecon

A home network reconnaissance tool.
It runs all the time on a Linux box on the LAN, discovers the devices on a dual-stack (IPv4 and IPv6) network, and keeps a history of everything it has seen.
A web UI, reachable only from the host's loopback address, shows what's online now and lets you give each device a friendly name once you've worked out what it is.

**Status: early development.**
The skeleton is in place; the discovery sources, data model, UI and installer are tracked as [GitHub issues](https://github.com/skissane/netrecon/issues).
[PLAN.md](PLAN.md) describes the design.

## How it works

Three Docker Compose services share one SQLite database:

- `migrate` runs once on every start, applying migrations before anything else starts, after backing the database up if any are pending.
- `web` is the Django admin, served by gunicorn and published on `127.0.0.1` only.
- `collector` runs the discovery tools (`arp-scan`, IPv6 neighbour discovery, mDNS and more) on a macvlan network attached to the LAN, with every capability dropped except `NET_RAW`.

Reach the UI through an SSH tunnel:

```bash
ssh -L 8000:127.0.0.1:8000 <host>
```

Then open <http://localhost:8000>.

## Rolling back an upgrade

Before applying new migrations, `migrate` copies the database to `backups/pre-migrate-<UTC timestamp>-<commit>.sqlite3` in the data directory (`/var/opt/netrecon/db` on the host), keeping the five newest copies.
To go back to the previous version:

1. Stop the service: `sudo systemctl stop netrecon`.
2. Set `NETRECON_IMAGE` in `/etc/opt/netrecon/netrecon.env` back to the previous tag.
3. Delete `netrecon.sqlite3-wal` and `netrecon.sqlite3-shm` if they exist, and copy the newest backup over `netrecon.sqlite3` with `cp`, which keeps the original file's owner and mode.
4. Start the service: `sudo systemctl start netrecon`.

## Development

You need [uv](https://docs.astral.sh/uv/) and [just](https://just.systems/); Docker for the image recipes.

```bash
just sync
```

```bash
just run
```

`just run` migrates a local database in the repository root, creates an `admin` superuser (printing its password the first time), and starts the development server.
`just ci` runs everything CI runs, and `just --list` shows the other recipes.

## Licence

MIT No Attribution (`MIT-0`): see [`LICENSE`](LICENSE).
You may use, copy, modify and distribute the code without keeping the copyright notice.
