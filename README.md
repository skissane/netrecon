# netrecon

A home network reconnaissance tool.
It runs all the time on a Linux box on the LAN, discovers the devices on a dual-stack (IPv4 and IPv6) network, and keeps a history of everything it has seen.
A web UI, reachable only from the host's loopback address, shows what's online now and lets you give each device a friendly name once you've worked out what it is.

**Status: early development.**
The skeleton is in place; the discovery sources, data model, UI and installer are tracked as [GitHub issues](https://github.com/skissane/netrecon/issues).
[PLAN.md](PLAN.md) describes the design.

## How it works

Three Docker Compose services share one SQLite database:

- `migrate` runs once on every start, applying migrations before anything else starts.
- `web` is the Django admin, served by gunicorn and published on `127.0.0.1` only.
- `collector` runs the discovery tools (`arp-scan`, IPv6 neighbour discovery, mDNS and more) on a macvlan network attached to the LAN, with every capability dropped except `NET_RAW`.

Reach the UI through an SSH tunnel:

```bash
ssh -L 8000:127.0.0.1:8000 <host>
```

Then open <http://localhost:8000>.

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
