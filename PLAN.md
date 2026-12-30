# netrecon: implementation plan

*Working name, not final (see open questions).*

> **Status:** the repository skeleton exists (Django project, Compose file, Dockerfile, CI, image publishing).
> Everything else is tracked as GitHub issues, one or more per section below, labelled by phase.

## 1. Goal

A tool that runs all the time on a Linux box on the home LAN (initially one wired host). It discovers devices on the dual-stack (IPv4 and IPv6) network and keeps a history of them. Its web UI, reachable only from localhost, lets me:

- see which devices are on the network **now**, and the **history** of everything ever seen;
- give a device a **friendly name**, owner, category and notes once I've worked out what it is;
- be told when a **new device** appears, and especially when an **IPv6-only** device appears.

The immediate use: identify which family member each device belongs to, so devices can be put into a Google Home "Family Wi-Fi" group and paused together.

Out of scope for now: Wi-Fi hosts (ipvlan), blocking or pausing devices from the tool, multiple subnets or VLANs.

## 2. Decisions so far

| Area | Decision |
|---|---|
| Language and framework | Python and Django, starting from taxtracker's tooling and parts of its code |
| Database | SQLite in WAL mode, on a bind mount on the host |
| Background work | A long-running `manage.py collector` daemon with a simple in-process scheduler. No Celery, no broker |
| Deployment | Docker Compose with three services: `migrate` (runs once and exits), `web`, `collector` |
| Network | `collector` on a **macvlan** network attached to the LAN interface, plus the project's default network. `web` on the default network only |
| Web access | Published on `127.0.0.1:8000` on the host and reached through an SSH tunnel, or an HTTPS reverse proxy at the hostnames in `NETRECON_PUBLIC_HOSTS`. Django login is still required |
| Privileges | `collector` drops every capability and adds back only `NET_RAW`. `web` runs as a non-root user with no capabilities |
| Host integration | `install.py` (Python standard library only) detects the network, lays down files and installs a systemd unit |
| Upgrades | Re-running `install.py` is the upgrade. Migrations run in the `migrate` service, which backs up the database first |
| Images | Built by CI and pushed to GHCR, tagged with the commit hash. `install.py --build` builds locally instead |
| Repository | A new public GitHub repo. No real home-network data in it, ever (see §11) |

## 3. Architecture

```
 host ─────────────────────────────────────────────────────────────────────
 │                                                                         │
 │  systemd: netrecon.service ──► docker compose (project "netrecon")      │
 │                                                                         │
 │   ┌───────────┐   ┌───────────────────────┐   ┌─────────────────────┐   │
 │   │ migrate   │   │ web                   │   │ collector           │   │
 │   │ (one-shot)│   │ gunicorn + Django     │   │ manage.py collector │   │
 │   │ backup +  │   │ uid 10001, no caps    │   │ uid 0, gid 10001    │   │
 │   │ migrate   │   │                       │   │ caps: NET_RAW only  │   │
 │   └─────┬─────┘   └───┬───────────────┬───┘   └──┬───────────────┬──┘   │
 │         │             │ default net   │          │ default net   │ lan  │
 │         │     127.0.0.1:8000 ◄────────┘          │ (macvlan on LAN if) │
 │         ▼             ▼                           ▼               │      │
 │   /var/opt/netrecon/db/netrecon.sqlite3  (bind mount, shared)     │      │
 └───────────────────────────────────────────────────────────────────┼──────┘
                                                                     ▼
                                       home LAN: IPv4 /24 + IPv6 /64
                     (the collector shows up as its own device with its own MAC/IP)
```

- `web` and `collector` both wait for `migrate` to finish (`depends_on: condition: service_completed_successfully`).
- `web` has **no** LAN interface, so it can't be reached from the LAN even though it binds to `0.0.0.0` inside its container.
- Because of how macvlan works, `collector` can't reach the host over the LAN interface.
  The installer records the host's own MAC and IP addresses in the config, and the UI shows the host as a fixed "this machine" entry.
- To still gather unicast facts about the host (SSH banner/HASSH/host keys, NetBIOS if Samba runs, and on-demand nmap), `collector` probes the host's IPv4 address on the Compose project's default bridge network (read from a non-LAN IPv4 default route if there is one, otherwise the first address of the bridge network, verified not to be inside the LAN subnets or equal to the LAN gateway) with no source bind, and attributes the results directly to the host's primary `NETRECON_HOST_MACS` interface without recording the bridge IP as an address sighting.
  No capability beyond `NET_RAW` is added (adding a `/32` route to the host's LAN IP with `NET_ADMIN` was rejected because `NET_ADMIN` widens the kernel attack surface in the process that parses untrusted LAN input, and replies bound to the LAN IP would still be dropped over macvlan).
  The host sees these probes from the bridge subnet, so host firewall rules and `ListenAddress` settings apply to that source rather than the LAN; multicast sources (mDNS, SSDP, WSD) and the passive sniffer remain out of scope for the host itself.
- `collector` asks the kernel which of its interfaces is on the LAN subnet. It never assumes `eth0` or `eth1`.
- **IPv6 must be enabled on the macvlan network.** Without it, Docker disables IPv6 inside the container and NDP-based discovery can't work. The installer puts the detected LAN /64 into the macvlan IPAM settings.
- **The collector's MAC and IPv6 address are fixed in the env file.** Left to itself, Docker picks a new MAC each time the container is recreated, and gives it the prefix's `::1`, which routers often use, without duplicate address detection. The container also adds a SLAAC address derived from its MAC, and takes its IPv6 default route from router advertisements.

### File permissions on the shared database

`collector` needs `NET_RAW`. Docker's `cap_add` only takes effect for root inside the container. Root with every other capability dropped has no `DAC_OVERRIDE`, so normal file permissions apply to it. The scheme:

- `/var/opt/netrecon/db` is owned by `10001:10001` with mode `2770` (setgid directory).
- `web` and `migrate` run as `10001:10001`. `collector` runs as `0:10001`.
- All processes use umask `0007`.
- The database connection class (`netrecon.core.database.SharedConnection`) creates an empty database file with mode `0660` before SQLite opens it. A umask alone isn't enough: SQLite creates files with mode `0644` less the umask, and the `-wal`/`-shm` files take the database file's mode.

## 4. Repository layout

```
netrecon/
  pyproject.toml, uv.lock, justfile, .python-version
  Dockerfile                      # one image for all three services
  compose/
    compose.yaml                  # static; all per-host values come from the env file
  install/
    install.py                    # standard library only, runs on the host
    netrecon.service              # template for the systemd unit
  src/netrecon/
    settings.py, urls.py, wsgi.py, gunicorn_conf.py
    core/                         # taken from taxtracker: admin site, sqlite helpers, templatetags, static
      management/commands/ensure_superuser.py
      management/commands/migrate_with_backup.py
    inventory/                    # models, admin, dashboard views, identity and merge logic
    collector/
      scheduler.py                # jobs with interval + jitter + timeout, isolated failures
      ingest.py                   # observations → ORM (interval coalescing, device creation)
      sources/                    # one module per source: run → parse → list of observations
        arp_scan.py, neigh.py, ipv6_sweep.py, mdns.py, …
      oui.py                      # vendor lookup + locally-administered-bit check
  tests/
    fixtures/                     # SYNTHETIC tool output only
  AGENTS.md, CLAUDE.md            # including the privacy rules from §11
  .github/workflows/ci.yml, image.yml
```

Each source has three separate layers: **run** (subprocess or socket I/O), **parse** (a pure function from text or packets to dataclasses) and **ingest** (database writes). Parsers are unit-tested against synthetic fixtures. Ingest is tested with pytest-django.

### What to take from taxtracker

- **Take:**
  - `pyproject.toml` structure and dev dependencies (`ruff`, `mypy` and `django-stubs`, `pytest-django`, `pytest-xdist`, `coverage`, `djlint`)
  - `justfile`, the CI workflow (adapted), the useful `scripts/` checks (pins, whitespace, long files), `dependabot.yml`
  - the `DATABASES` settings block (WAL, `IMMEDIATE`, timeout), `core/sqlite_helpers.py`
  - `admin_site.py`, `templates/admin/base_site.html`, `local_times.js`, `templatetags/`, app icon handling
  - the `ensure_superuser` command
  - the Dockerfile and entrypoint patterns (uv-based image), `tests/conftest.py`
  - the `AGENTS.md`/`CLAUDE.md` conventions
- **Leave:** Google SSO, JWT, Fly and Envoy, idle watchdog, uptime log, GeoIP and `client_ips`, cloud backup to S3 (could come back later as an option).

## 5. Data model (app `inventory`)

- **Owner**: `name` (unique), `kind` (person, room or household), `notes`, and for rooms `usual_people` (person owners). One list shared by device ownership and activity attribution (#104).
- **Device**: `friendly_name`, `owner` (FK to Owner, optional), `category` (phone, tablet, PC, TV, IoT, infrastructure…), `notes`, `ignored` (bool), and cached `first_seen`/`last_seen`. One row per real-world thing.
- **Interface**: `mac` (unique), FK to Device, `vendor` (from the OUI database), `locally_administered` (bool; set means the MAC is probably randomised), `first_seen`, `last_seen`. Every new MAC automatically gets a new Device.
- **AddressSighting**: FK to Interface, `family` (4 or 6), `address`, `scope` (global, link-local, ULA), `first_seen`, `last_seen`, `sources`. These are **intervals**: a new observation extends the open interval if it comes within `GAP` (default 3 × the scan interval; 60 minutes for the passive sniffer, which has no scan interval) of `last_seen`, and otherwise starts a new row.
- **Fact**: FK to Interface, `source` (mdns, dhcp, netbios, wsd, ssdp, rdns, nmap…), `key` (hostname, model, friendly_name, service, os…), `value`, `first_seen`, `last_seen`. One generic table for every kind of name or attribute discovered, kept as intervals too.
- **ScanRun**: `source`, `started`, `finished`, `status`, `error`, counts, `raw_output` (compressed, kept for N days for debugging and re-parsing).
- **Event**: `kind` (`new_interface`, `ipv6_only`, `prefix_mismatch`, `collector_error`…), FK to Interface or Device, `created`, `acknowledged`.
- **CollectorHeartbeat**: a single row the collector updates every loop, so the UI can show "collector last alive at …".
- **PublishedApp** (Phase 4, app `core`): another app on the host to put behind Cloudflare Access. netrecon stores and exports these and reports drift; `netrecon-cf`, run on a workstation, makes the changes (#279).
- **ScanRequest** (Phase 4): queued on-demand scans the UI creates and the collector picks up by polling. This replaces a task queue.

**Rules:**

- **Online** means `last_seen` falls within `ONLINE_WINDOW` (default 10 minutes).
- **Merge devices** is an admin action. It moves all Interfaces onto the target Device, records an audit note, and deletes the now-empty Device. **Split** moves an Interface back out to a new Device. These handle MAC randomisation and devices with several network interfaces.
- **IPv6-only alert**: raised when an Interface has been seen over IPv6 at the start of `IPV6_ONLY_WINDOW` (default 24 hours) and within `ONLINE_WINDOW`, with no IPv4 sightings in `IPV6_ONLY_WINDOW`.
  A device back from a longer absence is often seen over IPv6 before IPv4, so it raises nothing. MAC addresses are the link between IPv4 and IPv6 (taken from the ARP and NDP neighbour tables), because IPv6 privacy addresses rotate.
- The collector's own interface and the host's interfaces are marked as `self` and kept out of alerts.

## 6. Collector

### Scheduler

A small loop that runs in the same process as the collector. Each job has an interval, a random jitter, a timeout and a backoff after failures. One job failing never stops the others. Every run writes a `ScanRun` row. `SIGTERM` shuts the collector down cleanly. Intervals are configurable through environment variables.

### Data sources by phase

| Phase | Source | How | Default interval |
|---|---|---|---|
| 1 | `arp-scan` | `arp-scan --localnet --interface <lan-if> --plain` | 5 min |
| 1 | IPv6 sweep | `ping -6 -i 3 -w 2 ff02::1%<lan-if>`, then read the neighbour table | 5 min |
| 1 | Neighbour table | `ip -j neigh show dev <lan-if>` (IPv4 and IPv6, JSON output) | 1 min |
| 2 | mDNS | Browse all service types, resolve them and keep their TXT records (Apple model, Chromecast `fn=`, etc.) | 15 min |
| 2 | OUI vendors | Look up the vendor database (Wireshark `manuf` or IEEE file baked into the image) when ingesting | — |
| 3 | SSDP/UPnP | Send an M-SEARCH, then fetch the description XML (friendly name, manufacturer, model) | 30 min |
| 3 | WSD | Send a Probe to 3702, then a WS-Transfer `Get` to the endpoint it returns (`wsa:To` = `urn:uuid:…`) | 30 min |
| 3 | NetBIOS | Send an nbstat query on UDP 137 (plain socket) | 30 min |
| 3 | Reverse DNS | PTR lookups against the gateway | 30 min |
| 3 | Apple lockdownd | `QueryType` and unpaired `GetValue` on TCP 62078 (iPhone and iPad name, model, iOS version) | 30 min |
| 3 | Passive sniffer | Capture DHCP (options 12, 60, 55), ARP, NDP, MLD and mDNS announcements continuously, which catches phones while they're awake | continuous |
| 3 | MLD query | Send an MLD general query to get reports from every IPv6 node (more complete than echoes to `ff02::1`) | 15 min |
| 4 | nmap | Runs only on request from the UI (`-sV`, `-O`, top ports), via `ScanRequest` | on demand |

**mDNS: `avahi-browse` or python-zeroconf.** `avahi-browse` needs `avahi-daemon` and D-Bus running inside the collector container. That means running a daemon alongside the collector, and avahi announcing a hostname of its own. The plan is **python-zeroconf** instead: pure Python, no daemon, and it returns TXT records directly. `avahi-browse -arpt` stays available as a manual debugging tool on the host. *Decided in #6.*

**Prefix monitoring.** The collector compares the IPv6 prefix it sees in router advertisements with the configured one. If they differ, it raises a `prefix_mismatch` event telling me to re-run `install.py --reconfigure`.

## 7. Web UI

- **Django admin is the main UI.** Device list with filters (online now, owner, category, vendor, randomised MAC, ignored), search across MAC, IP, friendly name and facts, editing the friendly name and other fields inline, and the merge and split actions.
- **"Now" page** (a custom admin view, and the home page): devices online now, grouped by owner or category, with unnamed devices first. A banner shows unacknowledged events and the collector's heartbeat age. Phase 1 refreshes with a plain meta refresh; htmx can come later.
- **Device detail page:** all the device's interfaces, address intervals as a timeline, facts grouped by source, recent scan runs.
- **Events page:** acknowledge one or all.
- **Auth:** a normal Django login, with the superuser created by `ensure_superuser`. No SSO.
- **Access:** `ssh -L 8000:127.0.0.1:8000 <host>`, then open `http://localhost:8000`.

## 8. Container image and hardening

- **Base:** a single image on Debian slim with Python 3.14, using uv. It also installs `arp-scan`, `iproute2`, `iputils-ping`, `libpcap`, and `nmap` (from Phase 4). It contains a non-root user with uid 10001.
- **Every service** in Compose gets:
  - `cap_drop: [ALL]`
  - `security_opt: [no-new-privileges:true]`
  - `read_only: true`, with a tmpfs for `/tmp`
  - the bind mount `/var/opt/netrecon/db:/data`
- **Additions per service:**
  - `collector`: `cap_add: [NET_RAW]`, `user: "0:10001"`.
  - `web` and `migrate`: `user: "10001:10001"`.
- **Logging:** the `journald` logging driver, so `journalctl CONTAINER_NAME=netrecon-web-1` (and so on) shows each service's logs.
  `web` logs every request in combined format, with the client from `Cf-Connecting-IP` or `X-Forwarded-For` and the Cloudflare Access user, if any (`src/netrecon/gunicorn_conf.py`).
- **Restarts:** `restart: unless-stopped` on `web` and `collector`, `restart: "no"` on `migrate`.

## 9. Host installer (`install.py`)

Run it with `sudo ./install/install.py [options]` from a checkout of the repo. Running it again changes nothing unless something has changed.

1. **Preflight.** Check that Docker and the Compose plugin are present and the Docker daemon is running, then work out which interface carries the default route.
2. **Detect the network:**
   - `ip -j route show default` gives the interface and gateway.
   - `ip -j addr show dev <if>` gives the IPv4 subnet, the host's own addresses, and the IPv6 /64 from the global, non-temporary address.
   - It refuses Wi-Fi interfaces (`/sys/class/net/<if>/wireless`) for now, with a message about ipvlan.
   - The IP range for the container has no default, because the installer can't see the router's DHCP pool: the first install asks for it, or takes `--ip-range`. It checks that nothing in the range answers ARP and prompts unless `--yes` is given.
   - Flags override each detected value: `--interface`, `--ip-range`, `--ipv6-prefix`, `--gateway`.
3. **Write files:**
   - `/opt/netrecon/compose.yaml` (copied from the repo; never contains anything specific to the host)
   - `/etc/opt/netrecon/netrecon.env` (interface, subnets, gateway, IP range, the collector's MAC and IPv6 address, host MAC, `NETRECON_IMAGE=ghcr.io/…:sha-<commit>`, and on first install the admin user's initial password, which it prints once). Kept on later runs unless `--reconfigure` is given, except that the image is always this run's and any value a newer `compose.yaml` requires is added. The Django secret key is generated by the app itself, in the data directory. The collector's MAC (random, locally administered) and IPv6 address (the /64 with a random interface identifier) are generated on first install.
   - `/var/opt/netrecon/db/` and `/var/opt/netrecon/db/backups/`, with the ownership and mode from §3.
   - `/etc/systemd/system/netrecon.service`: `Type=oneshot`, `RemainAfterExit=yes`, `ExecStart=docker compose … up -d --remove-orphans`, `ExecStop=docker compose … down`, `After=docker.service network-online.target`.
4. **Get the image:** pull the tag pinned in the env file (`--image` overrides it), or with `--build` build from the checkout and tag it `netrecon:local-<commit>`. Keep the three most recent images and prune older ones.
5. **Start:** `systemctl daemon-reload && systemctl enable --now netrecon`, or `restart` if it was already running. `migrate` runs automatically as part of this.
6. **Other modes:**
   - `--dry-run` prints what would be written and changes nothing.
   - `--check` checks the installed stack's health: the host's side (service, containers, the collector's addresses and log, the web port) and, through `docker compose exec`, the app's own checks, which the admin's Health page shows too.
   - `--uninstall` stops and removes the service and the files in `/opt`.
   - `--purge` also removes `/etc/opt/netrecon` and `/var/opt/netrecon`.

**Upgrading:** `git pull`, then `sudo ./install.py`.

**Rolling back:**
1. Stop the service.
2. Restore the database from the pre-migration backup.
3. Run `sudo ./install.py --image <previous tag>`, or check out the previous commit and run `sudo ./install.py`.

### `migrate_with_backup` (run by the `migrate` service)

1. If the database doesn't exist yet, just run `migrate`.
2. Otherwise, if `migrate --check` reports pending migrations, run `VACUUM INTO /data/backups/pre-migrate-<UTC timestamp>-<commit>.sqlite3` and keep only the five newest backups.
3. Run `migrate --noinput`.
4. Run `ensure_superuser`, taking the password from an environment variable set on first install. The installer prints it once.

## 10. CI/CD

- **`ci.yml`** runs on PRs and on pushes to `master`: ruff, ruff format check, mypy, djlint, pytest with coverage, and a build and smoke test of the image. On `master`, its `publish` job pushes that tested image to `ghcr.io/<owner>/netrecon` using `GITHUB_TOKEN` (`packages: write`), tagged `sha-<commit>` and `latest`. Platform `linux/amd64` only.
- **`image.yml`** runs on `v*` tags and adds the version tag to the commit's `sha-<commit>` image, without rebuilding it.
- **Dependabot** updates pip/uv packages, GitHub Actions and the Docker base image.

## 11. Privacy rules for the public repo (go in `AGENTS.md`)

- Never commit real data: no MAC addresses, hostnames (e.g. the Windows machine's name), IPv6 prefixes, mDNS names or device names from the actual home network.
- Fixtures use the documentation ranges `192.0.2.0/24` and `2001:db8::/32`, and made-up MACs (preferably with the locally-administered bit set, e.g. `02:00:5e:…`).
- Nothing about the home network appears as a default in code, Compose files or documentation. Everything comes from detection or flags.
- Real scan output for debugging lives only under `/var/opt/netrecon` or in gitignored local files.

## 12. Testing

- **Parsers:** table-driven tests over synthetic output from `arp-scan`, `ip -j neigh`, `ping`, mDNS records, SSDP and WSD XML (based on the structure seen in the WSD exploration, but with values swapped out), and DHCP packets.
- **Ingest:** interval coalescing at gap boundaries, automatic Device creation, IPv4/IPv6 correlation through the MAC, the IPv6-only rule, and merge and split.
- **Scheduler:** jitter, timeouts, isolated failures and backoff, all tested with a fake clock.
- **Installer:** detection from canned `ip -j` JSON (Ethernet, Wi-Fi, no IPv6, SLAAC addresses), rendering of the env file and unit, and dry-run output. Kept in `install/` with its own tests and no Django import.
- **Admin and views:** smoke tests for every admin page, the "Now" page and the merge action.
- **On the real hardware:** the Phase 0 spike, then a short manual checklist after each phase.

## 13. Phases

**Phase 0: macvlan spike on the real host (throwaway, before any real code).** Build a minimal Compose file with a Debian container on macvlan with IPv6 enabled, the default network, `cap_drop ALL` + `NET_RAW`, and `user 0:10001` on a setgid bind mount. Check that:
- `arp-scan --localnet` sees the LAN;
- `ping ff02::1%if` gets replies and fills `ip -6 neigh`;
- multicast mDNS and SSDP is received (python-zeroconf browse);
- what the container does with router advertisements (SLAAC addresses beyond the static one Docker assigns?);
- two containers can share SQLite in WAL mode on the bind mount with the planned permissions;
- `web` published on `127.0.0.1` can't be reached from another LAN machine.

Write the findings down in the repo. If anything fails, revisit §3 before building further.

**Phase 1: skeleton and a first usable version.** Create the repo from the taxtracker pieces, models and admin, the scheduler, the `arp-scan`, neighbour-table and IPv6-sweep sources, ingest, `migrate_with_backup`, the Dockerfile, `compose.yaml`, `install.py`, CI and publishing to GHCR. *Done when it's installed on the host and I can name devices in the admin.*

**Phase 2: identification.** mDNS, OUI vendors and the randomised-MAC flag, the Facts UI, the "Now" page, events (new interface, IPv6-only, prefix mismatch), merge and split. *Done when most devices can be identified from the UI alone and Family Wi-Fi can be set up from it.*

**Phase 3: more discovery.** SSDP, WSD, NetBIOS, reverse DNS, MLD query, passive sniffer. Retention and compaction for `ScanRun.raw_output` and old intervals.

**Phase 4: extras.** On-demand nmap via `ScanRequest`, notifications (email or ntfy) for new devices and IPv6-only devices, htmx live refresh, and possibly packaging (`.deb` via nfpm) and ipvlan support for Wi-Fi-only hosts.

## 14. Open questions

1. **Name.** `netrecon` is a placeholder. Check that the name is free on GitHub and GHCR.
2. **License** for the public repo (MIT or Apache-2.0?). The taxtracker code being reused is my own, so either works.
3. **mDNS:** python-zeroconf (planned) or `avahi-browse` with an avahi daemon inside the container? *Decided: python-zeroconf (#6).*
4. **Default intervals and windows** (`ONLINE_WINDOW` 10 min, arp-scan every 5 min, `IPV6_ONLY_WINDOW` 24 h): OK as starting values?
5. **Owner and category:** free text, or a fixed list of family members and categories? *Decided: owner is a list (`Owner`, #105); category stays free text with suggestions.*
6. **Notifications** in Phase 4: which channel, if any?

## 15. Risks

- **macvlan with IPv6** in Docker may behave differently on other versions or networks. [The Phase 0 spike](docs/spike.md) records what it did.
- **Google Wifi mesh:** whether clients behind mesh points keep their real MACs as seen from the wired LAN. Expected yes; the spike couldn't test it, with no working mesh points.
- **Devices that don't answer** multicast echo or ARP while asleep. Phase 3's passive sniffer and MLD query are the mitigation, so expect the Phase 1 view to be incomplete for phones.
- **A dynamic IPv6 prefix** would need the installer re-run. The prefix-mismatch event surfaces it.
- **The installer's IP range** can't see the router's DHCP pool. Mitigated by asking for the range, and by the ARP check.
