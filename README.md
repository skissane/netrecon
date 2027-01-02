# netrecon

A home network reconnaissance tool.
It runs all the time on a Linux box on the LAN, discovers the devices on a dual-stack (IPv4 and IPv6) network, and keeps a history of everything it has seen.
A web UI, reachable only from the host's loopback address, shows what's online now and lets you give each device a friendly name once you've worked out what it is.

**Status: early development.**
The skeleton is in place, and the discovery sources, data model, UI and installer are tracked as [GitHub issues](https://github.com/skissane/netrecon/issues).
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

To also reach it through an HTTPS reverse proxy such as Cloudflare Tunnel, point the proxy at `http://127.0.0.1:8000` and give its hostnames to install.py with `--public-hosts=netrecon.example.com` (comma-separated for more than one).
The proxy should set `X-Forwarded-Proto: https`, as Cloudflare Tunnel does.
To log in automatically through Cloudflare Access, also pass `--cf-access-team=https://example.cloudflareaccess.com` and `--cf-access-aud=<AUD>` to install.py and set your email address on the `netadmin` user.
The admin's **Settings** page shows the settings in effect, and the URL the current request reached Django as.

When a device first reports SSH host keys, netrecon automatically merges it with the one other non-ignored device that has the same keys, if there is exactly one.
The merged device is the one the Merge page would pick: named before unnamed, then the oldest.
This machine is excluded.
If cloned machines share keys, follow the event to the device page and use Split.
Set `NETRECON_AUTO_MERGE_HOSTKEY=0` to keep these matches as suggestions.

A USB-Ethernet dongle moved between laptops keeps one MAC.
Mark such a MAC as shared from its device page, or from Merge suggestions, which lists MACs that reported two identities at different times.
The preview shows one row per session of the MAC's history, with the device its hostnames and SSH host keys point to, and you can change each before confirming.
From then on, each new session stays on the dongle's own home device until evidence names a laptop, and then moves to that laptop.
A shared MAC can be unmarked while it has at most one device besides its home device.

## Installing

You need a Linux host with a wired connection to the LAN, Docker with the Compose plugin, Python 3.12 or later, and an address on the LAN, outside the router's DHCP pool, for the collector.
From a checkout of this repository, run:

```bash
sudo ./install/install.py
```

This pulls the image built from the checkout's commit, copies the commit's `install/` scripts and `compose/compose.yaml` out of it into the root-owned `/opt/netrecon/releases/<commit>/`, and runs that copy of `install.py`, which points `/opt/netrecon/current` at its release.
The checkout isn't used after that, so you can delete it: upgrades, the upgrade service and the other host scripts run from `/opt/netrecon/current`.
Edits to a checkout on the host never change what's installed.

The release's install.py detects the LAN interface, its subnets and gateway, asks for the collector's address (or takes `--ip-range`), and checks that nothing answers ARP on it.
Give a single address, which install.py stores as a /32, or a CIDR block, in which Docker gives the collector the first free address.
Then it writes the settings to `/etc/opt/netrecon/netrecon.env`, copies `compose/compose.yaml` to `/opt/netrecon/`, creates the database directory `/var/opt/netrecon/db`, installs `/usr/local/sbin/netrecon-upgrade`, and starts the `netrecon` systemd service.
On the first install it prints the `netadmin` user's initial password, once: change it after you first log in.
`sudo ./install/install.py --dry-run` prints the settings it would write and changes nothing, and `--help` lists the other options.

To check that it's working, run `sudo /opt/netrecon/current/install/install.py --check`.
It checks the service and containers, the collector's addresses and log, that the web port is reachable only from the host, and the app's own checks: the database, and that every discovery source has run and found devices.
Right after a start it waits, up to five minutes by default (`--wait`), for the sources' first runs.
The collector starts each source within 30 seconds of starting itself.
The app's checks are also on the web UI's **Health** page.

The image comes from GitHub's container registry, tagged with the commit (`sha-<commit>`), so CI must have built it first.
To build it on the host instead, from a checkout, add `--build`, which needs the buildx plugin (on Ubuntu, the `docker-buildx` package).
install.py keeps the three newest netrecon images and their releases, and removes older ones.

## Upgrading

```bash
sudo netrecon-upgrade
```

This asks GitHub for master's head, checks that CI has published its image, and runs the current release's `install.py` with that image, which installs the new commit's release and runs it.
`--target SHA` installs that commit instead, such as an earlier one.
It passes any other options, such as `--reconfigure` or `--dry-run`, to `install.py`.
The settings in `/etc/opt/netrecon/netrecon.env` are kept, except that the image becomes the new commit's, and any setting a newer version needs is added.
To detect the network again and generate the collector's addresses afresh, add `--reconfigure`.
If nothing has changed, the service is left running as it is.

You can also trigger an upgrade without extra arguments by touching `/var/opt/netrecon/upgrade/request` (don't delete the file).
`netrecon-upgrade.path` watches that file and starts `netrecon-upgrade.service`, which runs `netrecon-upgrade` followed by `install.py --check`, writes its status and preflight result to `/var/opt/netrecon/upgrade/status.json`, and streams its output to `/var/opt/netrecon/upgrade/upgrade.log`, each line stamped with the UTC time.
`status.json` also lists the upgrade's phases (`target`, `release`, `image`, `setup`, `restart`, `prune` and `check`) with how long each took.
The **Upgrade** page shows them, and so do the CI `deploy` job's log and summary.
Requests while an upgrade is already running are ignored.
When the request names a commit, as the web UI's do, the service runs `netrecon-upgrade --target SHA` with it.
So a commit merged after the request, whose image may not be published yet, isn't installed.

## Deploying from CI

CI's `deploy` job can upgrade netrecon to each master commit once `publish` has pushed its image.
It reaches netrecon through Cloudflare Access with a service token, at a path with its own Access application, so the token can't reach the rest of the UI.
netrecon checks GitHub and GHCR again when asked, and requests the upgrade only if the commit is master's head, its image is published and the host passes preflight.
The job then polls the upgrade, and fails if it fails.
A commit that master has moved on from isn't a failure, as the later commit's job deploys it.

The **Settings** page's **CI deploys** mode decides what a deploy request does, and takes effect without a restart.
**Notify only**, the default, just runs the update check, so the **Upgrade** page offers the commit straight away, and the job passes without waiting.
**Upgrade** requests the upgrade as above.

To set it up:

1. Upgrade netrecon's host to a version with the deploy endpoint, and run `just github-settings-ensure` to create the `deploy` environment.
2. Run `uv run netrecon-cf apply --ssh HOST --deploy` from a checkout with `gh` logged in.
   It creates the service token, the Access application for `/api/v1/deploy/` and the tunnel's Access check for its AUD.
   It then runs `sudo netrecon-upgrade --cf-deploy-aud=... --cf-deploy-client-ids=...` on `HOST` over SSH, so netrecon trusts the token.
   The installer keeps those flags on upgrade and clears each with `''`.
   Last, it stores the hostname and token as the `DEPLOY_HOSTNAME`, `DEPLOY_CLIENT_ID` and `DEPLOY_CLIENT_SECRET` secrets of the `deploy` environment, as Cloudflare shows the secret only once.
   Storing them last means no deploy starts before netrecon trusts the token.
   Without `--ssh`, it prints the `netrecon-upgrade` command instead.

The job does nothing until `DEPLOY_HOSTNAME` is set.
The token lasts a year.
With `--cf-api-token` set, the Health page warns 30 days before it expires; `apply --deploy` then refreshes it.
`apply --rotate-deploy-token` gives it a new secret and stores that too.
If the account has no notification for expiring service tokens, `apply --deploy` adds one that emails netrecon's users a week before.
The Health page and `check` also warn if the account's inactivity cleanup disables idle service tokens, as it would disable the deploy token between infrequent deploys.

## Rolling back an upgrade

Before applying new migrations, `migrate` copies the database to `backups/pre-migrate-<UTC timestamp>-<commit>.sqlite3` in the data directory (`/var/opt/netrecon/db` on the host), keeping the five newest copies.
To go back to the previous version:

1. Stop the service: `sudo systemctl stop netrecon`.
2. Delete `netrecon.sqlite3-wal` and `netrecon.sqlite3-shm` if they exist, and copy the newest backup over `netrecon.sqlite3` with `cp`, which keeps the original file's owner and mode.
3. Start the previous version with `sudo netrecon-upgrade --target <previous commit>`, which installs that commit's release as well as its image.
   An image from before releases has no installer in it, so install one of those from a checkout of its commit.

Setting `NETRECON_IMAGE` in `/etc/opt/netrecon/netrecon.env` back to the previous tag and running `sudo systemctl start netrecon` works too, but keeps the current release's scripts, and the next run of install.py sets the image back to the release's.

## Uninstalling

```bash
sudo /opt/netrecon/current/install/install.py --uninstall
```

This stops and removes the `netrecon` service, `netrecon-upgrade.path`, `netrecon-upgrade.service`, `/opt/netrecon` with its releases, and `/usr/local/sbin/netrecon-upgrade`, but keeps the settings, the database and the images.
`--uninstall --purge` deletes the settings and the database (`/etc/opt/netrecon` and `/var/opt/netrecon`) too, after asking.

## REST API

netrecon has a read-only REST API at `/api/v1/`.

- `GET /api/v1/devices` lists the devices, with their interfaces and current addresses.
  Filter it with `online=true`, `ignored=false` or `seen_since=2026-01-01T00:00:00Z`, and page through it with `limit` and `offset`.
- `GET /api/v1/devices/<id>` returns one device.
- `GET /api/v1/published-apps` returns netrecon's public hostnames and the enabled [published apps](#published-apps), in the form `netrecon-cf --apps` reads.

For each resource below, use GET under `/api/v1/` and append `/<id>` for one record.
Lists, including `/devices`, return `count` for all matches and `items` in ascending ID order.
Use `limit` (default 100, maximum 1,000) and `offset` (default 0) to page through them.

| Resource | Optional filters |
| --- | --- |
| `/jurisdictions` | `code` |
| `/schools` | `jurisdiction_id` |
| `/school-terms` | `jurisdiction_id`, `year`, `term` |
| `/facts` | `device_id`, `interface_id`, `source`, `key`, `seen_since` |
| `/events` | `device_id`, `interface_id`, `kind`, `acknowledged`, `since`, `before` |
| `/scan-requests` | `device_id`, `interface_id`, `source`, `status`, `since`, `before` |
| `/scan-runs` | `source`, `status`, `interface_id`, `since`, `before` |
| `/activities` | `device_id`, `source`, `attributed_to_id`, `since`, `before` |
| `/activitywatch-targets` | `device_id`, `owner_id`, `enabled` |
| `/adb-targets` | `device_id`, `transport`, `enabled` |
| `/cast-statuses` | `device_id`, `interface_id`, `reachable` |
| `/ai-usage-targets` | `device_id`, `tool`, `enabled` |
| `/ai-usage-samples` | `target_id`, `device_id`, `tool`, `since`, `before` |
| `/ai-usage-limits` | `sample_id`, `target_id`, `key` |
| `/update-check-states` | None |
| `/upgrade-runs` | `status`, `since`, `before` |

IDs, names of sources, statuses and other categorical filters match exactly.
Use timestamps with a time zone, such as `2026-01-01T00:00:00Z`.
The API returns timestamps in UTC and school hours in the school's local time alongside its time zone.
`seen_since` includes records last seen at or after that instant.
`since` is inclusive and `before` is exclusive for creation times, run starts and sample times.
Activities match if they overlap the window, including ongoing activities that started before its end.
Equal or reversed bounds return HTTP 422.

Scan runs list interface IDs in ascending order.
The API omits collector credentials, login details, raw scan output, diagnostics and Cast content IDs.
School schedules omit attendance links.

Clients authenticate with a token, which you create in the admin under **API tokens** or on the host:

```bash
docker exec netrecon-web-1 python manage.py api_token create --name laptop
```

The token is shown once and not stored.
It lasts a year unless you give `--days`, and `api_token list` and `api_token revoke <id>` manage the ones you have.
It's read-only unless you give `--scope read-write`, which no endpoint needs yet.

```bash
curl -H "Authorization: Bearer $TOKEN" "http://localhost:8000/api/v1/devices?online=true"
curl -H "Authorization: Bearer $TOKEN" "http://localhost:8000/api/v1/events?device_id=1&since=2026-01-01T00:00:00Z"
```

Tokens work only while their user is an active superuser.
They're signed with `jwt_private_key.pem` in the data directory, so deleting that file invalidates them all.
A logged-in superuser can also use the API from the browser, and read its interactive documentation at `/api/v1/docs`.

### Through Cloudflare Access

A client outside netrecon's host can reach the API through Cloudflare Access with a service token instead of an API token.
The API has an Access application of its own, for `/api/v1/`, so the token can't reach the rest of the UI.
The application's Service Auth policy lets in the service tokens netrecon trusts, and an allow policy lets in netrecon's users, so the docs and the browser session still work there.
The deploy path keeps its own application, as Access applies the most specific path's.

To set it up, run `uv run netrecon-cf apply --ssh HOST --rest-api` from a checkout.
It creates the service token, the Access application and the tunnel's Access check for its AUD.
It then runs `sudo netrecon-upgrade --cf-rest-api-aud=... --cf-rest-api-client-ids=...` on `HOST` over SSH, so netrecon trusts the token.
The installer keeps those flags on upgrade and clears each with `''`.
Last, it writes the token's client ID and secret to `local/cloudflare/service-tokens/netrecon-rest-api.env`, as Cloudflare shows the secret only once.
Without `--ssh`, it prints the `netrecon-upgrade` command instead.

The client sends the token with each request, and Access passes netrecon a signed JWT that names the token's client ID:

```bash
curl -H "CF-Access-Client-Id: $CF_ACCESS_CLIENT_ID" -H "CF-Access-Client-Secret: $CF_ACCESS_CLIENT_SECRET" \
  "https://netrecon.example.com/api/v1/devices?online=true"
```

A service token can only read, whatever the endpoint.
A request with an `Authorization` header is judged by its API token alone, so a bad one isn't rescued by the service token or a browser session.
To trust another token, add it to the application's Service Auth policy, and add its client ID to `--cf-rest-api-client-ids`.
Revoking a token in Cloudflare, or leaving its client ID out, cuts its client off.

The token lasts a year.
With `--cf-api-token` set, the Health page warns 30 days before it expires; `apply --rest-api` then refreshes it.
`apply --rotate-rest-api-token` gives it a new secret and writes that too.
Like `--deploy`, `apply --rest-api` adds a notification for expiring service tokens if the account has none.
`check` and the Health page check the application as they do the deploy application, and `check` also checks that it allows netrecon's users.
`apply --rest-api` replaces that allow policy when netrecon's users change.

## Desktop activity (ActivityWatch)

netrecon can pull a Linux desktop's focused windows and AFK status from ActivityWatch over SSH, as a forward-only user that can reach nothing but ActivityWatch's port on the desktop's loopback address.
This targets Ubuntu GNOME on Wayland (GNOME Shell 45 to 51, amd64).

From netrecon's own host, one command does the setup over SSH:

```
python3 /opt/netrecon/current/install/aw_deploy.py ADMIN@DESKTOP --user USER
```

`ADMIN` is a user on the desktop with sudo, and `USER` is the one whose activity to record.
The desktop needs `openssh-server`, and must accept your SSH key for `ADMIN`.
Run the command as yourself, not with sudo, so it uses your SSH key; you need to be in the `docker` group.
SSH uses key authentication only, so the desktop's sudo password is the only one asked for.
The command finds the desktop's device in netrecon by its SSH host key, copies `aw_setup.py` over and runs it, then adds the **ActivityWatch target** with the API key.
For a second user on the same desktop it picks the next free port.

Then have the user log out and in again, so GNOME Shell loads the extension, and run the command again with `--check`.
To attribute the activity to a person, set the target's owner in the admin.

To set the desktop up by hand instead:

1. Let the SSH source see the desktop's host key: install `openssh-server` on it and wait for its `hostkey_*` facts to appear on its device page (netrecon pins that key, and never trusts one on first use).
2. Copy `install/aw_setup.py` to the desktop and run the command the **Settings** page shows under **SSH client key**, with the OS user in place of `USER` (and `--port 5602` and so on for a second user).
   It prints an API key.
3. Add an **ActivityWatch target** in the admin with the device, OS user, port and API key.
4. Have the user log out and in again, so GNOME Shell loads the extension.

`sudo python3 aw_setup.py --user USER --check` checks the desktop's side, and the **Health** page shows each target's last pull and whether its window titles are coming through.
Run it while USER is at the desktop and it's unlocked, because GNOME turns user extensions off on the lock screen: otherwise it reports the window watcher as pending.
The script adds the GNOME Shell extension to that user's enabled extensions without locking anything, so if it gets turned off, the Health page reports empty window titles.

## AI tool usage (Claude Code, Codex, Antigravity)

netrecon can record Claude Code's, Codex's and Antigravity's usage limits over time, with each CLI's version and login, from a machine where they're installed and signed in (netrecon's own host included).
netrecon's SSH key can run only `netrecon-ai-usage` there, as that user, and setting it up needs no root.
For Claude Code, the script runs `claude -p /usage` through a local `mitmdump` (via `uvx`) and keeps the official client's own `/api/oauth/usage` and `/api/oauth/profile` responses, so `uvx` must be installed too.
For Codex, the script queries the signed-in `codex app-server` for account details, rate limits and, when available, lifetime token usage.
Run the setup command again on existing machines to install the updated script before adding a Codex target.

1. Let the SSH source see the machine's host key, as for ActivityWatch.
2. As the user signed in to the tools, run `python3 /opt/netrecon/current/install/ai_usage_setup.py` on netrecon's own host (which needs the `docker` group), or, from a checkout of this repository on another machine, the full command the **Settings** page shows under **SSH client key**.
3. Add an **AI usage target** in the admin for each tool, with the device and OS user.

**Hide** on a limit leaves it out of the **AI usage** page for every target of that tool.
**Show hidden** brings hidden limits back, each with **Unhide**.

`ai_usage_setup.py --check` checks that machine's side, running each tool once, and the **Health** page shows each target's last poll and when its login expires.

## Android devices (adb)

netrecon can keep an adb connection to Android devices such as TVs, and checks each one every minute.
For now that records only the model, Android version and serial number.
netrecon has its own adb key and server and doesn't use the host's.
The key gives netrecon a full adb `shell` on the device, so when you no longer want that, remove the device and also revoke the key there ("Revoke USB debugging authorizations", or **Forget** under Wireless debugging > Paired devices).

The **Android** page lists the devices, removes them and adds new ones.
The device must be one netrecon has already seen, at its current IPv4 address.

To pair a device with wireless debugging (Android 11 or later):

1. On the device, open Developer options > Wireless debugging > Pair device with pairing code, and leave the code on screen.
2. Select **Find devices** and enter the code beside the device, or enter the IP address, port and code the device shows.

To connect to a device with network debugging on port 5555:

1. Turn on network debugging in the device's Developer options.
2. Enter its IP address and select **Connect**.
3. The device asks "Allow USB debugging?".
   Tick "Always allow" and accept within 90 seconds.
   The key fingerprint it shows matches the one on the **Android** and **Settings** pages.

Android 14 and later turn wireless debugging off at each reboot.
Switch it back on in Developer options and netrecon reconnects without pairing again.

The **Health** page shows a warning for a device that has stopped answering, which is normal for a TV that's off.

## School terms

In Django admin, open **School terms** and select **Import school terms**.
You need permission to add and change school terms.
Choose a jurisdiction and paste a public HTTP or HTTPS calendar link from any domain, or upload an ICS file (up to 1 MiB for either source).
Select **Preview school terms** to check the year and all four date ranges.
Select **Import four terms** to replace those dates for the displayed jurisdiction and year.
Only the most recent preview in your session can be confirmed.

You can also import a local file with `uv run python manage.py import_school_terms 2027_Calendar.ics`.
The command reads the numbered term weeks and updates all four terms together, so you can import a revised file again.
The migration creates NSW, the default jurisdiction.
You can manage terms and Australian jurisdictions in Django admin and select a jurisdiction with `--jurisdiction NSW`.
The importer expects the NSW event format regardless of jurisdiction.

Call `netrecon.core.school_days.is_school_day(day)` with a local date.
Weekends and public holidays always return `False`.
Other weekdays count as school days from the first through the last date of each term, including staff development days.
If the jurisdiction has no terms for that year, weekdays outside public holidays return `True` unless you pass `default=False` or `default=None`.

## Schools

In Django admin, add a **School** with its jurisdiction, IANA time zone and daily hours (local wall-clock times).
New schools default to `NETRECON_TIME_ZONE` and 09:00 to 14:00.
On an **Owner** of kind person, select the school they attend.
Call `netrecon.core.school_days.is_school_day_for(school, day)` to classify a local date with the school's calendar, which is its jurisdiction's terms for now.

## Cloudflare configuration

`uv run netrecon-cf dump`, from a checkout on your workstation, writes the Cloudflare configuration netrecon sits behind to `local/cloudflare/dump.yaml`: the Zero Trust organization, Access applications and their policies, identity providers, tunnels and their ingress rules, and the DNS records for the tunnel hostnames.
It uses `CLOUDFLARE_API_TOKEN` if set, otherwise the token `cf` stores after `npx -y cf@latest auth login`.
Secrets are redacted and timestamps dropped, so two dumps differ only where the configuration did.
Use `--account` if the token reaches more than one account, and `-o -` to print instead.
Every command takes `-v` to log each request and SSH command to stderr, and gives up on a request after 10 seconds and on an SSH command after 60.

`uv run netrecon-cf check --ssh HOST` checks the live configuration against what netrecon needs: an Access application covering its hostname whose policies allow only its users' emails, a tunnel ingress rule routing to its web port with matching `originRequest.access` settings if enabled, and a proxied CNAME DNS record pointing at that tunnel.
It gets the public hostnames, web port and active users' emails from netrecon by running `export_published_apps` on `HOST`, so your user there needs to be in the `docker` group.
On netrecon's host itself, leave out `--ssh`.
If netrecon is down or its settings are wrong, give `--hostname netrecon.example.com --email owner@example.com` (repeatable) and `--port` (default `8000`).
Those check only netrecon itself, unless you give `--ssh` or `--apps` as well.
It also prints the `install.py --cf-access-team=... --cf-access-aud=...` flags for the matched application and exits non-zero if any check fails.
If there's a [deploy application](#deploying-from-ci) or a [REST API application](#through-cloudflare-access), it checks those too, and the flags include their AUDs and client IDs.
Policy rules other than email and everyone rules fail the check, since it can't tell whom they let in.

`uv run netrecon-cf apply --ssh HOST` prints the changes that would make the check pass and asks before making them.
`--dry-run` only prints them and `--yes` skips the prompt.
The token needs edit permissions for what it changes.
A new route goes in the only remotely managed tunnel, or the one serving netrecon if there are several.
Use `--tunnel` to pick another, and `--origin`, with `--hostname`, for netrecon's HTTP host (default: the existing rule's host, else `localhost`).
A replaced allow policy gets exactly the given emails and loses its require and exclude rules, but deny policies are kept.
It never deletes anything, except a replaced health token, stops when the application, policy, tunnel or DNS record to change is ambiguous, and checks again afterwards.
A failed write can leave earlier ones in place.

For a read-only drift check on the Health page, pass `--cf-api-token=TOKEN` to the installer.
`uv run netrecon-cf apply --ssh HOST --health-token` creates one and passes it to `sudo netrecon-upgrade` on `HOST`, or prints that command without `--ssh`.
It's an account-owned token named `netrecon health HOSTNAME`, with read permissions for Account Settings, Access Apps and Policies, Access Organizations, Identity Providers and Service Tokens, and Cloudflare Tunnel, plus Zone and DNS in the zones of netrecon's and the published apps' hostnames.
It skips a host whose token Cloudflare verifies as active.
`--rotate-health-token` replaces that too, and deletes the old account token once the host has the new one.
Creating it needs Account API Tokens write.
With `cf`'s login, that's the `account_api_tokens:create` scope: run `npx -y cf@latest auth login --force` and enable account API tokens on the consent page.
To make the token by hand instead, scope it to one account with read permissions for Account Settings, Access Apps and Policies, and Cloudflare Tunnel.
The Health page checks each public hostname against the configured AUD, the email on `netadmin`, and the web port and AUD tag in remotely managed tunnel ingress.
It also checks the hostname's DNS record and the ingress rule's Access team name, and warns if it can't read them.
Other allowed emails are fine.
Missing setup or an API error skips the check.
The installer keeps the token on upgrade, hides it in dry runs and clears it with `--cf-api-token=''`.

With the token set, the Cloudflare page, linked from Health and Settings, shows the same reports as `netrecon-cf check --ssh HOST`, one for each public hostname and enabled published app.
Below them it shows the same dump as `netrecon-cf dump` and downloads it as YAML.
It fetches live and saves nothing.
For the full dump, the token also needs read permissions for Access Organizations, Identity Providers and Service Tokens, Zone and DNS.
If one is missing, the page names the request that failed.

### Published apps

`netrecon-cf` can also put other HTTP apps on netrecon's host behind Cloudflare Access, each with its own hostname.
Add them in the admin under **Published apps**, and `check` and `apply` cover them too.
There is one plan and one prompt for everything, and an app that can't be planned stops the whole run.
netrecon is on the internet, so read each hostname, port and email in the plan before you confirm it.
The plan also names the emails that a replaced policy no longer allows.
Without SSH, save the output of `manage.py export_published_apps` or `GET /api/v1/published-apps` and give it with `--apps FILE`.
netrecon itself never writes to Cloudflare, and an app you disable or delete stays there until you remove it by hand.

Each app's tunnel route checks Cloudflare's JWT itself (`originRequest.access`), so the app gets only requests that passed Access.
`apply` turns that on for new and existing routes, and `check` fails without it.
`check` and `apply` print each app's team domain and AUD, for an app that checks the JWT too.
`apply` saves the AUD in the app's **AUD** field if it's blank, with `manage.py set_published_app_aud` on netrecon's host.
With `--apps`, it prints that command instead.
`check` and the Health page then flag it if the Access application's AUD changes.

With `--cf-api-token` set, the Health page checks each enabled app: Access lets in the listed emails, the tunnel routes to its port with the Access check on, and the AUD tag matches the app's AUD, or the Access application's without one.

#### Service tokens

Scripts and other clients without a browser can reach a published app with an Access service token instead of a login.
Add a row for each under **Service tokens** in the app's admin page, with its name and, optionally, its paths.
A name can be listed on several apps, which then share one token.
`apply` creates any token that doesn't exist, valid for a year, and adds a Service Auth policy that lets in only the tokens without paths to the app's Access application.
It writes each new token's client ID and secret to `local/cloudflare/service-tokens/NAME.env`, readable only by you, as Cloudflare shows the secret only once.
A client sends them in the `CF-Access-Client-Id` and `CF-Access-Client-Secret` headers.
`apply --rotate-token NAME` gives a token a new secret and writes it the same way.
`apply` refreshes a token that expires within 30 days, and removes a Service Auth policy from an app that lists no tokens for its whole hostname.

`check` and the Health page flag a token the policy lets in that isn't listed, a listed one it doesn't, and tokens that have expired or expire within 30 days.
The Health page needs the API token's Access: Service Tokens read permission for this.
The app itself gets Cloudflare's JWT for the token without an email: its `common_name` claim is the token's client ID.
An app that checks that JWT itself must accept that.

#### Service token paths

A token's paths, such as `/api/worker`, one per line, limit it to those paths and everything under them.
`apply` gives each path its own Access application, with only a Service Auth policy for the tokens that list it, as it does for netrecon's deploy path.
A token with paths isn't in the hostname's own Service Auth policy, so it gets past Access nowhere else.
The tunnel route's Access check accepts each path's AUD too.
`check` and `apply` print each path's AUD, and `apply` saves a blank one in netrecon, as it does the app's own.
The admin page shows them under **Path AUDs**.
`check` and the Health page flag a path whose application is missing, has another policy, lets in other tokens or whose AUD has changed.

## SNMPv3 agents

`netrecon-snmp` is a workstation command, run from a checkout with `uv run`, with a subcommand for each job.

`uv run netrecon-snmp setup TARGET --authpass AUTH --privpass PRIV` sets up snmpd on a macOS or Ubuntu machine over SSH.
It adds a read-only SNMPv3 user (`netrecon` unless `--user` says otherwise) that needs SHA authentication and AES privacy, and restarts snmpd.
It installs snmpd first on Ubuntu if it's missing, and asks for the machine's sudo password when it needs it.
Both passphrases need at least 8 characters, and can't contain double quotes, backslashes or line breaks, or start or end with whitespace.
They go to the machine over SSH's standard input, into a private temporary file, so they stay out of process lists.
It hides what the machine's user is doing: running processes and their command lines (`hrSWRunTable` and `hrSWRunPerfTable`) and mount points (`hrFSTable` and `hrStorageDescr`).
On Ubuntu a view in `snmpd.conf` leaves those subtrees out.
macOS's snmpd is built without view-based access control, so it ignores views and lets any SNMPv3 user it knows read everything, with or without privacy.
There `setup` runs snmpd from its own launchd daemon (`/Library/LaunchDaemons/netrecon.snmpd.plist`) without the MIB modules that serve those subtrees, and disables Apple's.
That leaves out the whole storage table, but `memTotalReal` still gives the RAM size.

Save the user and passphrases in the admin, under **SNMPv3 credentials**, and every subcommand can leave out `--user`, `--authpass` and `--privpass`.
`netrecon-snmp` then fetches them with `manage.py snmp_credentials` in the web container, with `docker exec` on this machine, or over SSH with `--netrecon HOST`.
An option given on the command line wins over the saved value.

`uv run netrecon-snmp check HOST --authpass AUTH --privpass PRIV` checks that the user can authenticate to the agent on `HOST`.
It discovers the agent's engine, reads the system group (`sysName`, `sysDescr`, `sysObjectID` and `sysUpTime`) with authPriv, and prints it.
It says when the agent doesn't know the user or the authentication passphrase is wrong.
net-snmp drops a request it can't decrypt without replying, so a timeout after discovery usually means a wrong privacy passphrase.
`--port`, `--timeout` and `--retries` change the UDP port (161), the wait for each reply (2 seconds) and how many times a request is resent (once).
The client is netrecon's own, built on `cryptography`, so it needs no net-snmp tools.

`uv run netrecon-snmp dump HOST --authpass AUTH --privpass PRIV` walks everything the agent exposes, to see what it gives away.
It takes the same options as `check`, plus a subtree to walk instead of all of `1.3`, such as `1.3.6.1.2.1.25.4` for the process table.
It prints one tab-separated line per variable: the numeric OID, its name, its type and its value.
`--show names` leaves the values out, and `--show summary` prints each scalar and table column once, with how many instances it has.
`--unknown-only` keeps only the variables that the bundled OID table doesn't name, to look up and perhaps add.
The summary groups unknown variables into columns by how SNMP tables are laid out: an entry's columns share the same row indices.
A dump of a real machine is private, so keep it out of the repository, for example in the gitignored `local/` directory.

The OID table (`src/netrecon/snmp/oids.tsv`) is generated from net-snmp's MIBs by `just snmp-oids`, which needs `snmptranslate`.
macOS ships it with its MIBs, while Ubuntu needs the `snmp` and `snmp-mibs-downloader` packages.
To name more OIDs, put their MIB files in a directory and run `just snmp-oids --mib-dir DIR`.

## Development

You need [uv](https://docs.astral.sh/uv/) and [just](https://just.systems/), plus Docker for the image recipes.

```bash
just sync
```

```bash
just run
```

`just run` migrates a local database in the repository root, creates a `netadmin` superuser (printing its password the first time), and starts the development server.
Install the GitHub CLI, sign in with `gh auth login` and run `gh extension install github/gh-actions-lock` for workflow checks.
`just actions-lock-check` verifies `.github/workflows/actions.lock`, and `just actions-lock` updates it after workflow changes.
`just lint-workflows` runs jactionlint (install ShellCheck for the shell checks used on GitHub runners).
After updating dependencies, run `just requirements-fix` to align direct minimum versions with `uv.lock`.
`just check` verifies both policies and `just fix` includes the minimum version update.
`just check` checks code, templates, Markdown links, spacing and prose, wheel platforms, tool pins and the justfile.
`just fix` applies automatic fixes, including removing doubled spaces in prose and updating action references.
For Django templates, run `just templates-lint`, `just templates-fmt-check` or `just templates-fmt`.

`just screenshots` saves light and dark screenshots of the admin pages, showing a made-up network, to `screenshots/`.
Install its headless Chromium first with `uv run --group screenshots playwright install chromium`.
On a pull request, CI also takes the screenshots and posts them as a comment on it, which needs a `SCREENSHOTS_TOKEN` Actions secret (see [AGENTS.md](AGENTS.md#screenshots)).

`just ci` runs everything CI runs, and `just --list` shows the other recipes.

## Licence

MIT No Attribution (`MIT-0`): see [`LICENSE`](LICENSE).
You may use, copy, modify and distribute the code without keeping the copyright notice.
