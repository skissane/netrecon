# Checklist on the real host

Run this on the host after each phase, and after any change to the installer, `compose/compose.yaml` or a discovery source.
`sudo /opt/netrecon/current/install/install.py --check` checks the service and containers, the collector's addresses and log, the web port and the database.
It also checks that every source has run and found devices over IPv4 and IPv6.
This list is what it can't check.

Write down anything surprising in `docs/`, leaving out addresses, MACs, hostnames and device names (see `AGENTS.md`).

## Phase 1

- [ ] In a fresh checkout, `sudo ./install/install.py --dry-run` shows the right interface, subnets and gateway.
- [ ] `sudo ./install/install.py` installs it.
  Keep the `netadmin` password it prints.
  Then delete the checkout.
- [ ] `sudo /opt/netrecon/current/install/install.py --check` passes (it waits up to five minutes for the collector's first scans).
- [ ] Over the SSH tunnel (see the README), log in as `netadmin` and change the password.
  Every check passes on the **Health** page.
- [ ] **Devices** lists devices you recognise.
  Give a few a name.
- [ ] From another machine on the LAN, the web port can't be reached on the host's address or the collector's.
- [ ] Reboot the host: `--check` passes again, and the names are still there.
- [ ] Upgrade (`sudo netrecon-upgrade`): `--check` passes again, and `/opt/netrecon/current` links to master's head under `/opt/netrecon/releases/`.
- [ ] `sudo netrecon-upgrade --target <previous commit>` installs that commit's release too, and a plain `sudo netrecon-upgrade` comes back to master's head.

## Phase 2

- [ ] **Devices** shows `mdns` hostnames and models (Macs, Chromecasts, printers).
- [ ] **Devices** shows vendors, except for randomised MACs.
- [ ] `journalctl CONTAINER_NAME=netrecon-collector-1 | grep 'mDNS records have no known MAC'` shows few or none.
- [ ] Merge two devices, then split one back.
- [ ] **Events** lists a new device after it joins Wi-Fi, and acknowledging it clears the "Now" banner.

Not failures: clients behind a mesh point are untested ([#41](https://github.com/skissane/netrecon/issues/41)), and sleeping phones may be missing until a later phase adds passive discovery.

## Phase 3

- [ ] **Devices** shows `ssdp` friendly names and models (TVs, Chromecasts, routers).
- [ ] **Devices** shows `wsd` computer names, workgroups/domains and models (Windows machines, WSD printers).
- [ ] **Devices** shows `netbios` hostnames and workgroups (Windows, Samba, NAS devices).
- [ ] **Devices** shows `rdns` hostnames from the router's reverse DNS.
- [ ] **Devices** shows `lockdownd` names, models and iOS versions (iPhones and iPads on Wi-Fi).
- [ ] **Health** shows `Source passive` OK, and **Devices** shows `dhcp`, `arp`, `ndp` and `mld` sightings.
- [ ] **Health** shows `Source mld` OK.
  **Devices** shows `mld` sightings, unless its scan run says `skipped`.
- [ ] **Devices** shows `ssh` banners and host key fingerprints for known SSH servers.
- [ ] **Devices** identifies a known Tuya device as `tuya`, with its protocol version (check whether TCP 6668 probing disturbs any active local Tuya client such as Home Assistant).
- [ ] **Cast** shows each Chromecast or Google Cast device with its current app, title and playback state (and clears the title once playback stops).

## Phase 4

- [ ] On a real LAN device's detail page, click **Scan this device**.
  The collector runs `nmap --privileged` under `NET_RAW` with a read-only root filesystem and marks the request OK.
  It records open ports/services and OS facts under **Facts → `nmap`**.
- [ ] `journalctl CONTAINER_NAME=netrecon-collector-1 | grep 'host probes'` shows `host probes via <bridge gateway> on <interface>`, not `no bridge gateway`.
- [ ] On **This machine**'s detail page, `ssh` facts show the host's SSH banner, HASSH and host key fingerprint, and `netbios` shows a hostname if Samba is running.
  Clicking **Scan this machine** completes an on-demand nmap scan without recording the bridge IP or bridge MAC.
- [ ] On an ActivityWatch desktop, after `python3 /opt/netrecon/current/install/aw_deploy.py ADMIN@DESKTOP --user USER` on netrecon's host and a fresh login, the same command with `--check` passes and the **Health** page's target check is OK.
- [ ] After `ai_usage_setup.py` and an admin target per tool, `ai_usage_setup.py --check` passes, **AI usage samples** show the limits `/usage` shows, and `claude` still works without a new login a day later.
- [ ] `systemctl is-active netrecon-upgrade.path` is active, `/var/opt/netrecon/upgrade/status.json` shows `state: "idle"` with `preflight.ok: true`, and from inside the `web` container `/upgrade/status.json` is readable and read-only while `/upgrade/request` is writable.
- [ ] `touch /var/opt/netrecon/upgrade/request` triggers `netrecon-upgrade.service`, transitions `status.json` from `running` to `ok`, captures `netrecon-upgrade` and `install.py --check` in `/var/opt/netrecon/upgrade/upgrade.log`, and ignores a second `touch` while running.
- [ ] `sudo /opt/netrecon/current/install/install.py --uninstall` stops, disables and removes `netrecon-upgrade.path` and `netrecon-upgrade.service`.
- [ ] Connecting to a port 5555 TV from the **Android** page asks "Allow USB debugging?" once, with the fingerprint the page shows.
  After "Always allow", its device page shows adb connected and `adb` facts, and the host's own adb connection to it still works.
- [ ] With the pairing code on an Android 14+ TV's screen, **Find devices** on the **Android** page lists it, and entering the code pairs and connects.
- [ ] After the port 5555 TV reboots, adb reconnects by itself (write down whether its network debugging survives the reboot).
- [ ] After an Android 14+ TV reboots and wireless debugging is switched back on, adb reconnects without a new pairing code.
- [ ] After creating an API token as the README describes, the `curl` command there lists the online devices, and returns 401 once the token is revoked.
- [ ] After adding a **Published app**, `netrecon-cf apply --ssh HOST` shows it in the plan, its hostname asks for a Cloudflare login and then serves the app, and its **Health** check is OK.
- [ ] After listing a service token on a published app and running `netrecon-cf apply --ssh HOST`, `curl` with the headers from its file under `local/cloudflare/service-tokens/` reaches the app without a login.
- [ ] After giving that token a path and running `netrecon-cf apply --ssh HOST`, the same `curl` reaches that path but gets a Cloudflare login everywhere else.
- [ ] After `netrecon-cf apply --ssh HOST --health-token`, the **Cloudflare** page shows the dump and the same checks as `netrecon-cf check --ssh HOST`, and a second run says the token is active.
- [ ] After `netrecon-cf apply --ssh HOST --deploy` and the install flags it prints, the next master commit's `deploy` job passes and the **Upgrade** page shows that commit, requested by `deploy <client ID>`.
  `curl` to `/api/v1/deploy/` without the token gets Cloudflare's login page, and the **Health** page's **Cloudflare deploy** check is OK.
- [ ] With the **Settings** page's CI deploys mode on **Notify only**, the next master commit's `deploy` job passes with `notified`, and the **Upgrade** page offers that commit without an upgrade.
- [ ] After `netrecon-cf apply --ssh HOST --rest-api`, `curl` with the headers from `local/cloudflare/service-tokens/netrecon-rest-api.env` reads `/api/v1/devices` through the public hostname, a POST with them is refused, and `/api/v1/docs` still opens in the browser.
  The **Health** page's **Cloudflare REST API** check is OK.
- [ ] On a host installed from a checkout before releases (#299), the first upgrade to a later commit (CI deploy or the **Upgrade** page) passes and leaves `/opt/netrecon/current` linking to that commit's release, with `/usr/local/sbin/netrecon-upgrade` and `netrecon-upgrade.service` running from it.
  After deleting the checkout, the next upgrade passes too.
