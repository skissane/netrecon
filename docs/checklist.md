# Checklist on the real host

Run this on the host after each phase, and after any change to the installer, `compose/compose.yaml` or a discovery source.
`sudo ./install/install.py --check` does the routine checks: the service and containers, the collector's addresses and log, the web port, the database, and that every source has run and found devices over IPv4 and IPv6.
This list is what it can't check.

Write down anything surprising in `docs/`, without addresses, MACs, hostnames or device names (see `AGENTS.md`).

## Phase 1

- [ ] In a fresh checkout, `sudo ./install/install.py --dry-run` shows the right interface, subnets and gateway.
- [ ] `sudo ./install/install.py` installs it; keep the `netadmin` password it prints.
- [ ] `sudo ./install/install.py --check` passes (it waits up to five minutes for the collector's first scans).
- [ ] Over the SSH tunnel (see the README), log in as `netadmin`, change the password, and see every check pass on the **Health** page.
- [ ] **Devices** lists devices you recognise; give a few a name.
- [ ] From another machine on the LAN, the web port can't be reached on the host's address or the collector's.
- [ ] Reboot the host: `--check` passes again, and the names are still there.
- [ ] Upgrade (`sudo netrecon-upgrade`): `--check` passes again.

## Phase 2

- [ ] **Devices** shows `mdns` hostnames and models (Macs, Chromecasts, printers).
- [ ] **Devices** shows vendors; randomised MACs have none.
- [ ] `journalctl CONTAINER_NAME=netrecon-collector-1 | grep 'mDNS records have no known MAC'` shows few or none.
- [ ] Merge two devices, then split one back.
- [ ] **Events** lists a new device after it joins Wi-Fi; acknowledging it clears the "Now" banner.

Not failures: clients behind a mesh point are untested ([#41](https://github.com/skissane/netrecon/issues/41)), and sleeping phones may be missing until a later phase adds passive discovery.

## Phase 3

- [ ] **Devices** shows `ssdp` friendly names and models (TVs, Chromecasts, routers).
- [ ] **Devices** shows `wsd` computer names, workgroups/domains and models (Windows machines, WSD printers).
- [ ] **Devices** shows `netbios` hostnames and workgroups (Windows, Samba, NAS devices).
- [ ] **Devices** shows `rdns` hostnames from the router's reverse DNS.
- [ ] **Health** shows `Source passive` as OK, and **Devices** shows `dhcp` facts (hostnames, vendor classes, DHCP fingerprints) and sightings from passive ARP, NDP (including DAD), MLD, and mDNS traffic (verifying `PACKET_MR_ALLMULTI` receives multicast on the macvlan interface).
