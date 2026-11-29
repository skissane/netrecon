# Phase 0 spike: Docker on the real host

These are the findings for [issue #7](https://github.com/skissane/netrecon/issues/7), from 2026-11-29.
The host was wired, running Ubuntu 24.04, Docker 29.1.3 and Compose 2.40.3.
Addresses and device names are left out (see `AGENTS.md`).

## Summary

| Check | Result |
|---|---|
| `arp-scan` sees the LAN | Pass |
| IPv6 all-nodes ping fills the neighbour table | Pass |
| mDNS and SSDP multicast reaches the container | Pass |
| Router advertisements and the IPv6 gateway | Observed; the collector's addresses are now fixed |
| Clients behind mesh points show their own MACs | Not tested: the network has no working mesh points |
| Two users share a WAL-mode database | Failed as designed; passes with the fix |
| Web port can't be reached from another machine | Pass |
| Nothing listens on the collector's LAN address | Pass |
| `compose/compose.yaml` comes up | Passes with the fix |

## Network discovery

The probe container ran as `0:10001` with only `NET_RAW`, on a macvlan network and the project's default network.

- `arp-scan --localnet` found hosts across the subnet.
  It didn't find the Docker host itself, as expected with macvlan.
- One ping to `ff02::1` got replies from several hosts, and `ip -6 neigh` then listed their link-local addresses and MACs.
- The same ping sent from the container's global address (`ping -6 -I <address>`) got replies from hosts' global addresses.
  The IPv6 sweep can use this to learn them.
- A python-zeroconf browse found service types and instances.
  Multicast mDNS arrived over both IPv4 and IPv6.
- SSDP announcements arrived by multicast, and an `M-SEARCH` got replies.

## Wireless clients

- For several phones and a laptop, the IP address and MAC in the `arp-scan` results matched the real device.
- Some of those MACs were locally administered, as with a phone's private Wi-Fi address.
- The network had no working mesh points, so these devices were all connected through the router.
  Check clients behind a mesh point if one is added.

## IPv6 addresses and routes

With no IPv6 address or gateway set for the macvlan network:

- Docker reported no IPv6 gateway.
- Docker gave the container the `::1` address of the LAN prefix, with duplicate address detection off (`nodad`).
  Routers often use that address, and a clash would go undetected.
  Nothing else on this network answered on it.
- The container accepted router advertisements (`accept_ra=1`, `autoconf=1`, `use_tempaddr=0`).
  It added one SLAAC address derived from its MAC, beside Docker's static address.
  Its IPv6 default route came from the advertisement, through the router's link-local address.

## MAC addresses and interface names

- With no MAC set, Docker gave the container a new one each time it was recreated.
  The collector would have shown up as a new device after each recreation, with a new link-local and SLAAC address.
- The LAN interface was `eth0` in some runs and `eth1` in others, so finding it by subnet is necessary.

## Shared database

The original scheme relied on umask `007` to keep the database group-writable, and didn't work.

- `migrate`, as `10001:10001`, created the database with mode `0640`.
- The collector, as `0:10001`, then failed with `attempt to write a readonly database`.
- SQLite creates database files with mode `0644`, and a umask only removes permissions.
  The `-wal` and `-shm` files take the database file's mode.
- It failed the same way whichever user created the database.

Creating the empty database file with mode `0660` before SQLite first opens it fixes this.
With that done in a test script, both users wrote concurrently whichever created the file, and all three files stayed `0660`.
The secret key's mode, `0640`, is enough, because the other user only reads it.

## The real Compose stack

Before the fixes, all services started from a hand-written env file and `web` reported healthy, but the collector couldn't write to the database.

With the fixes, from a new data directory:

- The database files were all `0660`, and the collector ran its neighbour-table source with no errors.
- The collector had the MAC and IPv6 address from the env file, plus the SLAAC address, and not `::1`.
  All were the same after the stack was taken down and brought up again.
- Other hosts answered a ping sent from the fixed IPv6 address.

These checks were on the stack as first written, whose network settings for `web` the fixes don't change:

- `web` listened only on the host's loopback address, and a connection from the host to its own LAN address was refused.
- The collector's only listening sockets were Docker's DNS resolver on a loopback address.
- From another machine on the LAN, connections to the web port failed on both the host's address and the collector's.

## Changes made

- The database file is created with mode `0660` (`netrecon.core.database`).
- `compose/compose.yaml` sets the collector's MAC and IPv6 address, from `NETRECON_LAN_MAC` and `NETRECON_LAN_IP6`.
- `PLAN.md` no longer defaults the IP range to the top `/29` of the subnet, which overlapped this router's DHCP pool.
- `PLAN.md` no longer has the installer warn about a `dynamic` IPv6 address, because the host's SLAAC addresses are all marked that way.
- `.dockerignore` excludes `local/`, after an unreadable directory there broke the image build.

A database created before the fix keeps its mode, so it needs `chmod 660` once.

## Also noticed

- A build against an old cached `python:3.14-slim` failed until the base image was pulled again.
