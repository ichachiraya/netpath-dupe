# deploy/

Runs `pathprobe-scheduler` as a hardened systemd service on a Linux
probe host.

| File | Installed to |
| --- | --- |
| `install.sh` | (run from the checkout) |
| `pathprobe-scheduler.service` | `/etc/systemd/system/pathprobe-scheduler.service` |
| `pathprobe-discovery.service` | `/etc/systemd/system/pathprobe-discovery.service` (full discovery worker, optional) |
| `pathprobe.env.example` | `/etc/pathprobe/pathprobe.env` (only if missing) and `/etc/pathprobe/pathprobe.env.example` |

## Requirements

- Linux with systemd, Python >= 3.10 with `venv` (Debian/Ubuntu:
  `apt install python3-venv`).
- libpcap (Debian/Ubuntu: `libpcap0.8`): Scapy uses it to compile the
  sniffer's BPF filter.
- `rsync` is used to copy the repo if present (falls back to `tar`,
  which doesn't remove files deleted from the repo).

## Source IP

Give the probe a dedicated IP address, not a NAT address it shares
with users or servers. A target or a provider on the path may rate
limit or block traffic that looks like repeated SYNs; with a dedicated
IP only the probe is affected, never real users. If you can, set
reverse DNS for that IP to a name that says it's a monitoring probe
and points to a contact. See `docs/multipath-design.md`.

## Install / upgrade

```sh
sudo deploy/install.sh
```

It creates the `pathprobe` system user and group (no login shell),
copies the repo to `/opt/pathprobe` (owned by root), builds
`/opt/pathprobe/.venv` and installs pathprobe into it, installs the
unit and the env file, and runs `systemctl daemon-reload`. It is
idempotent and never overwrites an existing
`/etc/pathprobe/pathprobe.env`. It does **not** enable or start the
service:

```sh
sudoedit /etc/pathprobe/pathprobe.env
sudo systemctl enable --now pathprobe-scheduler
```

To upgrade: pull, re-run `sudo deploy/install.sh`, then
`sudo systemctl restart pathprobe-scheduler`.

Targets live in the database. `PATHPROBE_TARGETS` only fills an empty
targets table on the scheduler's first start; after that, manage
targets in the web UI (`pathprobe-server.service`, settings
`PATHPROBE_SERVER_*`; there is no login, so bind it to a trusted
address only):

```sh
sudo systemctl enable --now pathprobe-server
```

- install.sh copies the **working tree**, not a commit. It prints the
  commit it's installing from and a warning listing any uncommitted
  or untracked files, because those get installed too.
- pathprobe is always force-reinstalled (`pip install
  --force-reinstall --no-deps`), even if the version number didn't
  change. Dependencies are only upgraded, not force-reinstalled.
- To check what's installed:
  `cmp probe/tracer.py /opt/pathprobe/.venv/lib/python3*/site-packages/probe/tracer.py`. New settings in a later
example file are not merged into your env file; compare with
`/etc/pathprobe/pathprobe.env.example`.

## Status and logs

```sh
systemctl status pathprobe-scheduler
journalctl -u pathprobe-scheduler -f        # one line per run
journalctl -u pathprobe-scheduler -b -p warning
```

Results land in `/var/lib/pathprobe/pathprobe.db` (the default
`PATHPROBE_DB_URL`). To read them as an admin:

```sh
sudo sqlite3 /var/lib/pathprobe/pathprobe.db 'select id, started_at, dst, port, reached from runs order by id desc limit 10'
```

(Schema: `probe/storage/schema.py`.)

## Design: non-root + CAP_NET_RAW

Raw sockets (to send crafted SYNs and sniff ICMP/TCP replies) are the
only privileged thing pathprobe does, so the service runs as the
unprivileged `pathprobe` user with exactly one capability:

- `AmbientCapabilities=CAP_NET_RAW` grants it;
  `CapabilityBoundingSet=CAP_NET_RAW` and `NoNewPrivileges=yes` make
  sure nothing else can ever be gained.
- At startup the scheduler opens and closes an `AF_INET`/`SOCK_RAW` and
  an `AF_PACKET` socket instead of checking for uid 0, so it works with
  just the capability and fails fast with a clear message without it.
- The sniffer does not use promiscuous mode (replies are addressed to
  us), which would otherwise need `CAP_NET_ADMIN`.
- `ProtectSystem=strict`: the whole filesystem is read-only except
  `/var/lib/pathprobe` (`StateDirectory`), which also serves as the
  user's home. `ProtectHome`, `PrivateTmp`, `ProtectKernelTunables`
  and `ProtectControlGroups` hide the rest.
- `RestrictAddressFamilies=AF_INET AF_PACKET AF_UNIX AF_NETLINK`: IPv4
  probing, packet sniffing, local sockets (journal, resolver) and
  netlink (interface/route lookups). No IPv6 sockets; pathprobe is
  IPv4-only.
- The env file is `640 root:pathprobe` in a `750` directory, so the DB
  URL (which may contain a password) is readable only by root and the
  service.

A PostgreSQL `PATHPROBE_DB_URL` works too (install a driver into the
venv, e.g. `sudo /opt/pathprobe/.venv/bin/pip install psycopg2-binary`).

## Full discovery worker

`pathprobe-discovery` runs full discoveries (MDA-Lite): the "Discover"
button in the UI, targets added in Full discovery mode (right away),
and every Full-mode target once a day. One at a time, as user
`pathprobe` with CAP_NET_RAW only (same hardening as the scheduler),
from source ports 20000-32767; while it probes an IP the scheduler
leaves that IP alone. Without it, requests stay "queued" and the
Targets page says so.

    sudo systemctl enable --now pathprobe-discovery
    journalctl -u pathprobe-discovery -f

Optional flags in `PATHPROBE_DISCOVERY_ARGS` (`--budget`, `--max-probes`,
`--max-probes-per-hop`, `--every`). `PATHPROBE_PINNED_PORTS=1` makes the
scheduler reuse each Full-mode target's port map; leave it off until
pinned ports passed the hotspot test (docs/multipath-design.md).

## Networks (ISP) in the UI

The path view folds consecutive hops of one network (ASN) into one node.
It needs an IP-to-network table: `pathprobe-asn-update.timer` downloads
iptoasn.com's public `ip2asn-v4.tsv.gz` weekly (`deploy/update-asn.sh`,
as user `pathprobe`) to `/var/lib/pathprobe/ip2asn-v4.tsv.gz`, where
`pathprobe-server` reads it (`--asn-file` / `PATHPROBE_ASN_FILE` to move
it) and reloads it when it changes. No hop IP is sent anywhere.

    sudo systemctl enable --now pathprobe-asn-update.timer
    sudo systemctl start pathprobe-asn-update      # first download now
    journalctl -u pathprobe-asn-update

Without the file only private and carrier NAT addresses are grouped.

## Uninstall

```sh
sudo systemctl disable --now pathprobe-scheduler
sudo rm /etc/systemd/system/pathprobe-scheduler.service
sudo systemctl daemon-reload
sudo rm -rf /opt/pathprobe
sudo rm -rf /etc/pathprobe          # your settings
sudo rm -rf /var/lib/pathprobe      # stored results -- back up first
sudo userdel pathprobe              # also removes the group if it's the user's only one
sudo groupdel pathprobe 2>/dev/null || true
```

## Route failover (optional, separate)

`deploy/route-failover/` keeps the probe VM on the internet by moving
the default route from ens33 to the phone hotspot (ens38) when ens33
has no internet, and back. Not installed by `install.sh`; see its README.
