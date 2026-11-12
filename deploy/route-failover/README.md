# route-failover

Keeps the probe VM on the internet: the default route stays on the
primary link (ens33) while it reaches the internet, and moves to the
backup (ens38, the phone hotspot) when it doesn't. It switches after 3
failed checks in a row (about a minute) and back after 3 good ones.

Not part of pathprobe and not installed by `deploy/install.sh`: it
changes the host's routing for everything on the VM.

## Why

The kernel only drops a route when its link goes down (cable, carrier).
A link that is up but has no internet (e.g. its gateway stops answering)
keeps its default route, so everything, pathprobe included, keeps
failing. systemd-networkd doesn't check connectivity.

## How

Every 20 s it pings 1.1.1.1 / 8.8.8.8 and tries a TLS connect on 443
**through each interface** (`ping -I`, `curl --interface`). Only the
primary's default route changes, by metric: 50 (used, ahead of the
hotspot's DHCP route at 200) or 300 (behind it). Routes are never
deleted without a replacement, and the hotspot's DHCP route is never
touched, so both links can always be checked.

pathprobe needs no restart: it re-reads the routes before every run.
Runs record their source IP, so the UI shows which network a run used
(the "From" filter).

## Install

    sudo install -m 755 deploy/route-failover/route-failover.sh /usr/local/sbin/route-failover
    sudo install -m 644 deploy/route-failover/route-failover.default /etc/default/route-failover
    sudo install -m 644 deploy/route-failover/route-failover.service deploy/route-failover/route-failover.timer /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable --now route-failover.timer

Watch it: `journalctl -u route-failover -f` (one line on every switch),
`ip route` (ens33's metric: 50 = in use, 300 = hotspot in use),
`cat /run/route-failover/state` (active link, failed / good checks).

Try without changing anything: `sudo DRY_RUN=1 STATE=/tmp/rf.state /usr/local/sbin/route-failover`.

## Remove

    sudo systemctl disable --now route-failover.timer
    sudo rm /etc/systemd/system/route-failover.{service,timer} /usr/local/sbin/route-failover /etc/default/route-failover
    sudo systemctl daemon-reload
    sudo netplan apply   # puts ens33's default route back to netplan's own

A reboot or `netplan apply` also resets ens33's route; the timer then
sets it again within 20 s.
