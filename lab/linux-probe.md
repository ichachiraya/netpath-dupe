# linux-probe host setup

The Linux host that runs `pathprobe` against `linux-server` through
the lab topology. See `lab/README.md` for the IP plan.

- Address: `192.168.10.10/24`
- Gateway: `192.168.10.1` (R1 Gi0/0)

## Static IP + default route

**Netplan (Ubuntu 20.04+):** `/etc/netplan/99-pathprobe-lab.yaml`
```yaml
network:
  version: 2
  ethernets:
    eth0:
      addresses: [192.168.10.10/24]
      routes:
        - to: default
          via: 192.168.10.1
```
Apply with `sudo netplan apply`.

**Or with `ip` directly (any distro, non-persistent -- fine for a
lab VM you're about to reboot anyway):**
```sh
sudo ip addr add 192.168.10.10/24 dev eth0
sudo ip link set eth0 up
sudo ip route add default via 192.168.10.1
```

## Verify before probing

```sh
ping -c3 192.168.10.1        # R1 reachable
ping -c3 192.168.20.10       # linux-server reachable end to end
```

If the second ping fails, check OSPF adjacency/routes on the routers
(`lab/README.md` verification section) before assuming pathprobe is
broken.

## Install and run pathprobe

From the repo root:
```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Then, against the lab server on its HTTP listener (see
`linux-server.md`):
```sh
sudo pathprobe 192.168.20.10 --port 80 --flows 4 --probes-per-hop 5
```

With 4 flows and different source ports, expect to see some flows'
hop lists list R2's `10.0.24.1`/`10.0.12.2` addresses and others list
R3's `10.0.34.1`/`10.0.13.2` addresses -- that's the ECMP split, and
the merged JSON `graph` output (`--json`) will show both branches
between R1 and R4 as separate edges.
