# linux-server host setup

The Linux host that `pathprobe` probes as the destination. See
`lab/README.md` for the IP plan.

- Address: `192.168.20.10/24`
- Gateway: `192.168.20.1` (R4 Gi0/2)

## Static IP + default route

**Netplan (Ubuntu 20.04+):** `/etc/netplan/99-pathprobe-lab.yaml`
```yaml
network:
  version: 2
  ethernets:
    eth0:
      addresses: [192.168.20.10/24]
      routes:
        - to: default
          via: 192.168.20.1
```
Apply with `sudo netplan apply`.

**Or with `ip` directly:**
```sh
sudo ip addr add 192.168.20.10/24 dev eth0
sudo ip link set eth0 up
sudo ip route add default via 192.168.20.1
```

## Listener on port 80

pathprobe only needs a completed TCP handshake (SYN -> SYN-ACK) to
classify the destination as "reached, port open" -- it never sends
real HTTP traffic. Either of these works.

**nginx (closest to a real target):**
```sh
sudo apt install -y nginx
sudo systemctl enable --now nginx
```

**Minimal Python listener (no nginx dependency):**
```sh
sudo python3 -m http.server 80
```
(needs sudo because port 80 is privileged; `-c 'import http.server...'`
loops and serves indefinitely -- Ctrl-C to stop)

## Listener on port 443

No real TLS is needed either, for the same reason -- pathprobe stops
at the SYN-ACK. A bare listening socket is enough:

```sh
sudo python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', 443))
s.listen(5)
print('listening on 443')
while True:
    conn, addr = s.accept()
    conn.close()
"
```

Or, if you'd rather have a real TLS endpoint to test other tools
against too, `nginx` with a self-signed cert on 443 works just as
well -- pathprobe doesn't care either way.

## Leave port closed, on purpose, to test the RST path

To exercise pathprobe's "destination reached, port closed" case
(direct RST instead of SYN-ACK), just probe a port nothing is
listening on, e.g. `sudo pathprobe 192.168.20.10 --port 8443` with no
listener there -- the kernel will RST it for you, no extra setup
needed.
