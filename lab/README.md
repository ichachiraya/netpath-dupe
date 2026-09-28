# pathprobe lab topology

A small OSPF ECMP lab to exercise multipath probing and the
ICMP-rate-limit heuristic end to end. Built for Cisco IOSv (GNS3 /
EVE-NG / CML) plus two Linux end hosts.

## Topology

```
                              +--------+
                          +-->|   R2   |--+
                          |   +--------+  |
                          |  10.0.12.0/30 |  10.0.24.0/30
                          |               |
  +-------------+     +------+       +------+     +-------------+
  | linux-probe |-----|  R1  |       |  R4  |-----| linux-server|
  +-------------+     +------+       +------+     +-------------+
   192.168.10.10        |               |          192.168.20.10
   192.168.10.0/24       |  10.0.13.0/30 |  10.0.34.0/30      192.168.20.0/24
                          |               |
                          |   +--------+  |
                          +-->|   R3   |--+
                              +--------+
```

Plain-text version of the same thing, read left to right:

```
linux-probe (192.168.10.10)
      |
     R1 (192.168.10.1 / 10.0.12.1 / 10.0.13.1)
      | \
     R2   R3          <-- equal-cost paths, OSPF picks both
      | /
     R4 (10.0.24.2 / 10.0.34.2 / 192.168.20.1)
      |
linux-server (192.168.20.10)
```

R1 and R4 each have two equal-cost OSPF paths to the other side
(R1->R2->R4 and R1->R3->R4), so a multi-flow `pathprobe` run with
different source ports should show some flows going via R2 and others
via R3 in the merged `PathGraph`.

## IP plan

| Segment                    | Network         | Notes                          |
|-----------------------------|-----------------|---------------------------------|
| Probe LAN                  | 192.168.10.0/24 | linux-probe .10, R1 Gi0/0 .1   |
| R1 <-> R2                  | 10.0.12.0/30    | R1 .1, R2 .2                    |
| R1 <-> R3                  | 10.0.13.0/30    | R1 .1, R3 .2                    |
| R2 <-> R4                  | 10.0.24.0/30    | R2 .1, R4 .2                    |
| R3 <-> R4                  | 10.0.34.0/30    | R3 .1, R4 .2                    |
| Server LAN                 | 192.168.20.0/24 | R4 Gi0/2 .1, linux-server .10  |

| Router | Loopback0 (router-id) |
|--------|------------------------|
| R1     | 10.255.0.1/32          |
| R2     | 10.255.0.2/32          |
| R3     | 10.255.0.3/32          |
| R4     | 10.255.0.4/32          |

All links run OSPF area 0. All inter-router links are the same
interface type/speed (GigabitEthernet, IOSv default), so their OSPF
cost is equal automatically under the default reference bandwidth --
no manual `ip ospf cost` tuning needed for the R1->R2->R4 /
R1->R3->R4 paths to tie.

## ECMP hashing on source port -- important

By default, Cisco CEF load-sharing on many IOS versions hashes only on
source/destination **IP**, not on L4 ports. If that's the case, every
one of pathprobe's flows (same src/dst IP, different sport) would hash
to the *same* CEF path and you'd never see the second branch. R1.cfg
and R4.cfg (the two ECMP routers) both include:

```
ip cef load-sharing algorithm include-ports source destination
```

which makes the hash include L4 ports, so pathprobe's different
source ports actually land on different paths. Without this line the
lab will still function, but `--flows` won't demonstrate ECMP -- it'll
just repeat the same single path several times.

## ICMP rate limiting -- how to see it, how to relax it

Every router throttles how often it will generate ICMP time-exceeded
/ unreachable messages for itself (`ip icmp rate-limit unreachable
<ms>`), independent of whether it forwards the underlying traffic
fine. That's exactly the pattern `probe/stats.py`'s
`flag_rate_limited_hops()` is looking for: partial loss at one hop
that heals downstream.

- Default on modern IOS is usually a 500ms bucket (~2 ICMP errors/sec)
  per router.
- To make the lab *reliably reproduce* the rate-limit signature,
  tighten it so it kicks in with pathprobe's default probe rate, e.g.
  on R2 or R3:
  ```
  ip icmp rate-limit unreachable 1000
  ```
  (1000ms interval = 1 ICMP error/sec) and run `pathprobe` with
  several probes-per-hop in a burst.
- To relax it (stop it interfering while you're debugging something
  else), shorten the interval so more errors are allowed through:
  ```
  ip icmp rate-limit unreachable 10
  ```
  (10ms interval = up to 100 ICMP errors/sec, effectively unthrottled
  for a diagnostic tool's traffic volume).

All four router configs include this line (commented, with the
tightened lab value) on R2/R3 -- the two hops most likely to be
mid-path when you run a multi-probe burst through them.

## Verification commands

Run these on the routers after bringing the lab up, before trusting
any `pathprobe` output against it.

**OSPF adjacency (expect FULL to each direct neighbor):**
```
R1# show ip ospf neighbor
R2# show ip ospf neighbor
R3# show ip ospf neighbor
R4# show ip ospf neighbor
```

**Routing table (R1 should show two equal-cost next hops -- .2 via R2
and .2 via R3 -- for 192.168.20.0/24; R4 the mirror for
192.168.10.0/24):**
```
R1# show ip route 192.168.20.0
R4# show ip route 192.168.10.0
```

**CEF per-flow path selection (confirms which physical path a given
src/dst pair -- and with include-ports, a given port pair -- actually
takes):**
```
R1# show ip cef exact-route 192.168.10.10 192.168.20.10
R4# show ip cef exact-route 192.168.10.10 192.168.20.10
```
Run this for a few different simulated sport/dport combinations (IOS
`exact-route` takes an optional protocol/port form on most versions:
`show ip cef exact-route 192.168.10.10 192.168.20.10 tcp 44123 443`)
to confirm different ports actually land on different next hops.

## Bring-up order

1. Load `R1.cfg` .. `R4.cfg` onto four IOSv nodes, wire per the
   topology diagram above.
2. Configure the two Linux end hosts -- see `linux-probe.md` and
   `linux-server.md`.
3. Confirm OSPF is full and routes are installed (commands above)
   before running `pathprobe` against the lab.
