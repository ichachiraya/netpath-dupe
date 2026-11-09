"""A simulated network for testing probe/mda.py without root.

Per-flow load balancing like real ECMP: each router picks its next hop
by hashing (flow, router), so a flow always takes the same path and new
flows spread over the next hops. A router listed twice among its next
hops gets twice the share (uneven split). Silent routers never answer;
`loss` drops that share of replies at random (like ICMP rate limiting).
"""

from __future__ import annotations

import hashlib
import random
from typing import Dict, Iterable, List, Optional, Set, Tuple

SOURCE = "src"


class SimNetwork:
    def __init__(
        self,
        links: Dict[str, List[str]],
        dst: str,
        silent: Iterable[str] = (),
        loss: float = 0.0,
        seed: int = 0,
    ) -> None:
        """links: router -> its next hops; the source is "src". dst must
        be reachable from every path."""
        self.links, self.dst = links, dst
        self.silent: Set[str] = set(silent)
        self.loss = loss
        self.salt = seed
        self.rng = random.Random(seed)
        self.probes = 0

    def next_hop(self, flow: int, node: str) -> str:
        options = self.links[node]
        # A real hash: routers' choices must be independent (CRC32 is
        # linear, so two routers' picks for one flow came out correlated).
        h = int.from_bytes(hashlib.blake2b(f"{self.salt}:{flow}:{node}".encode(), digest_size=8).digest(), "big")
        return options[h % len(options)]

    def path(self, flow: int) -> List[str]:
        """Routers a flow passes, TTL 1 first, ending at dst."""
        out, node = [], SOURCE
        while node != self.dst:
            node = self.next_hop(flow, node)
            out.append(node)
            if len(out) > 64:
                raise ValueError("loop in simulated topology")
        return out

    def reply(self, flow: int, ttl: int) -> Optional[str]:
        p = self.path(flow)
        ip = p[ttl - 1] if ttl <= len(p) else self.dst
        if ip in self.silent:
            return None
        if self.loss and self.rng.random() < self.loss:
            return None
        return ip

    def __call__(self, batch: List[Tuple[int, int]]) -> Dict[Tuple[int, int], Optional[str]]:
        self.probes += len(batch)
        return {(f, t): self.reply(f, t) for f, t in batch}

    def true_edges(self) -> Set[Tuple[int, str, str]]:
        """Every (ttl, a, b) link some flow can take (a at ttl, b at
        ttl + 1), found by walking all choices. Silent routers included."""
        edges: Set[Tuple[int, str, str]] = set()

        def walk(node: str, ttl: int) -> None:
            if node == self.dst:
                return
            for nxt in set(self.links[node]):
                if node != SOURCE:
                    edges.add((ttl, node, nxt))
                walk(nxt, ttl + 1)

        walk(SOURCE, 0)
        return edges

    def true_vertices(self) -> Dict[int, Set[str]]:
        out: Dict[int, Set[str]] = {}
        for t, a, b in self.true_edges():
            out.setdefault(t, set()).add(a)
            out.setdefault(t + 1, set()).add(b)
        for nxt in set(self.links[SOURCE]):
            out.setdefault(1, set()).add(nxt)
        return out
