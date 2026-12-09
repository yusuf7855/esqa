"""Graph algorithms used by the architecture and stack analyzers."""

from __future__ import annotations

from collections import defaultdict
from typing import Hashable, Iterable


def tarjan_scc(nodes: Iterable[Hashable], edges: dict[Hashable, Iterable[Hashable]]) -> list[list[Hashable]]:
    """Strongly connected components (iterative Tarjan). Returns SCCs in reverse topological order."""
    index_of: dict = {}
    low: dict = {}
    on_stack: set = set()
    stack: list = []
    result: list[list] = []
    counter = 0
    all_nodes = list(dict.fromkeys(list(nodes) + [n for n in edges]))
    for root in all_nodes:
        if root in index_of:
            continue
        work = [(root, iter(edges.get(root, ())))]
        index_of[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, it = work[-1]
            advanced = False
            for nxt in it:
                if nxt not in index_of:
                    index_of[nxt] = low[nxt] = counter
                    counter += 1
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(edges.get(nxt, ()))))
                    advanced = True
                    break
                if nxt in on_stack:
                    low[node] = min(low[node], index_of[nxt])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index_of[node]:
                comp = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp.append(w)
                    if w == node:
                        break
                result.append(comp)
    return result


def cycles(nodes: Iterable[Hashable], edges: dict[Hashable, Iterable[Hashable]]) -> list[list[Hashable]]:
    """Non trivial SCCs (size > 1 or self loop)."""
    out = []
    for comp in tarjan_scc(nodes, edges):
        if len(comp) > 1 or comp[0] in set(edges.get(comp[0], ())):
            out.append(comp)
    return out


def find_cycle_path(comp: list[Hashable], edges: dict[Hashable, Iterable[Hashable]]) -> list[Hashable]:
    """A concrete cycle (node sequence, first == last) inside a strongly connected component."""
    members = set(comp)
    start = sorted(comp, key=str)[0]
    prev: dict = {start: None}
    queue = [start]
    while queue:
        n = queue.pop(0)
        for m in sorted(edges.get(n, ()), key=str):  # sorted: the reported cycle must not depend on set order
            if m == start:
                path = [n]
                while prev[path[-1]] is not None:
                    path.append(prev[path[-1]])
                path.reverse()
                return path + [start]
            if m in members and m not in prev:
                prev[m] = n
                queue.append(m)
    return [start, start]


def reachable(start: Hashable, edges: dict[Hashable, Iterable[Hashable]]) -> set:
    seen = {start}
    stack = [start]
    while stack:
        n = stack.pop()
        for m in edges.get(n, ()):
            if m not in seen:
                seen.add(m)
                stack.append(m)
    return seen


def adjacency(pairs: Iterable[tuple[Hashable, Hashable]]) -> dict[Hashable, list[Hashable]]:
    adj: dict = defaultdict(list)
    for a, b in pairs:
        if b not in adj[a]:
            adj[a].append(b)
    return dict(adj)
