"""STUB -- Phase 2.

Planned scope: persist TraceResult history locally (likely SQLite) so
scheduler.py runs can be queried later instead of only ever printed
once and discarded.

Not implemented yet. Do not import this module expecting it to work.
"""

from __future__ import annotations


def save_trace_result(*args, **kwargs):
    raise NotImplementedError("storage.py is a Phase 2 stub")


def load_trace_results(*args, **kwargs):
    raise NotImplementedError("storage.py is a Phase 2 stub")
