"""In-memory TTL-bounded secret redactor blocking plaintext, Base64, and URL-encoded leaks."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import threading
import time
from typing import Callable
import urllib.parse

REDACTED_PLACEHOLDER = "[REDACTED:AEGIS_SECRET]"


@dataclass
class _TrackedSecret:
    tenant_id: str | None
    expires_at: float
    variants: tuple[str, ...]


def _build_secret_variants(secret_value: str) -> tuple[str, ...]:
    if not secret_value:
        return ()
    raw_bytes = secret_value.encode("utf-8")
    b64_std = base64.b64encode(raw_bytes).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
    q_quote = urllib.parse.quote(secret_value, safe="")
    q_plus = urllib.parse.quote_plus(secret_value)

    candidates = {
        secret_value,
        b64_std,
        b64_std.rstrip("="),
        b64_url,
        b64_url.rstrip("="),
        q_quote,
        q_plus,
    }
    # Sort longest-first so longer encodings are redacted before shorter substrings
    return tuple(sorted((c for c in candidates if c), key=len, reverse=True))


class SecretRedactor:
    """Thread-safe RAM secret redactor with automatic `monotonic()` TTL eviction."""

    def __init__(
        self,
        *,
        default_ttl_sec: float = 300.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.default_ttl_sec = float(default_ttl_sec)
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.RLock()
        self._by_trace: dict[str, list[_TrackedSecret]] = {}

    def evict_expired(self) -> int:
        """Purge expired secret entries across all traces to prevent RAM retention leaks."""
        now = self._clock()
        removed = 0
        with self._lock:
            empty_traces: list[str] = []
            for trace_id, entries in self._by_trace.items():
                alive = [e for e in entries if e.expires_at > now]
                removed += len(entries) - len(alive)
                if alive:
                    self._by_trace[trace_id] = alive
                else:
                    empty_traces.append(trace_id)
            for tid in empty_traces:
                self._by_trace.pop(tid, None)
        return removed

    def register(
        self,
        trace_id: str,
        secret_value: str,
        *,
        tenant_id: str | None = None,
        ttl_sec: float | None = None,
    ) -> None:
        """Track secret plaintext and encoded variants for `trace_id` until monotonic TTL."""
        self.evict_expired()
        variants = _build_secret_variants(secret_value)
        if not variants:
            return
        ttl = self.default_ttl_sec if ttl_sec is None else float(ttl_sec)
        exp = self._clock() + max(0.01, ttl)
        with self._lock:
            self._by_trace.setdefault(trace_id, []).append(
                _TrackedSecret(tenant_id=tenant_id, expires_at=exp, variants=variants)
            )

    def scrub(self, trace_id: str, text: str) -> tuple[str, int]:
        """Replace plaintext, standard/urlsafe Base64, and URL-encoded leaks with placeholder."""
        self.evict_expired()
        if not text:
            return text, 0
        with self._lock:
            entries = list(self._by_trace.get(trace_id, []))
        if not entries:
            return text, 0

        variants: list[str] = []
        seen: set[str] = set()
        for entry in entries:
            for v in entry.variants:
                if v not in seen:
                    seen.add(v)
                    variants.append(v)
        variants.sort(key=len, reverse=True)

        cleaned = text
        redactions = 0
        for variant in variants:
            if variant in cleaned:
                count = cleaned.count(variant)
                cleaned = cleaned.replace(variant, REDACTED_PLACEHOLDER)
                redactions += count
        return cleaned, redactions

    def clear_trace(self, trace_id: str) -> int:
        """Immediately erase all tracked secret variants for `trace_id`."""
        with self._lock:
            return len(self._by_trace.pop(trace_id, []))

    def clear_tenant(self, tenant_id: str) -> int:
        """Immediately erase all tracked secret variants associated with `tenant_id`."""
        self.evict_expired()
        removed = 0
        with self._lock:
            empty_traces: list[str] = []
            for trace_id, entries in self._by_trace.items():
                kept = [e for e in entries if e.tenant_id != tenant_id]
                removed += len(entries) - len(kept)
                if kept:
                    self._by_trace[trace_id] = kept
                else:
                    empty_traces.append(trace_id)
            for tid in empty_traces:
                self._by_trace.pop(tid, None)
        return removed

    def tracked_count(self, trace_id: str | None = None) -> int:
        """Return count of active non-expired secret entries (after eviction)."""
        self.evict_expired()
        with self._lock:
            if trace_id is not None:
                return len(self._by_trace.get(trace_id, []))
            return sum(len(v) for v in self._by_trace.values())
