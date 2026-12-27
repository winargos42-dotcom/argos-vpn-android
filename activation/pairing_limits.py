"""Process-local sliding windows for the two Android pairing routes."""
from collections import Counter, deque
from ipaddress import ip_address
import threading
import time


def _address(value):
    # Scoped IPv6 identifiers and lists are not valid client headers.
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        raise ValueError("invalid address")
    addr = ip_address(value)
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _source(handler, trust_cloudflare, proxies):
    addr = _address(handler.client_address[0])
    if (trust_cloudflare and addr.is_loopback) or addr in proxies:
        values = handler.headers.get_all("CF-Connecting-IP", [])
        if len(values) > 1:
            raise ValueError("ambiguous address")
        if values:
            addr = _address(values[0].strip(" \t"))
    if addr.is_loopback:
        return "local"
    # Group IPv6 privacy addresses from a single /64.
    return (6, int(addr) >> 64) if addr.version == 6 else (4, int(addr))


class _Window:
    def __init__(self, seconds, per_source, total):
        self.seconds, self.per_source, self.total = seconds, per_source, total
        self.events = deque()
        self.counts = Counter()

    def admit(self, source, now):
        while self.events and self.events[0][0] <= now - self.seconds:
            _, old = self.events.popleft()
            self.counts[old] -= 1
            if not self.counts[old]:
                del self.counts[old]
        # Only admitted requests allocate entries. Both structures stay
        # bounded by the aggregate limit even with many different sources.
        if len(self.events) >= self.total or self.counts[source] >= self.per_source:
            return False
        self.events.append((now, source))
        self.counts[source] += 1
        return True


class PairingLimits:
    """Share one instance across request threads.

    Enable trust_cloudflare only behind a trusted loopback tunnel. For a
    separate tunnel specify its exact peer IPs in cloudflare_peers. Only
    CF-Connecting-IP from those peers is accepted.
    """
    def __init__(self, trust_cloudflare=False, *, cloudflare_peers=(), clock=time.monotonic):
        self._trust = trust_cloudflare
        self._peers = frozenset(_address(x) for x in cloudflare_peers)
        self._clock = clock
        self._lock = threading.Lock()
        self._windows = {
            "/api/android/start": _Window(300, 8, 230),
            "/api/android/exchange": _Window(60, 180, 3600),
        }

    def allow(self, handler):
        window = self._windows.get(handler.path)
        if window is None:
            return True
        try:
            source = _source(handler, self._trust, self._peers)
        except ValueError:
            return False
        with self._lock:
            return window.admit(source, self._clock())
