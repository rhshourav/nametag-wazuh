# NameTag · Created by rhshourav
"""Who may reach the app at all. Checked before routing, so refused PCs never see a login page.
The real socket peer is used; X-Forwarded-For is never trusted."""
from __future__ import annotations

import ipaddress
import json
import threading
import time

from . import db, netutil


class AccessControl:
    TTL = 5.0

    def __init__(self, cfg):
        self.cfg = cfg
        self.wifi = [ipaddress.ip_network(r) for r in cfg.wifi_ranges]
        # The host itself is always allowed, so installer self-tests and SSH tunnels work.
        self.local = {ipaddress.ip_address(cfg.bind_ip), ipaddress.ip_address("127.0.0.1")}
        self._cache = None
        self._expires = 0.0
        self._lock = threading.Lock()

    def bootstrap(self):
        nets, _ = netutil.parse_allowlist(self.cfg.bootstrap_allow, self.wifi)
        return nets

    def allowlist(self):
        """Networks saved in Settings. Falls back to the installer's list if Settings is empty."""
        now = time.monotonic()
        with self._lock:
            if self._cache is not None and now < self._expires:
                return self._cache
            try:
                conn = db.connect(self.cfg.db_path)
                try:
                    raw = db.get_setting(conn, "allowlist")
                finally:
                    conn.close()
                items = json.loads(raw) if raw else []
                nets, _ = netutil.parse_allowlist(items, self.wifi)
            except Exception:
                nets = self._cache if self._cache is not None else []
            self._cache = nets or self.bootstrap()
            self._expires = now + self.TTL
            return self._cache

    def invalidate(self):
        with self._lock:
            self._cache, self._expires = None, 0.0

    def permitted(self, peer: str) -> bool:
        try:
            ip = netutil.parse_peer(peer)
        except ValueError:
            return False
        if any(ip in w for w in self.wifi):
            return False                        # hard rule, wins over everything else
        if ip in self.local:
            return True
        return any(ip in n for n in self.allowlist())
