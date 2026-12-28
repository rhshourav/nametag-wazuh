# NameTag · Created by rhshourav
"""Configuration: one INI file with safe defaults. Secrets live in separate files, never here."""
from __future__ import annotations

import configparser
import os
from dataclasses import dataclass, fields

DEFAULT_PATH = "/etc/nametag/nametag.conf"


def _split(value: str) -> tuple:
    return tuple(p.strip() for p in value.replace("\n", ",").split(",") if p.strip())


@dataclass
class Config:
    data_dir: str = "/mnt/security-ssd/geoip"
    state_dir: str = "/var/lib/nametag"
    secret_key_file: str = "/etc/nametag/secret_key"
    cert_file: str = "/etc/nametag/tls/cert.pem"
    key_file: str = "/etc/nametag/tls/key.pem"
    bind_ip: str = "192.168.18.34"
    port: int = 8443
    wifi_ranges: tuple = ("192.168.22.0/23",)   # always refused, cannot be edited in the web UI
    bootstrap_allow: tuple = ()                 # used only while the Settings allowlist is empty
    idle_minutes: int = 15
    absolute_hours: int = 8
    secret_key: bytes = b""

    @property
    def db_path(self) -> str:
        return os.path.join(self.state_dir, "nametag.sqlite3")

    def data_file(self, name: str) -> str:
        return os.path.join(self.data_dir, name)


_MAP = {
    ("paths", "data_dir"): ("data_dir", str),
    ("paths", "state_dir"): ("state_dir", str),
    ("paths", "secret_key_file"): ("secret_key_file", str),
    ("paths", "cert_file"): ("cert_file", str),
    ("paths", "key_file"): ("key_file", str),
    ("server", "bind_ip"): ("bind_ip", str),
    ("server", "port"): ("port", int),
    ("network", "wifi_ranges"): ("wifi_ranges", _split),
    ("network", "bootstrap_allow"): ("bootstrap_allow", _split),
    ("sessions", "idle_minutes"): ("idle_minutes", int),
    ("sessions", "absolute_hours"): ("absolute_hours", int),
}


def load_config(path: str | None = None, overrides: dict | None = None) -> Config:
    cfg = Config()
    path = path or os.environ.get("NAMETAG_CONFIG", DEFAULT_PATH)
    parser = configparser.ConfigParser(interpolation=None)
    if os.path.exists(path):
        parser.read(path, encoding="utf-8")
    for (section, option), (attr, conv) in _MAP.items():
        if parser.has_option(section, option):
            setattr(cfg, attr, conv(parser.get(section, option).strip()))
    for key, value in (overrides or {}).items():
        if key not in {f.name for f in fields(Config)}:
            raise KeyError(f"unknown config override: {key}")
        setattr(cfg, key, value)
    if not cfg.secret_key:
        try:
            with open(cfg.secret_key_file, "rb") as fh:
                cfg.secret_key = fh.read().strip()
        except OSError as exc:
            raise RuntimeError(
                f"Cannot read the secret key at {cfg.secret_key_file} ({exc.strerror}). "
                "Re-run the installer or check the file's group permissions."
            ) from exc
    if len(cfg.secret_key) < 32:
        raise RuntimeError("The secret key is too short (need at least 32 bytes).")
    return cfg
