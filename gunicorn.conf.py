# NameTag · Created by rhshourav
"""gunicorn terminates TLS itself (no nginx), binds only to the LAN address, and keeps memory small."""
import gunicorn
import gunicorn.http.wsgi as _wsgi

from nametag.config import load_config

_cfg = load_config()
for _mod in (gunicorn, _wsgi):                # do not advertise the server name or version (names differ between releases)
    for _attr in ("SERVER", "SERVER_SOFTWARE"):
        if hasattr(_mod, _attr):
            setattr(_mod, _attr, "NameTag")

bind = f"{_cfg.bind_ip}:{_cfg.port}"
certfile, keyfile = _cfg.cert_file, _cfg.key_file
workers, threads, worker_class = 1, 4, "gthread"
timeout, graceful_timeout, keepalive = 30, 20, 5
max_requests, max_requests_jitter = 1000, 100  # recycle the worker now and then to cap memory growth
limit_request_line, limit_request_fields, limit_request_field_size = 4094, 50, 4094
secure_scheme_headers = {}                    # never believe X-Forwarded-Proto
forwarded_allow_ips = ""                      # nor X-Forwarded-For
accesslog = None                              # the app writes its own audit log; keeps names out of journald
errorlog, loglevel, capture_output = "-", "info", True
