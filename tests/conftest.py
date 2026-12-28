# NameTag · Created by rhshourav
import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from nametag import auth, create_app, db  # noqa: E402

ADMIN_IP, OTHER_IP, WIFI_IP, HOST_IP = "192.168.18.50", "192.168.18.51", "192.168.22.40", "192.168.18.34"
MAC_CSV = (
    "Name,Mac Address\n"
    "TAZIN,92-B3-8F-A6-9E-D8\n"
    "RAFI,a4:5e:60:11:22:33\n"
    "DUP-OLD,AA-BB-CC-DD-EE-01\n"
    "DUP-NEW,aa:bb:cc:dd:ee:01\n"
    "BADMAC,12-34\n"
    ",AA-BB-CC-DD-EE-02\n"
    "<script>alert(1)</script>,AA-BB-CC-DD-EE-03\n"
)
IP_CSV = "Device No.,PC IP\nUSL-PC003,192.168.18.3\nUSL-PC010,192.168.18.10\nBADIP,192.168.18.300\n"


@pytest.fixture
def app(tmp_path):
    data, state = tmp_path / "geoip", tmp_path / "state"
    data.mkdir()
    state.mkdir()
    (data / "client_names.csv").write_text(MAC_CSV, encoding="utf-8")
    (data / "ip_names.csv").write_text(IP_CSV, encoding="utf-8")
    (data / "wifi_arp_state.json").write_text(json.dumps({"192.168.18.3": "92:b3:8f:a6:9e:d8"}))
    app = create_app(config_path=str(tmp_path / "absent.conf"), overrides=dict(
        data_dir=str(data), state_dir=str(state), secret_key=b"k" * 32, bind_ip=HOST_IP,
        bootstrap_allow=(ADMIN_IP, OTHER_IP), cert_file=str(tmp_path / "no-cert.pem")))
    conn = db.connect(app.extensions["nametag"].cfg.db_path)
    auth.create_user(conn, "alice", "correct horse battery", "admin", must_change=False)
    auth.create_user(conn, "bob", "another long passphrase", "viewer", must_change=False)
    auth.create_user(conn, "newbie", "temporary pass phrase", "admin", must_change=True)
    conn.close()
    return app


class Browser:
    """A tiny HTTPS browser that always connects from a chosen source address."""

    def __init__(self, app, ip=ADMIN_IP):
        self.app, self.ip, self.c = app, ip, app.test_client()

    cookie_header = None

    def _kw(self, kw):
        kw.setdefault("base_url", "https://localhost")
        extra = {"HTTP_COOKIE": self.cookie_header} if self.cookie_header else {}
        kw["environ_base"] = {"REMOTE_ADDR": self.ip, **extra, **kw.get("environ_base", {})}
        return kw

    sid = None

    def _track(self, resp):
        """Remember the session cookie from Set-Cookie (works on every Werkzeug version)."""
        for header in resp.headers.getlist("Set-Cookie"):
            if header.startswith(auth.COOKIE + "="):
                self.sid = header.split(";", 1)[0].split("=", 1)[1]
        return resp

    def get(self, path, **kw):
        return self._track(self.c.get(path, **self._kw(kw)))

    def post(self, path, data=None, origin="https://localhost", **kw):
        headers = dict(kw.pop("headers", {}))
        if origin:
            headers["Origin"] = origin
        return self._track(self.c.post(path, data=data, headers=headers, **self._kw(kw)))

    def with_cookie(self, value):
        """Send a given session cookie as a different browser would."""
        self.c = self.app.test_client(use_cookies=False)     # otherwise the client drops a hand-made Cookie header
        self.cookie_header = f"{auth.COOKIE}={value}"
        return self

    @staticmethod
    def token(resp):
        m = re.search(r'name="_csrf" value="([^"]+)"', resp.get_data(as_text=True))
        return m.group(1) if m else None

    def login(self, user, password):
        token = self.token(self.get("/login"))
        return self.post("/login", {"username": user, "password": password, "_csrf": token})

    def csrf(self, path="/account/password"):
        return self.token(self.get(path))

    def session_cookie(self):
        from types import SimpleNamespace
        return SimpleNamespace(value=self.sid)


@pytest.fixture
def admin(app):
    b = Browser(app)
    assert b.login("alice", "correct horse battery").status_code == 302
    return b


@pytest.fixture
def viewer(app):
    b = Browser(app, OTHER_IP)
    assert b.login("bob", "another long passphrase").status_code == 302
    return b


def dbc(app):
    return db.connect(app.extensions["nametag"].cfg.db_path)


from nametag import service, store  # noqa: E402


def cfg_of(app):
    return app.extensions["nametag"].cfg


def data_bytes(app, name):
    with open(cfg_of(app).data_file(name), "rb") as fh:
        return fh.read()


def form_for(app, mac=None, ip=None, **fields):
    """A Form for editing the row with these keys, as the page would build it."""
    cfg = cfg_of(app)
    m = store.load_csv(cfg.data_file(store.MAC_FILE), "mac", "m")
    i = store.load_csv(cfg.data_file(store.IP_FILE), "ip", "i")
    em = next((e for e in m.live if e.key == mac), None)
    ei = next((e for e in i.live if e.key == ip), None)
    base = dict(person=em.name if em else "", mac=em.key if em else "", pc=ei.name if ei else "", ip=ei.key if ei else "",
                old_mac=mac or "", old_ip=ip or "", vm=m.version, vi=i.version)
    base.update(fields)
    return service.Form(**base)


def run(app, form, who="tester", peer="192.168.18.50", conn=None):
    own = conn is None
    conn = conn or dbc(app)
    try:
        return service.process(cfg_of(app), conn, form, who, peer, app.extensions["nametag"].access.wifi)
    finally:
        if own:
            conn.close()
