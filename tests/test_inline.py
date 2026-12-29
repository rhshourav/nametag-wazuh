# NameTag · Created by rhshourav
"""The theme and scripts travel inside every page, protected by a per-request nonce."""
import re

import pytest

from conftest import Browser

PAGES = ["/login"]
AUTH_PAGES = ["/names", "/settings", "/account/password", "/names/new", "/names/edit?m=A4-5E-60-11-22-33", "/does-not-exist"]


def nonce_of(resp):
    return re.search(r"script-src 'nonce-([^']+)'", resp.headers["Content-Security-Policy"]).group(1)


def check(resp):
    html = resp.get_data(as_text=True)
    nonce = nonce_of(resp)
    tags = re.findall(r"<(?:script|style)\b[^>]*>", html)
    assert tags, "the page should carry its own theme and scripts"
    assert all(f'nonce="{nonce}"' in t for t in tags), tags          # no inline code without this request's nonce
    assert not re.search(r"<link[^>]+stylesheet", html) and not re.search(r"<script[^>]+src=", html)
    assert "/static/app.css" not in html and "/static/theme.js" not in html and "/static/app.js" not in html
    assert ".tag-card" in html and "data-theme" in html and "prefers-color-scheme" in html     # the theme is really in the page
    assert "style=" not in html and "onclick" not in html
    csp = resp.headers["Content-Security-Policy"]
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "script-src 'self'" not in csp
    return nonce


def test_login_page_is_self_contained(app):
    check(Browser(app).get("/login"))


@pytest.mark.parametrize("path", AUTH_PAGES)
def test_every_signed_in_page_is_self_contained(admin, path):
    check(admin.get(path))


def test_the_nonce_changes_on_every_request(app):
    b = Browser(app)
    assert len({nonce_of(b.get("/login")) for _ in range(5)}) == 5


def test_a_stale_cached_stylesheet_can_no_longer_matter(admin):
    """After an upgrade the page itself carries the new theme; there is no cached /static/app.css to go stale."""
    html = admin.get("/names").get_data(as_text=True)
    assert html.count("<style") == 1 and "btn-danger" in html and ".formpage" in html


def test_assets_with_a_closing_tag_are_refused_at_startup(app, tmp_path, monkeypatch):
    import builtins
    real = builtins.open

    def evil(path, *a, **k):
        fh = real(path, *a, **k)
        if str(path).endswith("app.css"):
            import io
            return io.StringIO("body{} </style><script>alert(1)</script>")
        return fh
    monkeypatch.setattr(builtins, "open", evil)
    from nametag import create_app
    with pytest.raises(RuntimeError, match="closing tag"):
        create_app(config_path=str(tmp_path / "x.conf"), overrides=dict(
            data_dir=str(tmp_path), state_dir=str(tmp_path), secret_key=b"k" * 32))
