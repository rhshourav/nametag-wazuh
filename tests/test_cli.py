# NameTag · Created by rhshourav
import re

import pytest

from nametag import auth, cli, db


@pytest.fixture
def env(tmp_path, monkeypatch):
    (tmp_path / "state").mkdir()
    (tmp_path / "geoip").mkdir()
    (tmp_path / "secret").write_bytes(b"s" * 48)
    conf = tmp_path / "nametag.conf"
    conf.write_text(f"[paths]\ndata_dir={tmp_path/'geoip'}\nstate_dir={tmp_path/'state'}\nsecret_key_file={tmp_path/'secret'}\n"
                    "[server]\nbind_ip=192.168.18.34\n[network]\nwifi_ranges=192.168.22.0/23\n")
    monkeypatch.setenv("NAMETAG_CONFIG", str(conf))
    monkeypatch.setenv("NAMETAG_OPERATOR", "tester")
    return tmp_path


def conn_of(env):
    return db.connect(str(env / "state" / "nametag.sqlite3"))


def test_create_and_reset_issue_one_time_passwords(env, capsys):
    cli.main(["create-user", "admin", "--role", "admin"])
    pw = re.search(r"^\s+(\S+-\S+-\S+-\S+)$", capsys.readouterr().out, re.M).group(1)
    conn = conn_of(env)
    user = auth.get_user(conn, "admin")
    assert user["must_change"] == 1 and auth.verify_password(user["pw_hash"], pw)
    with pytest.raises(SystemExit):
        cli.main(["create-user", "admin"])
    cli.main(["reset-password", "admin"])
    pw2 = re.search(r"^\s+(\S+-\S+-\S+-\S+)$", capsys.readouterr().out, re.M).group(1)
    user = auth.get_user(conn, "admin")
    assert pw2 != pw and auth.verify_password(user["pw_hash"], pw2) and not auth.verify_password(user["pw_hash"], pw)
    actions = [r[0] for r in conn.execute("SELECT action FROM audit ORDER BY id")]
    assert actions == ["user_created", "password_reset"]
    assert "pw" not in " ".join(r[0] or "" for r in conn.execute("SELECT detail FROM audit"))


def test_allowlist_commands_validate_and_protect(env, capsys):
    cli.main(["allowlist", "add", "192.168.18.50", "192.168.18.60"])
    with pytest.raises(SystemExit):
        cli.main(["allowlist", "add", "192.168.22.9"])
    with pytest.raises(SystemExit):
        cli.main(["allowlist", "add", "10.0.0.0/8"])
    cli.main(["allowlist", "remove", "192.168.18.60"])
    capsys.readouterr()
    cli.main(["allowlist", "show"])
    assert capsys.readouterr().out.split() == ["192.168.18.50/32"]
    with pytest.raises(SystemExit):
        cli.main(["allowlist", "remove", "192.168.18.50"])        # would leave nobody able to get in


def test_generated_passwords_pass_the_policy():
    for _ in range(50):
        assert auth.check_password_policy(auth.generate_password(), "admin") == []


def test_cli_add_keeps_the_installer_addresses(env, monkeypatch, capsys):
    conf = env / "nametag.conf"
    conf.write_text(conf.read_text() + "bootstrap_allow=192.168.18.50\n")
    cli.main(["allowlist", "add", "192.168.18.60"])
    capsys.readouterr()
    cli.main(["allowlist", "show"])
    assert capsys.readouterr().out.split() == ["192.168.18.50/32", "192.168.18.60/32"]
