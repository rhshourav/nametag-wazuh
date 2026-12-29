#!/usr/bin/env bash
# NameTag installer · Created by rhshourav
# Safe to run again. Use --dry-run first to see every step without changing anything.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DRY=0; BIND_IP=192.168.18.34; PORT=8443; DATA_DIR=/mnt/security-ssd/geoip; ADMIN_USER="admin"
GRANT_READ=0; FIREWALL=1; RENEW_CERT=0; ADMIN_IPS=()
WIFI_RANGES="192.168.22.0/23"; WIRED_RANGES="192.168.16.0/22, 192.168.20.0/23"

usage() { cat <<USAGE
NameTag installer
  --dry-run              show what would happen, change nothing
  --bind-ip IP           address to listen on            (default $BIND_IP)
  --port N               port                            (default $PORT)
  --data-dir DIR         folder holding the name files   (default $DATA_DIR)
  --admin-ip IP          a PC allowed to open NameTag; repeat for several. Optional: you can
                         also set this later in Settings. Defaults to the PC you SSH in from.
  --admin-user NAME      first administrator's username  (default $ADMIN_USER)
  --grant-read           give the service read access to the name files (ACLs, reversible)
  --no-firewall          do not prepare the extra nftables table
  --renew-cert           create a new TLS certificate
USAGE
}
say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
run()  { if [[ $DRY -eq 1 ]]; then printf '    + %s\n' "$*"; else "$@"; fi; }

while [[ $# -gt 0 ]]; do case "$1" in
  --dry-run) DRY=1;; --bind-ip) BIND_IP=$2; shift;; --port) PORT=$2; shift;; --data-dir) DATA_DIR=$2; shift;;
  --admin-ip) ADMIN_IPS+=("$2"); shift;; --admin-user) ADMIN_USER=$2; shift;;
  --grant-read) GRANT_READ=1;; --no-firewall) FIREWALL=0;; --renew-cert) RENEW_CERT=1;;
  -h|--help) usage; exit 0;; *) usage; die "Unknown option: $1";; esac; shift; done

ipv4='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
[[ $BIND_IP =~ $ipv4 ]] || die "--bind-ip must be an IPv4 address."
[[ $PORT =~ ^[0-9]+$ && $PORT -ge 1024 && $PORT -le 65535 ]] || die "--port must be between 1024 and 65535."
[[ $ADMIN_USER =~ ^[A-Za-z0-9._-]{3,32}$ ]] || die "--admin-user: 3-32 letters, digits, dots, dashes or underscores."
[[ $DRY -eq 1 || $(id -u) -eq 0 ]] || die "Run as root:  sudo ./install.sh   (or add --dry-run to preview)"
echo "NameTag · Client Name Manager · Created by rhshourav"; [[ $DRY -eq 1 ]] && echo "(dry run: nothing will be changed)"

# ---------------------------------------------------------------- 1. preflight
say "Checking this machine"
. /etc/os-release 2>/dev/null || true
echo "    OS: ${PRETTY_NAME:-unknown}"
command -v systemctl >/dev/null || die "systemd is required."
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "Python 3.9 or newer is required."
addrs=$(ip -4 addr show 2>/dev/null || true)
grep -qw "$BIND_IP" <<<"$addrs" || warn "$BIND_IP is not an address of this machine. NameTag will not start until it is."
listening=$(ss -ltn 2>/dev/null | awk '{print $4}' || true)
if grep -qE "[:.]$PORT\$" <<<"$listening"; then
  systemctl is-active --quiet nametag 2>/dev/null || die "Port $PORT is already in use by something else."; fi
[[ -d $DATA_DIR ]] || warn "$DATA_DIR does not exist. NameTag will show a clear message until it does."
for f in client_names.csv ip_names.csv; do [[ -e $DATA_DIR/$f ]] || warn "$DATA_DIR/$f not found."; done
# Which PC is the administrator on? sudo hides the SSH variables, so try several ways and never fail the install over it.
detect_admin_ip() {
  local c="${SSH_CLIENT:-}" peers
  c="${c%% *}"
  if [[ $c =~ $ipv4 ]]; then echo "$c"; return 0; fi
  c=$(who -m 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p' || true)
  if [[ $c =~ $ipv4 ]]; then echo "$c"; return 0; fi
  peers=$(ss -Htn state established '( sport = :22 )' 2>/dev/null | awk '{print $NF}' | sed 's/:[0-9]*$//' | sort -u || true)
  if [[ $peers =~ $ipv4 && $(grep -c . <<<"$peers") -eq 1 ]]; then echo "$peers"; return 0; fi   # exactly one SSH session open
  return 0
}
if [[ -e /etc/nametag/nametag.conf ]]; then
  echo "    Existing configuration found: the list of admin PCs is kept as it is (change it in Settings)."
  [[ ${#ADMIN_IPS[@]} -eq 0 ]] || warn "NameTag is already configured, so --admin-ip is ignored. Use Settings, or: sudo nametag-admin allowlist add <PC-IP>"
elif [[ ${#ADMIN_IPS[@]} -eq 0 ]]; then
  cand=$(detect_admin_ip || true)
  if [[ $cand =~ $ipv4 ]]; then ADMIN_IPS=("$cand"); echo "    Admin PC (the one you are connected from): $cand"
  else warn "Could not tell which PC you are using. Until you add one, only this server can open NameTag. Fix: sudo nametag-admin allowlist add <PC-IP>   (or re-run with --admin-ip <PC-IP>)"; fi
fi
for a in "${ADMIN_IPS[@]:-}"; do [[ -z $a || $a =~ $ipv4 || $a =~ ^[0-9.]+/[0-9]+$ ]] || die "Not a valid address: $a"; done

# ---------------------------------------------------------------- 2. packages
say "Installing packages from Debian"
pkgs=(python3-flask python3-argon2 gunicorn openssl acl curl); [[ $FIREWALL -eq 1 ]] && pkgs+=(nftables)
missing=(); for p in "${pkgs[@]}"; do dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p"); done
if [[ ${#missing[@]} -gt 0 ]]; then run apt-get install -y --no-install-recommends "${missing[@]}"; else echo "    all present"; fi
[[ $DRY -eq 1 ]] || python3 -c 'import flask, argon2, itsdangerous' || die "Python packages are missing after install."

# ---------------------------------------------------------------- 3. user and folders
say "Creating the service account and folders"
id nametag >/dev/null 2>&1 || run useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nametag
run install -d -m 0755 -o root -g root /opt/nametag
run install -d -m 0750 -o root -g nametag /etc/nametag /etc/nametag/tls
run install -d -m 0700 -o nametag -g nametag /var/lib/nametag

# ---------------------------------------------------------------- 4. code (root-owned: the service cannot rewrite itself)
say "Installing the program to /opt/nametag"
run rm -rf /opt/nametag/nametag
run cp -a "$SRC/nametag" /opt/nametag/nametag
run install -m 0644 "$SRC/gunicorn.conf.py" /opt/nametag/gunicorn.conf.py
run find /opt/nametag -name '__pycache__' -prune -exec rm -rf {} +
run chown -R root:root /opt/nametag
run chmod -R go-w /opt/nametag
run python3 -m compileall -q /opt/nametag
run install -m 0755 "$SRC/packaging/nametag-admin" /usr/local/sbin/nametag-admin
run rm -rf /opt/nametag/tools
run cp -a "$SRC/tools" /opt/nametag/tools
run chmod 0755 /opt/nametag/tools/prepare-data-dir.sh

say "Checking that NameTag loads with this machine's Python libraries"
if [[ $DRY -eq 1 ]]; then echo "    + import the program as the service user (stops here if it cannot load)"; else
  python3 - <<'PY'
import sys
from importlib.metadata import PackageNotFoundError, version
def v(name):
    try: return version(name)
    except PackageNotFoundError: return "not found"
print("    python", sys.version.split()[0], "| flask", v("flask"), "| werkzeug", v("werkzeug"), "| argon2-cffi", v("argon2-cffi"), "| gunicorn", v("gunicorn"))
PY
  if ! out=$(cd /opt/nametag && runuser -u nametag -- env PYTHONDONTWRITEBYTECODE=1 python3 -c 'import nametag.web, nametag.cli' 2>&1); then
    echo "$out" >&2
    die "NameTag cannot load with the libraries installed here (error above). Nothing was started. Send me that error and the versions line."
  fi
  echo "    ok"
fi

# ---------------------------------------------------------------- 5. secrets and certificate
say "Creating secrets"
if [[ ! -s /etc/nametag/secret_key ]]; then
  if [[ $DRY -eq 1 ]]; then echo "    + generate /etc/nametag/secret_key"; else
    umask 077; head -c 48 /dev/urandom | base64 -w0 > /etc/nametag/secret_key; chown root:nametag /etc/nametag/secret_key; chmod 0640 /etc/nametag/secret_key; fi
else echo "    secret key already exists (kept)"; fi
if [[ ! -s /etc/nametag/tls/cert.pem || $RENEW_CERT -eq 1 ]]; then
  if [[ $DRY -eq 1 ]]; then echo "    + create self-signed certificate for $BIND_IP (825 days)"; else
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 -subj "/CN=NameTag" \
      -addext "subjectAltName=IP:$BIND_IP" -addext "keyUsage=digitalSignature" -addext "extendedKeyUsage=serverAuth" \
      -keyout /etc/nametag/tls/key.pem -out /etc/nametag/tls/cert.pem 2>/dev/null
    chown root:nametag /etc/nametag/tls/*.pem; chmod 0640 /etc/nametag/tls/key.pem; chmod 0644 /etc/nametag/tls/cert.pem; fi
else echo "    certificate already exists (kept; use --renew-cert to replace)"; fi

say "Writing /etc/nametag/nametag.conf"
if [[ -e /etc/nametag/nametag.conf ]]; then echo "    already exists (kept)"; else
  allow=$(IFS=,; echo "${ADMIN_IPS[*]:-}")
  if [[ $DRY -eq 1 ]]; then echo "    + create it (bind $BIND_IP:$PORT, data $DATA_DIR, first admin PC: ${allow:-none})"; else
  cat > /etc/nametag/nametag.conf <<CONF
# NameTag · Created by rhshourav
[paths]
data_dir = $DATA_DIR
state_dir = /var/lib/nametag
[server]
bind_ip = $BIND_IP
port = $PORT
[network]
# Wi-Fi ranges are refused whatever else is configured.
wifi_ranges = $WIFI_RANGES
# Used only while the allowlist in Settings is empty. Change it in the web page afterwards.
bootstrap_allow = $allow
[sessions]
idle_minutes = 15
absolute_hours = 8
CONF
  chown root:nametag /etc/nametag/nametag.conf; chmod 0640 /etc/nametag/nametag.conf; fi
fi

# ---------------------------------------------------------------- 6. services
say "Installing the services"
unit() { sed -e "s|@DATA_DIR@|$DATA_DIR|g" "$SRC/packaging/$1" > "/etc/systemd/system/$1"; }
if [[ $DRY -eq 1 ]]; then echo "    + install nametag.service"; else unit nametag.service; fi
if [[ $FIREWALL -eq 1 ]]; then
  if [[ $DRY -eq 1 ]]; then echo "    + prepare (but do not start) the nftables table"; else
    sed -e "s|@PORT@|$PORT|g" -e "s|@WIRED@|$WIRED_RANGES|g" "$SRC/packaging/nametag.nft" > /etc/nametag/nametag.nft
    chown root:root /etc/nametag/nametag.nft; chmod 0644 /etc/nametag/nametag.nft
    nft -c -f /etc/nametag/nametag.nft && echo "    firewall rules written to /etc/nametag/nametag.nft and syntax-checked (not loaded)" || warn "The firewall rules did not pass nft's syntax check."
    cp "$SRC/packaging/nametag-firewall.service" /etc/systemd/system/; fi
fi
run systemctl daemon-reload

# ---------------------------------------------------------------- 7. data access and first administrator
apply_flag=(); [[ $DRY -eq 1 ]] || apply_flag=(--apply)
if [[ $GRANT_READ -eq 1 ]]; then say "Granting read access to the name files"; run "$SRC/tools/prepare-data-dir.sh" --data-dir "$DATA_DIR" ${apply_flag[@]+"${apply_flag[@]}"}
else say "Checking read access to the name files (nothing is changed)"; [[ $DRY -eq 1 ]] || "$SRC/tools/prepare-data-dir.sh" --data-dir "$DATA_DIR" || true; fi

FIRST_PW=""
if [[ $DRY -eq 0 ]]; then
  say "Starting NameTag"
  systemctl enable nametag >/dev/null 2>&1; systemctl restart nametag
  sleep 2
  systemctl is-active --quiet nametag || { journalctl -u nametag -n 25 --no-pager >&2 || true; die "The nametag service did not stay running (log above)."; }
  # A failing command must never be mistaken for "no users yet".
  users=$(nametag-admin list-users 2>&1) || { echo "$users" >&2; die "nametag-admin could not list users (error above)."; }
  if [[ -z $users ]]; then FIRST_PW=$(nametag-admin create-user "$ADMIN_USER" --role admin 2>&1) || { echo "$FIRST_PW" >&2; die "Could not create the first administrator (error above)."; }; fi
  ok=0; for _ in 1 2 3 4 5 6 7 8 9 10; do
    code=$(curl -sk --max-time 3 -o /dev/null -w '%{http_code}' "https://$BIND_IP:$PORT/login" || true)
    [[ $code == 200 ]] && { ok=1; break; }; sleep 1; done
  [[ $ok -eq 1 ]] && say "Self-test passed: the sign-in page answers over HTTPS" || warn "Self-test failed. See:  journalctl -u nametag -n 50"
  fp=$(openssl x509 -in /etc/nametag/tls/cert.pem -noout -fingerprint -sha256 | cut -d= -f2)
  cat <<DONE

  ┌──────────────────────────────────────────────────────────────┐
   NameTag is installed.            NameTag · Created by rhshourav
   Open:         https://$BIND_IP:$PORT
   Certificate:  your browser will warn once; check that the
                 SHA-256 fingerprint matches before continuing:
                 $fp
DONE
  [[ -n $FIRST_PW ]] && echo "$FIRST_PW" | sed 's/^/   /' && echo "   (this password is shown only once)"
  cat <<DONE
   Check anytime:  sudo nametag-admin doctor
  └──────────────────────────────────────────────────────────────┘
DONE
  if [[ $FIREWALL -eq 1 ]]; then cat <<FW

  Optional firewall layer: review /etc/nametag/nametag.nft, then run
      sudo systemctl enable --now nametag-firewall
  It only adds drops for the NameTag port. Your existing rules are not touched.
FW
  fi
fi
