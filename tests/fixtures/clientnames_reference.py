import csv, os, re

MAC_FILE = "/mnt/security-ssd/geoip/client_names.csv"
IP_FILE = "/mnt/security-ssd/geoip/ip_names.csv"
_cache = {}

def norm(mac):
    return re.sub("[^0-9a-f]", "", str(mac).lower())

def load(path, key):
    try:
        mtime = os.path.getmtime(path)
        if _cache.get(path, (None,))[0] != mtime:
            table = {}
            with open(path, encoding="utf-8-sig", errors="replace", newline="") as f:
                for row in csv.reader(f):
                    if len(row) >= 2 and row[0].strip() and key(row[1]):
                        table[key(row[1])] = row[0].strip()
            _cache[path] = (mtime, table)
    except OSError:
        pass
    return _cache.get(path, (None, {}))[1]

def mac_key(value):
    k = norm(value)
    return k if len(k) == 12 else None

def ip_key(value):
    v = str(value).strip()
    return v if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", v) else None

def name_for(mac, ip=""):
    person = load(MAC_FILE, mac_key).get(norm(mac))
    pc = load(IP_FILE, ip_key).get(ip)
    if pc and person:
        return f"{pc} ({person})"
    return pc or person or "unknown"
