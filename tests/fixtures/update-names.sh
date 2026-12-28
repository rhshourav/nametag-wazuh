#!/usr/bin/env bash
chmod 600 /mnt/security-ssd/geoip/*.csv
python3 - << 'EOF'
import csv, re
D = "/mnt/security-ssd/geoip/"
def rows(f): return [r for r in csv.reader(open(D + f, encoding="utf-8-sig", errors="replace")) if len(r) > 1 and r[0].strip()]
def clean(s): return s.strip().replace("\\", "").replace("'", "")
def pmap(d): return "[" + (",".join("'%s':'%s'" % kv for kv in d.items()) or ":") + "]"
macs = {}
for n, r in enumerate(rows("client_names.csv")):
    h = re.sub("[^0-9A-F]", "", r[1].upper())
    if len(h) != 12:
        if n: print("Bad MAC:", r[0], r[1])
        continue
    k = "-".join(h[i:i+2] for i in range(0, 12, 2))
    if k in macs: print("Duplicate MAC:", k, macs[k], "/", r[0])
    macs[k] = clean(r[0])
ips = {r[1].strip(): clean(r[0]) for r in rows("ip_names.csv") if r[1].count(".") == 3}
script = """for (f in ['data.client_name','data.host_name']) { if (doc.containsKey(f) && doc[f].size()>0 && doc[f].value != 'unknown') return doc[f].value; }
def macs = %s;
if (doc.containsKey('data.client') && doc['data.client'].size()>0 && macs.containsKey(doc['data.client'].value)) return macs.get(doc['data.client'].value);
def pcs = %s;
for (f in ['data.srcip','data.src_ip','data.ip']) { if (doc.containsKey(f) && doc[f].size()>0 && pcs.containsKey(doc[f].value)) return pcs.get(doc[f].value); }
return '-';""" % (pmap(macs), pmap(ips))
open("/tmp/client_name.painless", "w").write(script)
print(len(macs), "names,", len(ips), "PCs, script size", len(script))
EOF
rm -f /mnt/security-ssd/geoip/wifi_arp_state.json
python3 /usr/local/bin/wifi-arp.py
