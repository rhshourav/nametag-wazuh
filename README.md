# NameTag · Client Name Manager

Created by **rhshourav**. Manages which person or PC owns each MAC and IP address; the names appear in Wazuh alerts.

**Phase 2 of 4: adds add / edit / delete, validation and automatic backups.** Also contains the fix for the
`InvalidHashError` start-up crash seen on Debian's older `argon2-cffi` (tested against argon2-cffi 21.3 and 25+, Flask 2.2 and 3.1).

## If your first install stopped with the argon2 error

Nothing was damaged. Unpack this version and run the installer again. It is safe to repeat: it keeps your
secret key, certificate and config, replaces the program, and creates the first administrator because none exists yet.

```bash
tar xzf nametag-phase2.tar.gz && cd nametag-src
sudo ./install.sh --admin-ip <YOUR-PC-IP>
```
The installer now checks that NameTag actually loads **before** it starts anything. If it cannot, it stops, prints the error and the
library versions it found, and starts nothing.

## Revision 5: cleaning up repeated addresses

Rows that repeat a MAC or IP are now sorted into two kinds. **Exact duplicates** (same name twice) get a single **Remove all N exact duplicates**
button; Wazuh shows identical names before and after, and only one backup is made. **Conflicts** (two different names for one address) get
**Remove** (keep what Wazuh uses today, nothing changes in alerts) or **Use this one instead** (the confirmation page says exactly which name
Wazuh will use afterwards). NameTag never decides which PC owns an address; check the DHCP lease table, `agent_control -l`, or ping and ARP.

## Revision 4: installer no longer stops when it cannot tell which PC you are on

`sudo` hides the SSH variables, which made `install.sh` stop with `SSH_CLIENT: unbound variable` when `--admin-ip` was not given. It now tries
several ways to find your PC, and if none works it warns and carries on. On a re-run it keeps the admin list you already have. All scripts pass `shellcheck`.

## Revision 3: fewer false alarms, safer Remove

* A third column on a row (for example `KEVIN,2C-20-0B-3C-28-46,0`) is **not a problem**. Wazuh ignores it and NameTag keeps it when it saves.
  It is now one summary note ("Good to know"), not one alarm per row. Same for names with an apostrophe.
* **Remove** is only offered on rows Wazuh already ignores (invalid rows and shadowed duplicates), and the server refuses it for anything else,
  even from a hand-made request. A good row can only be removed with Delete, which asks first.
* Checked against a 710-row file shaped like a real one: the page renders in about 45 ms.

## Revision 2: the theme travels inside every page

The stylesheet, dark/light switch and small scripts are now embedded in each page (protected by a per-request security token, still with no
`unsafe-inline`). A page can no longer arrive unstyled, and an upgrade can no longer leave you with an old cached stylesheet. Verified in
Chromium with every `/static` CSS and JS request blocked. `sudo nametag-admin doctor` now shows owner names and the exact command to run, and the
tools are kept at `/opt/nametag/tools/`. Upgrade by running `sudo ./install.sh` again; no hard refresh is needed.

## What is new in Phase 2

| Area | What you get |
| --- | --- |
| Add / edit / delete | One form for person + MAC, PC + IP, or both, plus type, department and notes. Delete asks for confirmation on its own page |
| Validation | MACs accepted with dashes, colons or dots and saved as `AA-BB-CC-DD-EE-FF`. Bad MACs and IPs are refused with an example. Names may use letters of any script, digits, spaces and `. - _ ( ) / & # : +`, must start with a letter or digit (blocks Excel formulas), and are limited to 64 characters |
| Warnings | Duplicate MAC, duplicate IP, reused PC name, random MAC, Wi-Fi IP. Each needs an explicit **Save anyway**, and the confirmation is bound to the exact warnings shown |
| Row fidelity | Only the row you change is rewritten. Every other line, the header, BOM, line endings and quoting are kept byte for byte |
| Safe writes | One lock, temp file + fsync + rename, mode kept, and if the second file fails the first is put back |
| Backups | Both CSVs and the saved details are snapshotted before every change. 30 kept, each verified with SHA-256 |
| Cleanup | A **Remove** button on rows listed under "needs attention" (bad rows and ignored duplicates) |
| Recovery | `sudo nametag-admin backups` and `sudo nametag-admin restore <name>`. A restore snapshots first, so it can be undone |

## Turn editing on (separate, shows you the plan first)

NameTag starts read-only. Editing needs the `nametag` user to own the two name files.

```bash
sudo ./tools/prepare-data-dir.sh --writable             # dry run: prints exactly what would change
sudo ./tools/prepare-data-dir.sh --writable --apply     # applies it; the original state is saved for rollback
sudo nametag-admin doctor                               # should now say "NameTag can save changes"
```
What it does: makes `nametag` the owner of `client_names.csv` and `ip_names.csv` (mode unchanged), lets `nametag` create files in the folder,
and sets the sticky bit so `nametag` can only rename or delete files **it owns**. It cannot touch `cnmaestro.json`, `web_visits.json` or anything else.

It **refuses to run** if a name file is owned by an account other than root, or if a group could lose access. Because `update-names.sh` runs
`chmod 600` as root on every run, owner access survives it, which a read-only ACL does not.
If `wifi_arp_state.json` is not world-readable, also run `sudo ./tools/prepare-data-dir.sh --apply` (read mode) so PCs can be linked to people.

Rollback: `sudo ./uninstall.sh` restores every saved permission snapshot, newest first, so the original state remains.

## Phase 2 checklist

1. Add a person with a MAC typed with colons. It is stored with dashes. Add a PC and IP in the same form.
2. Add the same MAC again: the warning explains that the later row wins. **Save anyway** appears.
3. Edit one row, then open `client_names.csv`: only that line changed.
4. Delete a row (the confirmation page appears first). `sudo nametag-admin backups` lists the backup; `restore` brings the files back identically.
5. Confirm the live lookup sees it, with no restart:
   `python3 -c "import sys; sys.path.insert(0,'/usr/local/bin'); import clientnames as c; print(c.name_for('A4-5E-60-11-22-33','192.168.18.10'))"`
6. As a viewer (`sudo nametag-admin create-user v1 --role viewer`): no Add or Edit buttons, and the pages refuse direct access.

**Not automatic yet:** `clientnames.py` reloads on change, but the Wazuh dashboard's scripted field is still refreshed by
`update-names.sh` and a paste. The Apply button (Phase 4) wraps that.

## Install, files, uninstall, tests

Same as before: `sudo ./install.sh --dry-run` to preview. Program in `/opt/nametag` (root-owned), config and keys in `/etc/nametag`,
users/audit/backups in `/var/lib/nametag`. `sudo ./uninstall.sh [--purge]` never touches your CSVs.
Tests: `sudo apt-get install python3-pytest && python3 -m pytest -q`.
The optional nftables layer is prepared but not loaded; review `/etc/nametag/nametag.nft` and `systemctl enable --now nametag-firewall`.

## Known limits

* Each save creates a new file, so the group of a name file becomes `nametag`. The permission tool checks this cannot remove anyone's access.
* The admin list in Settings is the fine-grained control. The nftables table is an outer ring and does not follow Settings edits.
* Backups are kept in `/var/lib/nametag/backups`, on the same disk as the service state. Copy them off the machine if you need protection from disk loss.
