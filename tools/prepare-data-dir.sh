#!/usr/bin/env bash
# NameTag · Created by rhshourav
# Gives the nametag user access to the name files. Shows the plan first and changes nothing until --apply.
#   (default) --read      READ access with POSIX ACLs. Owners and modes are not changed.
#   --writable            what editing needs (see the plan it prints). Refuses to run if it could cut off
#                         whatever reads these files for Wazuh. The original state is saved for rollback.
set -euo pipefail
DATA_DIR=/mnt/security-ssd/geoip; APPLY=0; MODE='read'; U=nametag; ROLL=/var/lib/nametag/rollback
CSVS=(client_names.csv ip_names.csv); FILES=("${CSVS[@]}" wifi_arp_state.json)
while [[ $# -gt 0 ]]; do case "$1" in
  --apply) APPLY=1;; --read) MODE='read';; --writable) MODE='writable';; --data-dir) DATA_DIR=$2; shift;;
  -h|--help) sed -n '2,8p' "$0"; exit 0;; *) echo "Unknown option: $1" >&2; exit 2;; esac; shift; done
command -v setfacl >/dev/null && command -v getfacl >/dev/null || { echo "Install the 'acl' package first: apt-get install acl" >&2; exit 1; }
id "$U" >/dev/null 2>&1 || { echo "The $U user does not exist yet. Run install.sh first." >&2; exit 1; }
can() { runuser -u "$U" -- test "$1" "$2" 2>/dev/null; }
info() { stat -c '%U:%G mode %a' "$1"; }

cmds=(); save=()
if [[ $MODE == read ]]; then
  can -x "$DATA_DIR" || { cmds+=("setfacl -m u:$U:x $DATA_DIR"); save+=("$DATA_DIR"); }
  for f in "${FILES[@]}"; do p="$DATA_DIR/$f"; [[ -e $p ]] || { echo "  skip   $f (not present)"; continue; }
    if can -r "$p"; then echo "  ok     $f is already readable by $U"; else cmds+=("setfacl -m u:$U:r $p"); save+=("$p"); fi; done
else
  echo "Current state of $DATA_DIR:"; echo "  folder: $(info "$DATA_DIR")"
  for f in "${CSVS[@]}"; do p="$DATA_DIR/$f"; [[ -e $p ]] || { echo "  $f is missing; NameTag will not create it." >&2; exit 1; }
    echo "  $f: $(info "$p")"; done
  owner_other=$(find "$DATA_DIR" -maxdepth 1 -type f ! -user root ! -user "$U" -printf '%u ' 2>/dev/null | tr ' ' '\n' | sort -u | tr '\n' ' ')
  echo "  other files in the folder are owned by: $(find "$DATA_DIR" -maxdepth 1 -type f -printf '%u\n' | sort | uniq -c | awk '{printf "%s x%s  ", $2, $1}')"
  for f in "${CSVS[@]}"; do own=$(stat -c %U "$DATA_DIR/$f")
    if [[ $own != root && $own != "$U" ]]; then
      cat >&2 <<REFUSE

REFUSING: $f is owned by '$own'. Handing it to $U could stop that account reading the names
Wazuh uses, and update-names.sh resets the mode to 600 on every run. I need to know what reads
these files first. Run the inspection script from the plan and send me the output.
REFUSE
      exit 1; fi; done
  # Each save creates a new file, and a non-root user cannot give a new file another group. So the group becomes
  # "nametag". That is harmless unless some group had access that "other" does not also have (for example 640).
  for f in "${CSVS[@]}"; do m=$(stat -c %a "$DATA_DIR/$f"); g=$(( (8#$m >> 3) & 7 )); o=$(( 8#$m & 7 ))
    if (( g & ~o )); then
      cat >&2 <<REFUSE

REFUSING: $f has mode $m, so members of group '$(stat -c %G "$DATA_DIR/$f")' can read it. After a save the file's group
becomes '$U' and they would lose access. update-names.sh resets the mode to 600 anyway, but I will not guess.
Tell me which account reads these files (inspection script output) and I will handle the group properly.
REFUSE
      exit 1; fi; done
  [[ -n ${owner_other// /} ]] && echo "  NOTE: files owned by [$owner_other] are in this folder. The sticky bit below stops $U from touching them, but it also stops those accounts replacing files they do not own."
  save+=("$DATA_DIR"); for f in "${CSVS[@]}"; do save+=("$DATA_DIR/$f"); done
  for f in "${CSVS[@]}"; do [[ $(stat -c %U "$DATA_DIR/$f") == "$U" ]] || cmds+=("chown $U $DATA_DIR/$f"); done
  cmds+=("setfacl -m u:$U:rwx $DATA_DIR")
  [[ $(stat -c %A "$DATA_DIR") == *t ]] || cmds+=("chmod +t $DATA_DIR")
fi

[[ ${#cmds[@]} -eq 0 ]] && { echo "Nothing to change."; exit 0; }
echo; echo "Planned changes:"; for c in "${cmds[@]}"; do echo "  $c"; done
if [[ $MODE == writable ]]; then cat <<'WHY'

What this does: NameTag becomes the owner of the two name files (the mode stays; the group becomes nametag, which
the check above shows cannot remove anyone's access) and may create files in the folder. The sticky bit means NameTag can only
rename or delete files it owns, so it cannot touch cnmaestro.json, web_visits.json or anything else here.
WHY
fi
[[ $APPLY -eq 1 ]] || { echo; echo "Dry run only. Re-run with --apply to make these changes."; exit 0; }
[[ $(id -u) -eq 0 ]] || { echo "Run with sudo to apply." >&2; exit 1; }
mkdir -p "$ROLL"; chmod 700 "$ROLL"; stamp=$(date +%Y%m%d-%H%M%S); snap="$ROLL/geoip-acl-$stamp.txt"
getfacl -p "${save[@]}" > "$snap"; stat -c '%n  %U:%G  %a' "${save[@]}" > "$ROLL/geoip-stat-$stamp.txt"
echo "Original permissions saved to $snap"
for c in "${cmds[@]}"; do $c || { echo "Failed: $c. Roll back with: sudo setfacl --restore=$snap" >&2; exit 1; }; done

echo "Verifying as $U:"; fail=0
if [[ $MODE == read ]]; then
  for p in "${save[@]}"; do can "$([[ -d $p ]] && echo -x || echo -r)" "$p" && echo "  ok   $p" || { echo "  FAIL $p"; fail=1; }; done
else
  probe="$DATA_DIR/.nametag-probe-$$"
  runuser -u "$U" -- sh -c "touch '$probe' && rm -f '$probe'" && echo "  ok   can create and remove its own temp files" || { echo "  FAIL cannot create files in $DATA_DIR"; fail=1; }
  for f in "${CSVS[@]}"; do can -w "$DATA_DIR/$f" && echo "  ok   can write $f" || { echo "  FAIL cannot write $f"; fail=1; }; done
  victim=$(find "$DATA_DIR" -maxdepth 1 -type f ! -user "$U" | head -n 1)
  if [[ -n $victim ]] && runuser -u "$U" -- sh -c "[ -w '$DATA_DIR' ]"; then
    runuser -u "$U" -- mv -n "$victim" "$victim.probe" 2>/dev/null && { mv "$victim.probe" "$victim"; echo "  FAIL $U could rename a file it does not own"; fail=1; } || echo "  ok   cannot rename files it does not own ($(basename "$victim"))"
  fi
fi
[[ $fail -eq 0 ]] && echo "Done." || echo "Something did not verify. Roll back with: sudo setfacl --restore=$snap"
exit $fail
