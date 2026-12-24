"""Render one Session 2 grant: sudoers drop-in, Path A install card and revoke card
(ADR 0093, amendment of 2026-12-24: one install card per plan shape).

    python3 -I -B render_grant.py render --plan PLAN --pins runner-pins.v1.json --cards DIR --out DIR
    python3 -I -B render_grant.py audit-cards CARD.sh [CARD.sh ...]

`render` writes, into DIR (which must not exist):
  arxcovo-session2.sudoers         the ADR 0093-modeled drop-in (also embedded in the card)
  S6-session2-grant-install.sh     the one Path A card for this grant (`--check` mode included)
  S6-session2-grant-revoke.sh      standalone Path A fallback revocation (`--check` included)
  approval.txt                     what the owner approves, generated from the plan
  render-manifest.v1.json          SHA-256 of each rendered file

`render` reads the review cards from --cards (`<card-id>.sh`) and refuses one that
differs from the plan or fails `plan_schema.check_card_text`.

`audit-cards` scans Session 2 review cards for `/etc/sudoers.d`, `sudo -l`,
`arxcovo-sentinel`, `sudoers` and `visudo` checks. The standard card envelope
is compatible with a pre-installed, pinned `/etc/sudoers.d/arxcovo-session2`;
every other match is flagged for the Sentinel card re-audit.

Rendered values stay owner-private.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

# `python3 -I` leaves the script's own directory off sys.path; add only that one.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_schema as schema
import session2_runner as runner
import shared_blocks as shared

PINS_SCHEMA = "arxcovo.session2-runner-pins.v1"
MANIFEST_SCHEMA = "arxcovo.session2-render.v1"
STAGE_NAME = ".arxcovo-session2-stage"
# After the longest card the timer may still wait LOCK_WAIT_SECONDS for its holder. The rest
# is for the kill grace, one more look at the card and the cleanup's bounded tools.
TIMER_EXTRA_SECONDS = runner.LOCK_WAIT_SECONDS + 600
MAX_BUNDLE_FILE_BYTES = 4 * 1024 * 1024  # the wrapper's own limit for the runner
UNIT_NAMES = (runner.TIMER_UNIT, runner.TIMER_SERVICE, runner.BOOT_UNIT)
ARXD_STATUS_COMMAND = "/usr/local/libexec/arxcovo/arxd service status"

SUDOERS_TEMPLATE = """\
# /etc/sudoers.d/arxcovo-session2: ADR 0093 amendments 2026-12-21 and 2026-12-24, one grant.
# Time-limited. Removed by the runner, its expiry timer, its boot cleanup or the
# S6-session2-grant-revoke Path A card. Unverified on real hardware.
Defaults!{runner} env_reset, !setenv, secure_path="/usr/bin", fdexec=always
{login} {host} = (root:root) CWD=/ NOPASSWD: NOSETENV: sha256:{digest} {runner} next
{login} {host} = (root:root) CWD=/ NOPASSWD: NOSETENV: sha256:{digest} {runner} revoke
"""


class RenderError(ValueError):
    pass


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def render_sudoers(plan, runner_sha256):
    if not re.fullmatch(r"[0-9a-f]{64}", runner_sha256 or ""):
        raise RenderError("runner_sha256 must be 64 lower-case hex digits")
    text = SUDOERS_TEMPLATE.format(
        runner=schema.validate_safe_path(plan.runner_path, "runner_path"),
        login=schema.validate_owner_login(plan.owner_login),
        host=schema.validate_sudo_host(plan.sudo_host),
        digest=runner_sha256)
    return text.encode("ascii")


def marker_command(state_dir, uid=0, gid=0):
    """A self-contained python3 -c program, used as the first ExecStartPre= of
    both units, that writes <state_dir>/expired before the drop-in is removed.

    It opens the state directory directly with O_DIRECTORY and O_NOFOLLOW,
    requires uid:gid and mode 0700 on the descriptor, creates `expired` with
    O_NOFOLLOW and 0600, and syncs both. Only ENOENT from that directory open
    (the state directory does not exist) exits 0. Every other directory-open
    error (ENOTDIR, ELOOP, EIO, EACCES, ...) and every fstat, marker-open or
    fsync error exits 71; loose custody exits 70. The unit keeps the `-`
    prefix, so its next ExecStartPre= still removes the drop-in.

    One-line `-c` text cannot hold try/except, so an exception hook does the
    errno test: before the directory open it maps only ENOENT to 0, afterwards
    every error to 71. The text holds no `$`, `%`, backslash or double quote,
    so systemd passes it through unchanged inside one double-quoted argument.
    """
    schema.validate_safe_path(state_dir, "state_dir")
    if type(uid) is not int or type(gid) is not int or uid < 0 or gid < 0:
        raise RenderError("uid and gid must be non-negative integers")
    return ("import os,sys,errno; d='" + state_dir + "'; "
            "sys.excepthook=lambda t,v,b: os._exit(0 if isinstance(v,OSError) "
            "and v.errno==errno.ENOENT else 71); "
            "f=os.open(d,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC); "
            "sys.excepthook=lambda t,v,b: os._exit(71); s=os.fstat(f); "
            f"(s.st_uid,s.st_gid,s.st_mode&4095)==({uid},{gid},448) or sys.exit(70); "
            "m=os.open('expired',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,384,dir_fd=f); "
            "os.fsync(m); os.close(m); os.fsync(f)")


def _unit_texts(plan, plan_sha256, timer_wait):
    libexec = plan.runner_path.rsplit("/", 1)[0]
    mark = marker_command(plan.state_dir)
    service = f"""\
[Unit]
Description=Arxcovo Step 6 Session 2 grant expiry (ADR 0093 amendment)
DefaultDependencies=no
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStartPre=-/usr/bin/python3 -I -B -c "{mark}"
ExecStartPre=-/usr/bin/rm -f -- {plan.sudoers_path}
ExecStart=/usr/bin/python3 -I -B {plan.python_path} --timer-expire --plan {plan.plan_path} --plan-sha256 {plan_sha256}
TimeoutStartSec={timer_wait}
# It fails while a card is not settled. Then it tries again, in the end once an hour.
Restart=on-failure
RestartSec=60
RestartSteps=5
RestartMaxDelaySec=3600
"""
    boot = f"""\
[Unit]
Description=Arxcovo Step 6 Session 2 grant cleanup after a reboot (ADR 0093 amendment)
DefaultDependencies=no
ConditionPathExists=|{plan.sudoers_path}
ConditionPathExists=|{libexec}
ConditionPathExists=|{plan.review_dir}
ConditionPathExists=|{plan.state_dir}/exec
ConditionPathExists=|{plan.inputs_dir}
ConditionPathExists=|{plan.large_dir}
RequiresMountsFor=/etc/sudoers.d {plan.state_dir} {libexec}

[Service]
Type=oneshot
ExecStartPre=-/usr/bin/python3 -I -B -c "{mark}"
ExecStartPre=-/usr/bin/rm -f -- {plan.sudoers_path}
ExecStart=-/usr/bin/python3 -I -B {plan.python_path} --boot-cleanup --plan {plan.plan_path} --plan-sha256 {plan_sha256}
ExecStart=-/usr/bin/rm -rf -- {libexec} {plan.review_dir} {plan.state_dir}/exec {plan.inputs_dir} {plan.large_dir}
ExecStart=-/usr/bin/rm -f -- /etc/systemd/system/local-fs.target.wants/{runner.BOOT_UNIT} /etc/systemd/system/{runner.BOOT_UNIT}
TimeoutStartSec=300

[Install]
WantedBy=local-fs.target
"""
    return service, boot


INSTALL_TEMPLATE = r"""#!/usr/bin/bash
# S6-session2-grant-install: the one Path A card that installs grant @@SHAPE@@ of the Step 6
# Session 2 scoped runner (ADR 0093 amendments 2026-12-21 and 2026-12-24). Rendered by
# tools/session2_runner/render_grant.py. Review the rendered bytes and pin their
# SHA-256 before the card opens. Unverified on real hardware.
#
#   bash S6-session2-grant-install.sh --check   non-root, changes nothing
#   Path A loader, once, as root, no arguments  installs the grant
set -euo pipefail
umask 077
export LC_ALL=C PATH=/usr/bin

readonly OWNER_LOGIN='@@OWNER_LOGIN@@'
readonly OWNER_UID='@@OWNER_UID@@'
readonly OWNER_GID='@@OWNER_GID@@'
readonly BOOT_ID='@@BOOT_ID@@'
readonly ISSUED='@@ISSUED@@'
readonly EXPIRES='@@EXPIRES@@'
readonly ISSUED_BOOTTIME='@@ISSUED_BOOTTIME@@'
readonly EXPIRES_BOOTTIME='@@EXPIRES_BOOTTIME@@'
readonly MAX_TTL='@@MAX_TTL@@'
readonly MACHINE_ID_SHA256='@@MACHINE_ID_SHA256@@'
readonly BUNDLE='@@BUNDLE_DIR@@'
readonly RUNNER='@@RUNNER_PATH@@'
readonly LIBEXEC='@@LIBEXEC_DIR@@'
readonly PRIVATE='@@PRIVATE_DIR@@'
readonly PY='@@PYTHON_PATH@@'
readonly PLAN='@@PLAN_PATH@@'
readonly STATE='@@STATE_DIR@@'
readonly REVIEW='@@REVIEW_DIR@@'
readonly INPUTS_DIR='@@INPUTS_DIR@@'
readonly LARGE_DIR='@@LARGE_DIR@@'
readonly LOGDIR='@@LOG_DIR@@'
readonly CARDS_LOG='@@CARDS_LOG@@'
readonly SUDOERS='@@SUDOERS_PATH@@'
readonly STAGE='@@STAGE_PATH@@'
readonly RUNNER_SHA256='@@RUNNER_SHA256@@'
readonly PY_SHA256='@@PY_SHA256@@'
readonly PLAN_SHA256='@@PLAN_SHA256@@'
readonly SUDOERS_SHA256='@@SUDOERS_SHA256@@'
readonly SUDOERS_SIZE='@@SUDOERS_SIZE@@'
readonly STATE_INIT_SHA256='@@STATE_INIT_SHA256@@'
readonly TIMER_UNIT='/run/systemd/system/@@TIMER_UNIT@@'
readonly TIMER_SERVICE='/run/systemd/system/@@TIMER_SERVICE@@'
readonly BOOT_UNIT='/etc/systemd/system/@@BOOT_UNIT@@'
readonly BOOT_WANTS='/etc/systemd/system/local-fs.target.wants/@@BOOT_UNIT@@'
REVIEW_CARDS=(
@@REVIEW_CARD_LINES@@
)
readonly REVIEW_CARDS
# NAME SHA256 BYTES DESTINATION
PLAN_INPUTS=(
@@INPUT_LINES@@
)
readonly PLAN_INPUTS

@@TAKE_OWNER_FILE@@
refusals=0
verdict() {
  local name=$1
  shift
  if "$@" >/dev/null 2>&1; then echo "pass $name"; else echo "refuse $name"; refusals=$((refusals + 1)); fi
}
# NAME could not be looked at. A --check without root says so and goes on; root refuses.
not_seen() { case $(id -u) in 0 | '') verdict "$1" false ;; *) echo "unknown $1 (root only)" ;; esac; }
sha_is() { [ "$(sha256sum -- "$2" | cut -c1-64)" = "$1" ]; }
plain_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
bundle_file() { plain_file "$2" && sha_is "$1" "$2"; }
boot_ok() { [ "$(cat /proc/sys/kernel/random/boot_id)" = "$BOOT_ID" ]; }
# The same boot first, then both clocks: setting the wall clock back gains no time.
ttl_ok() {
  local now up
  boot_ok || return 1
  now=$(date +%s)
  up=$(cut -d. -f1 /proc/uptime)
  [ "$now" -ge "$ISSUED" ] && [ "$now" -lt "$EXPIRES" ] && [ $((EXPIRES - now)) -le "$MAX_TTL" ] &&
    [ "$up" -ge "$ISSUED_BOOTTIME" ] && [ "$up" -lt "$EXPIRES_BOOTTIME" ] &&
    [ $((EXPIRES_BOOTTIME - up)) -le "$MAX_TTL" ]
}
machine_ok() { [ "$(sha256sum < /etc/machine-id | cut -c1-64)" = "$MACHINE_ID_SHA256" ]; }

# Owner files, for --check only. As root the card never opens one here: it goes
# through take_owner_file, after the baseline, and checks the root-owned copy.
bundle_checks() {
  local entry
  verdict bundle:session2-runner bundle_file "$RUNNER_SHA256" "$BUNDLE/session2-runner"
  verdict bundle:session2_runner.py bundle_file "$PY_SHA256" "$BUNDLE/session2_runner.py"
  verdict bundle:session2-plan.v2.json bundle_file "$PLAN_SHA256" "$BUNDLE/session2-plan.v2.json"
  for entry in "${REVIEW_CARDS[@]}"; do
    verdict "review:${entry%% *}" bundle_file "${entry#* }" "$BUNDLE/review/${entry%% *}.sh"
  done
  for entry in "${PLAN_INPUTS[@]}"; do
    set -- $entry
    verdict "input:$1" bundle_file "$2" "$BUNDLE/inputs/$1"
  done
}
# BEGIN routes
without() { grep -v -x -F -e "$1" -e "$2" || true; }
# The passwordless rules the login had before this grant, from the plan.
known_rules() {
  cat <<'KNOWN_RULES'
@@KNOWN_RULES@@KNOWN_RULES
}
# Every rule and default that spares OWNER_LOGIN its password, a line each and in the order
# of sudo, as `sudo -l -U` prints them into a pipe. Whole lines are compared, so anything
# more, less or different refuses. A general rule that asks for a password is not listed.
# cvtsudoers adds defaults for a command or a target user that change the login check.
readonly PASSWORDLESS='    (root : root) CWD=/ NOSETENV: NOPASSWD: sha256:'
readonly STATUS_RULE='    \(root : root\) CWD=/ NOSETENV: NOPASSWD: sha256:[0-9a-f]{64} @@ARXD_STATUS_COMMAND@@'
sudo_lines() { { sudo "$@" 2>&1 || true; } | { grep -E '@@SUDO_LINES@@' || true; }; }
routes() {
  sudo_lines -l -U "$OWNER_LOGIN"
  { cvtsudoers -f sudoers -d command,runas -s aliases,privileges /etc/sudoers 2>&1 ||
    echo authenticate=unknown; } | { grep -E 'authenticate|exempt_group|pam_service' || true; }
}
# Exactly the known rules, and at most one more: the arxd status rule.
baseline_routes_ok() {
  local status
  status=$(printf '%s\n' "$1" | { grep -x -E "$STATUS_RULE" || true; })
  [ "${status%%$'\n'*}" = "$status" ] &&
    [ "$(printf '%s\n' "$1" | { grep -v -x -E "$STATUS_RULE" || true; })" = "$(known_rules)" ]
}
only_session2_added() {
  local now next="$PASSWORDLESS$RUNNER_SHA256 $RUNNER next" revoke="$PASSWORDLESS$RUNNER_SHA256 $RUNNER revoke"
  now=$(routes)
  [ "$(printf '%s\n' "$now" | without "$next" "$revoke")" = "$1" ] &&
    [ "$(printf '%s\n' "$now" | grep -x -F -e "$next" -e "$revoke")" = "$next"$'\n'"$revoke" ]
}
# sudo applies the last rule that matches: one that asks for a password must not follow.
both_apply() {
  local word rule
  for word in next revoke; do
    rule=$(sudo -ll -U "$OWNER_LOGIN" -- "$RUNNER" "$word" 2>/dev/null) || rule=''
    [ "${rule%%$'\n'*}" = "Sudoers entry: $SUDOERS" ] ||
      { echo "refuse overridden:$word (a later sudo rule applies)"; return 1; }
    echo "pass applies:$word"
  done
}
# END routes
# NAME PATH SHA256: what is behind the known rules
KNOWN_FILES=(
@@KNOWN_FILE_LINES@@
)
readonly KNOWN_FILES
root_only() {
  local uid mode
  read -r uid mode < <(stat -c '%u %a' -- "$1") && [ "$uid" = 0 ] && [ $((8#$mode & 8#022)) -eq 0 ]
}
# Follow NAME link by link to PATH. On the way only root may change anything, so nobody
# else can put another file behind the rule.
known_file() {
  local at=$1 dir up link hops=0
  while :; do
    dir=${at%/*}
    [ "$(realpath -e -- "${dir:-/}")" = "${dir:-/}" ] || return 1
    up=$dir
    while root_only "${up:-/}" || return 1; [ -n "$up" ]; do up=${up%/*}; done
    [ -L "$at" ] || break
    hops=$((hops + 1))
    [ "$hops" -le 8 ] || return 1
    link=$(readlink -- "$at") || return 1
    case $link in /*) ;; *) link=$dir/$link ;; esac
    at=$(realpath -m -s -- "$link") || return 1
  done
  [ "$at" = "$2" ] && [ "$(realpath -e -- "$1")" = "$2" ] && [ -f "$at" ] && root_only "$at" && sha_is "$3" "$at"
}
# NAME, or a directory on the way to it, may not be read by whoever runs this.
closed() {
  local at
  at=$(realpath -m -- "$1") || return 1
  while [ ! -e "${at:-/}" ]; do at=${at%/*}; done
  if [ -d "${at:-/}" ]; then [ ! -x "${at:-/}" ]; else [ ! -r "$at" ]; fi
}
preconditions() {
  local tool path entry
  verdict boot_id boot_ok
  verdict grant_ttl ttl_ok
  verdict machine_id machine_ok
  for tool in /usr/bin/visudo /usr/bin/systemctl /usr/bin/python3 /usr/bin/runuser /usr/bin/sudo /usr/bin/cvtsudoers /usr/bin/sha256sum; do
    verdict "tool:${tool##*/}" test -x "$tool"
  done
  verdict libexec_parent test -d /usr/local/libexec
  for path in "$LIBEXEC" "$INPUTS_DIR" "$LARGE_DIR" "$TIMER_UNIT" "$TIMER_SERVICE" "$BOOT_UNIT" "$BOOT_WANTS"; do
    verdict "absent:$path" absent "$path"
  done
  for entry in "${KNOWN_FILES[@]}"; do
    set -- $entry
    if closed "$1"; then
      not_seen "known_file:$1"
    else
      verdict "known_file:$1" known_file "$@"
    fi
  done
  for path in "$STATE" "$LOGDIR"; do
    if absent "$path"; then
      echo "pass absent:$path"
    else
      echo "unknown prior_evidence:$path (archived at install)"
    fi
  done
  if [ -r /etc/sudoers.d ] && [ -x /etc/sudoers.d ]; then
    verdict "absent:$SUDOERS" absent "$SUDOERS"
    verdict "absent:$STAGE" absent "$STAGE"
  else
    not_seen "absent:$SUDOERS"
    not_seen "absent:$STAGE"
  fi
}

if [ "${1-}" = --check ]; then
  [ "$#" -eq 1 ] || { echo "refuse usage"; exit 64; }
  verdict owner_uid test "$(id -u)" = "$OWNER_UID"
  preconditions
  bundle_checks
  # sudo shows a login its own rules without a password if one of them needs none.
  if sudo -n -l < /dev/null >/dev/null 2>&1; then
    verdict sudo_rules baseline_routes_ok "$(sudo_lines -n -l < /dev/null)"
  else
    not_seen sudo_rules
  fi
  if [ "$refusals" -eq 0 ]; then exit 0; fi
  exit 1
fi
[ "$#" -eq 0 ] || { echo "refuse usage"; exit 64; }
[ "$(id -u)" = 0 ] || { echo "refuse not_root"; exit 70; }
preconditions
[ "$refusals" -eq 0 ] || { echo "refuse preconditions=$refusals"; exit 70; }

snap() {
  find /etc/sudoers.d -mindepth 1 -printf '%f %y %U:%G %m %s\n' | sort
  find /etc/sudoers.d -type f -exec sha256sum {} + | sort
}
# BEGIN archive_prior_evidence
# Copy retained evidence of an earlier, revoked grant into a hidden staging
# directory, verify the copy, publish it with one rename, and only then remove
# the originals. An interruption before the rename leaves the originals intact
# and only a hidden .staging-* directory, which is never treated as an archive.
# Never overwrites. Refuses while a grant is there, and on any symlink
# or unexpected file type anywhere in either tree. Every STATE entry must be
# UID:GID; LOGDIR entries may instead carry LOG_GID (the cards log group).
# What the record says does not matter: it may be damaged. That no card can run is
# known from the precondition absent:$LIBEXEC. The runner's directory stays until
# every card is settled or the host has restarted.
#   archive_prior_evidence STATE LOGDIR ARCHIVE_ROOT GRANT UID GID LOG_GID
archive_prior_evidence() {
  local state=$1 logdir=$2 root=$3 grant=$4 uid=$5 gid=$6 loggid=$7 src bad stage dest tree group
  archived_to=''
  archive_manifest_sha256=''
  if absent "$state" && absent "$logdir"; then echo "pass prior_evidence=none"; return 0; fi
  if ! absent "$grant"; then echo "refuse prior_grant_present"; return 70; fi
  for src in "$state" "$logdir" "$root"; do
    if [ -L "$src" ]; then echo "refuse prior_evidence_symlink"; return 70; fi
  done
  # STATE: every entry uid:gid. LOGDIR: uid, and gid or the log group.
  for src in state log; do
    if [ "$src" = state ]; then tree=$state; group=$gid; else tree=$logdir; group=$loggid; fi
    if absent "$tree"; then continue; fi
    if [ ! -d "$tree" ]; then echo "refuse prior_evidence_type"; return 70; fi
    bad=$(find "$tree" \( -type l -o ! \( -type f -o -type d \) -o ! -uid "$uid" \
      -o \( ! -gid "$gid" ! -gid "$group" \) \) -print -quit) || bad=unreadable
    if [ -n "$bad" ]; then echo "refuse prior_evidence_custody:$src"; return 70; fi
  done
  if absent "$root"; then mkdir -m 0700 -- "$root" || { echo "refuse archive_root_create"; return 70; }; fi
  if [ ! -d "$root" ] || [ -L "$root" ] || [ "$(stat -c '%u:%g %a' -- "$root")" != "$uid:$gid 700" ]; then
    echo "refuse archive_root_custody"
    return 70
  fi
  stage=$(mktemp -d -- "$root/.staging-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX") || { echo "refuse archive_stage"; return 70; }
  for src in state log; do
    if [ "$src" = state ]; then bad=$state; else bad=$logdir; fi
    if absent "$bad"; then continue; fi
    if ! cp -a -- "$bad" "$stage/$src" || ! diff -r -q --no-dereference -- "$bad" "$stage/$src" >/dev/null; then
      echo "refuse archive_copy_failed:$src (originals untouched, $stage left hidden)"
      return 70
    fi
  done
  if ! (cd -- "$stage" && find . -type f ! -path ./.ARCHIVE.sha256 -exec sha256sum {} + | sort) > "$stage/.ARCHIVE.sha256" \
    || ! chmod 0400 -- "$stage/.ARCHIVE.sha256" \
    || ! (cd -- "$stage" && sha256sum -c --quiet .ARCHIVE.sha256) || ! sync; then
    echo "refuse archive_manifest_failed (originals untouched, $stage left hidden)"
    return 70
  fi
  dest="$root/${stage##*/.staging-}"
  if ! absent "$dest" || ! mv -T -- "$stage" "$dest" || ! sync; then
    echo "refuse archive_publish_failed (originals untouched)"
    return 70
  fi
  archived_to=$dest
  archive_manifest_sha256=$(sha256sum < "$dest/.ARCHIVE.sha256" | cut -c1-64)
  if ! rm -rf -- "$state" "$logdir"; then
    echo "refuse prior_evidence_remove_failed (archived at $dest)"
    return 70
  fi
  echo "pass prior_evidence_archived=$dest manifest_sha256=$archive_manifest_sha256"
}
# END archive_prior_evidence
# take BUNDLE_NAME DESTINATION MODE SHA256 MAX_BYTES
take() {
  take_owner_file "$BUNDLE/$1" "$2" "$5" "$4" "$3"
  [ "$(stat -c '%u:%g %a %h %F' -- "$2")" = "0:0 ${3#0} 1 regular file" ]
}
write_new() {
  ( set -C; cat > "$1" )
  created+=("$1")
  chmod 0644 -- "$1"
}

created=()
installed=0
staged=0
published=0
mirror=''
before=''
# BEGIN finish
# published: from the moment before the link is made. A card may have run then, whatever is
# left of the drop-in now, so only the grant goes, marker first. The state, the logs, the timer and the
# boot cleanup stay, and the timer's service settles a running card and cleans up.
finish() {
  local rc=$? i
  set +e
  if [ "$rc" -eq 0 ] && [ "$installed" != 1 ]; then rc=70; fi  # a signal arrives here with rc 0
  trap '' PIPE HUP INT TERM
  if [ "$rc" -ne 0 ]; then
    # nothing is printed before the grant is gone: nobody may be reading
    if [ "$published" != 0 ]; then
      if [ -d "$STATE" ] && [ ! -L "$STATE" ] && [ ! -L "$STATE/expired" ]; then ( : >> "$STATE/expired" ); fi
      rm -f -- "$SUDOERS"
    fi
    if [ "$staged" = 1 ]; then rm -f -- "$STAGE"; fi
    echo "rollback rc=$rc"
    if [ "$published" != 0 ]; then
      if [ ! -f "$STATE/expired" ] || [ -L "$STATE/expired" ]; then echo "refuse revoke_marker"; fi
      echo session2_grant=install_interrupted_after_publish
      systemctl start --no-block -- @@TIMER_SERVICE@@ >/dev/null 2>&1 || echo "cleanup=at_expiry"
    else
      systemctl stop -- @@TIMER_UNIT@@ >/dev/null 2>&1
      systemctl disable -- @@BOOT_UNIT@@ >/dev/null 2>&1
      for ((i = ${#created[@]} - 1; i >= 0; i--)); do rm -rf -- "${created[i]}"; done
      systemctl daemon-reload >/dev/null 2>&1
    fi
    if visudo -c -q >/dev/null 2>&1; then echo visudo_after_rollback=pass; else echo visudo_after_rollback=FAIL; fi
    if [ -n "$before" ]; then
      if [ "$before" = "$(snap)" ]; then echo sudoers_d=unchanged; else echo sudoers_d=CHANGED; rc=72; fi
    fi
  fi
  if [ -n "$mirror" ]; then rm -rf -- "$mirror"; fi
  exit "$rc"
}
# END finish
trap finish EXIT

echo "step baseline"
before=$(snap)
main_before=$(sha256sum < /etc/sudoers)
visudo -c -q
[ "$(stat -c '%u:%g %a %F' /etc/sudoers)" = "0:0 440 regular file" ]
[ "$(stat -c '%u:%g %F' /etc/sudoers.d)" = "0:0 directory" ]
[ $((8#$(stat -c '%a' /etc/sudoers.d) & 8#022)) -eq 0 ]
[ "$(grep -c -E '^[[:space:]]*[@#]include' /etc/sudoers)" = 1 ]
grep -q -x -E '[@#]includedir /etc/sudoers[.]d' /etc/sudoers
base_routes=$(routes)
baseline_routes_ok "$base_routes" || { echo "refuse baseline_passwordless_route"; exit 70; }
if runuser -u "$OWNER_LOGIN" -- /usr/bin/sudo -n -k -- /usr/bin/true >/dev/null 2>&1; then
  echo "refuse baseline_true_allowed"
  exit 70
fi
echo "pass baseline sudoers_d_sha256=$(printf '%s\n' "$before" | sha256sum | cut -c1-64)"

echo "step prior_evidence"
# The timer and the service of an earlier grant have the same names. If systemd still holds
# them, the old time or a waiting try would end this grant. 5: there is no such unit.
for unit in @@TIMER_UNIT@@ @@TIMER_SERVICE@@; do
  systemctl stop -- "$unit" 2>/dev/null || [ "$?" -eq 5 ]
done
archived_to=''
archive_manifest_sha256=''
archive_prior_evidence "$STATE" "$LOGDIR" '@@ARCHIVE_ROOT@@' "$SUDOERS" 0 0 "$OWNER_GID"
absent "$STATE"
absent "$LOGDIR"

echo "step custody"
mkdir -m 0755 -- "$LIBEXEC"
created+=("$LIBEXEC")
mkdir -m 0700 -- "$PRIVATE"
mkdir -m 0700 -- "$STATE"
created+=("$STATE")
mkdir -m 0700 -- "$REVIEW" "$STATE/exec"
mkdir -m 0750 -- "$LOGDIR"
created+=("$LOGDIR")
chown "root:$OWNER_GID" -- "$LOGDIR"
take session2-runner "$RUNNER" 0755 "$RUNNER_SHA256" @@MAX_BUNDLE_FILE@@
take session2_runner.py "$PY" 0600 "$PY_SHA256" @@MAX_BUNDLE_FILE@@
take session2-plan.v2.json "$PLAN" 0600 "$PLAN_SHA256" @@MAX_PLAN@@
for entry in "${REVIEW_CARDS[@]}"; do
  take "review/${entry%% *}.sh" "$REVIEW/${entry%% *}.sh" 0600 "${entry#* }" @@MAX_CARD@@
done
# Every plan input, checked against the plan: the plan cards read only these copies.
mkdir -m 0700 -- "$INPUTS_DIR"
created+=("$INPUTS_DIR")
mkdir -m 0700 -- "$LARGE_DIR"
created+=("$LARGE_DIR")
for entry in "${PLAN_INPUTS[@]}"; do
  read -r name sha size dest <<< "$entry"
  take "inputs/$name" "$dest" 0400 "$sha" "$size"
  [ "$(stat -c %s -- "$dest")" = "$size" ]
  echo "pass input:$name"
done
( set -C; printf '%s\n' '@@STATE_INIT_JSON@@' > "$STATE/state.json" )
sha_is "$STATE_INIT_SHA256" "$STATE/state.json"
# The pinned drop-in digest that each review card's Session 2 trap reads.
( set -C; printf '%s\n' "$SUDOERS_SHA256" > "$STATE/grant.sha256" )
chmod 0400 -- "$STATE/grant.sha256"
[ "$(stat -c '%u:%g %a %h %s' -- "$STATE/grant.sha256")" = "0:0 400 1 65" ]
[ "$(stat -c '%u:%g %a' -- "$STATE")" = "0:0 700" ]
if [ -n "$archived_to" ]; then
  printf '{"archive":"%s","archive_manifest_sha256":"%s","card_id":"S6-session2-grant-install","event":"install_archived_prior_evidence"}\n' \
    "$archived_to" "$archive_manifest_sha256" > "$STATE/audit.jsonl"
fi
( set -C; : > "$CARDS_LOG" )
chown "root:$OWNER_GID" -- "$CARDS_LOG"
chmod 0640 -- "$CARDS_LOG"

echo "step units"
ttl_ok  # again: copying large inputs takes time
now=$(date +%s)
remaining=$((EXPIRES - now))
up=$(cut -d. -f1 /proc/uptime)
if [ $((EXPIRES_BOOTTIME - up)) -lt "$remaining" ]; then remaining=$((EXPIRES_BOOTTIME - up)); fi
[ "$remaining" -gt 60 ] && [ "$remaining" -le "$MAX_TTL" ]
write_new "$TIMER_SERVICE" <<'UNIT_EOF'
@@TIMER_SERVICE_TEXT@@UNIT_EOF
write_new "$TIMER_UNIT" <<UNIT_EOF
[Unit]
Description=Arxcovo Step 6 Session 2 grant expiry timer (monotonic)

[Timer]
OnActiveSec=${remaining}s
AccuracySec=1s
RemainAfterElapse=no
Unit=@@TIMER_SERVICE@@
UNIT_EOF
write_new "$BOOT_UNIT" <<'UNIT_EOF'
@@BOOT_UNIT_TEXT@@UNIT_EOF
systemctl daemon-reload
systemctl enable -- @@BOOT_UNIT@@
created+=("$BOOT_WANTS")
[ "$(systemctl is-enabled -- @@BOOT_UNIT@@)" = enabled ]
systemctl start -- @@TIMER_UNIT@@
[ "$(systemctl is-active -- @@TIMER_UNIT@@)" = active ]

echo "step stage"
absent "$SUDOERS"
absent "$STAGE"
( set -C; cat > "$STAGE" ) <<'SUDOERS_EOF'
@@SUDOERS_TEXT@@SUDOERS_EOF
staged=1
chown root:root -- "$STAGE"
chmod 0440 -- "$STAGE"
[ "$(stat -c '%u:%g %a %h %F' -- "$STAGE")" = "0:0 440 1 regular file" ]
sha_is "$SUDOERS_SHA256" "$STAGE"
visudo -c -q -f "$STAGE"

echo "step mirror"
mirror=$(mktemp -d /run/arx-session2-mirror.XXXXXX)
cp -a -- /etc/sudoers "$mirror/sudoers"
cp -a -- /etc/sudoers.d "$mirror/sudoers.d"
rm -f -- "$mirror/sudoers.d/${STAGE##*/}"
cp -a -- "$STAGE" "$mirror/sudoers.d/${SUDOERS##*/}"
sed -i -E "s|^([@#]includedir) /etc/sudoers[.]d\$|\\1 $mirror/sudoers.d|" "$mirror/sudoers"
[ "$(grep -c -x -F -e "@includedir $mirror/sudoers.d" -e "#includedir $mirror/sudoers.d" "$mirror/sudoers")" = 1 ]
visudo -c -q -f "$mirror/sudoers"
rm -rf -- "$mirror"
mirror=''
[ "$(sha256sum < /etc/sudoers)" = "$main_before" ]
[ "$before" = "$(snap | without "${STAGE##*/} f 0:0 440 $SUDOERS_SIZE" "$SUDOERS_SHA256  $STAGE")" ]

echo "step publish"
published=1  # before the link: from here on nothing the grant may have written is deleted
ln -T -- "$STAGE" "$SUDOERS"
rm -- "$STAGE"
staged=0
[ "$(stat -c '%u:%g %a %h %F' -- "$SUDOERS")" = "0:0 440 1 regular file" ]
sha_is "$SUDOERS_SHA256" "$SUDOERS"
visudo -c -q -f "$SUDOERS"
visudo -c -q

echo "step effective"
only_session2_added "$base_routes" || { echo "refuse effective_passwordless_routes"; exit 70; }
echo "pass passwordless_routes=only_session2_added"
both_apply || exit 70
if runuser -u "$OWNER_LOGIN" -- /usr/bin/sudo -n -k -- /usr/bin/true >/dev/null 2>&1; then
  echo "refuse true_allowed"
  exit 70
fi
echo "pass denied:/usr/bin/true"

echo "step sudoers_d"
if [ "$before" != "$(snap | without "${SUDOERS##*/} f 0:0 440 $SUDOERS_SIZE" "$SUDOERS_SHA256  $SUDOERS")" ]; then
  echo sudoers_d=UNEXPECTED
  exit 72
fi
echo sudoers_d=only_session2_added
echo "session2_grant=installed shape=@@SHAPE@@ expires_utc_epoch=$EXPIRES timer_remaining_s=$remaining"
installed=1
"""

REVOKE_TEMPLATE = r"""#!/usr/bin/bash
# S6-session2-grant-revoke: standalone Path A fallback that revokes the Step 6
# Session 2 runner grant (ADR 0093 amendments 2026-12-21 and 2026-12-24). The runner revokes on
# its own after the last card, on any failure, at expiry and after a reboot;
# this card is for when the runner cannot. Unverified on real hardware.
#
#   bash S6-session2-grant-revoke.sh --check   non-root, changes nothing
#   Path A loader, once, as root, no arguments  revokes and cleans up
set -euo pipefail
umask 077
export LC_ALL=C PATH=/usr/bin

readonly OWNER_LOGIN='@@OWNER_LOGIN@@'
readonly RUNNER='@@RUNNER_PATH@@'
readonly LIBEXEC='@@LIBEXEC_DIR@@'
readonly STATE='@@STATE_DIR@@'
readonly REVIEW='@@REVIEW_DIR@@'
readonly INPUTS_DIR='@@INPUTS_DIR@@'
readonly LARGE_DIR='@@LARGE_DIR@@'
readonly SUDOERS='@@SUDOERS_PATH@@'
readonly STAGE='@@STAGE_PATH@@'
readonly TIMER_UNIT='/run/systemd/system/@@TIMER_UNIT@@'
readonly TIMER_SERVICE='/run/systemd/system/@@TIMER_SERVICE@@'
readonly BOOT_UNIT='/etc/systemd/system/@@BOOT_UNIT@@'
readonly BOOT_WANTS='/etc/systemd/system/local-fs.target.wants/@@BOOT_UNIT@@'

refusals=0
verdict() {
  local name=$1
  shift
  if "$@" >/dev/null 2>&1; then echo "pass $name"; else echo "refuse $name"; refusals=$((refusals + 1)); fi
}
# NAME could not be looked at. A --check without root says so and goes on; root refuses.
not_seen() { case $(id -u) in 0 | '') verdict "$1" false ;; *) echo "unknown $1 (root only)" ;; esac; }
present() { [ -e "$1" ] || [ -L "$1" ]; }
report() { if present "$1"; then echo "pass present:$1"; else echo "pass absent:$1"; fi; }

if [ "${1-}" = --check ]; then
  [ "$#" -eq 1 ] || { echo "refuse usage"; exit 64; }
  for tool in /usr/bin/visudo /usr/bin/systemctl /usr/bin/runuser /usr/bin/sudo; do
    verdict "tool:${tool##*/}" test -x "$tool"
  done
  if [ -r /etc/sudoers.d ] && [ -x /etc/sudoers.d ]; then report "$SUDOERS"; else not_seen grant; fi
  for path in "$TIMER_UNIT" "$TIMER_SERVICE" "$BOOT_UNIT" "$BOOT_WANTS" "$LIBEXEC" "$INPUTS_DIR" "$LARGE_DIR"; do report "$path"; done
  if [ "$refusals" -eq 0 ]; then exit 0; fi
  exit 1
fi
[ "$#" -eq 0 ] || { echo "refuse usage"; exit 64; }
[ "$(id -u)" = 0 ] || { echo "refuse not_root"; exit 70; }

snap() {
  find /etc/sudoers.d -mindepth 1 -printf '%f %y %U:%G %m %s\n' | sort
  find /etc/sudoers.d -type f -exec sha256sum {} + | sort
}
others() { awk -v a="$SUDOERS" -v b="$STAGE" '$1 != "arxcovo-session2" && $1 != ".arxcovo-session2-stage" && $2 != a && $2 != b'; }
@@LOG_CAPACITY@@
# The grant goes first. No step before or during the removal may stop it: not a
# full disk or /run, not low memory, not a card that hangs, not an unread pipe.
trap '' PIPE
incomplete=0
step() { "$@" || { echo "incomplete $1"; incomplete=1; }; }
before=$(snap | others) || before=unreadable
marker=absent_state
if [ -d "$STATE" ] && [ ! -L "$STATE" ]; then
  marker=failed
  if [ ! -L "$STATE/expired" ] && { [ ! -e "$STATE/expired" ] || [ -f "$STATE/expired" ]; } &&
    ( : >> "$STATE/expired" ) 2>/dev/null; then marker=written; fi
elif present "$STATE"; then
  marker=failed
fi
step rm -f -- "$SUDOERS" "$STAGE"
if [ "$marker" = failed ]; then echo "incomplete revoke_marker"; incomplete=1; fi
log_capacity
# As the runner does: while a card may still run that nobody has settled, only the grant
# goes. No readable record counts as a card; no state directory means none was started.
settled=1
if present "$STATE"; then
  settled=0
  if [ ! -L "$STATE" ]; then
    case "$(cat -- "$STATE/state.json" 2>/dev/null)" in *'"in_flight":null'*) settled=1 ;; esac
  fi
fi
if [ "$settled" = 1 ]; then
  systemctl stop -- @@TIMER_UNIT@@ >/dev/null 2>&1 || true
  systemctl disable -- @@BOOT_UNIT@@ >/dev/null 2>&1 || true
  step rm -f -- "$TIMER_UNIT" "$TIMER_SERVICE" "$BOOT_UNIT" "$BOOT_WANTS"
  step systemctl daemon-reload
  step rm -rf -- "$LIBEXEC" "$INPUTS_DIR" "$LARGE_DIR"
  if [ -d "$STATE" ]; then step rm -rf -- "$REVIEW" "$STATE/exec"; fi
else
  echo "incomplete card_in_flight: the timer's service settles it and cleans up; a reboot does too"
  incomplete=1
  systemctl start --no-block -- @@TIMER_SERVICE@@ >/dev/null 2>&1 || true
fi
step visudo -c -q
for path in "$SUDOERS" "$STAGE" "$TIMER_UNIT" "$TIMER_SERVICE" "$BOOT_UNIT" "$BOOT_WANTS" "$LIBEXEC" "$INPUTS_DIR" "$LARGE_DIR"; do
  if present "$path"; then
    if [ "$settled" = 1 ] || [ "$path" = "$SUDOERS" ] || [ "$path" = "$STAGE" ]; then echo "refuse leftover:$path"; fi
    incomplete=1
  fi
done
case "$(sudo -l -U "$OWNER_LOGIN" 2>&1 || true)" in
  *"$RUNNER"*) echo "refuse runner_still_allowed"; exit 71 ;;
esac
if runuser -u "$OWNER_LOGIN" -- /usr/bin/sudo -n -k -- /usr/bin/true >/dev/null 2>&1; then
  echo "refuse true_allowed"
  exit 71
fi
if [ "$before" = "$(snap)" ]; then echo sudoers_d=only_session2_removed; else echo sudoers_d=CHANGED; exit 72; fi
if [ "$incomplete" -ne 0 ]; then echo session2_grant=revoke_incomplete; exit 71; fi
echo session2_grant=revoked
"""


def _fill(template, values):
    out = template
    for key, value in values.items():
        out = out.replace(f"@@{key}@@", value)
    leftover = re.search(r"@@[A-Z0-9_]+@@", out)
    if leftover:
        raise RenderError(f"unfilled placeholder {leftover.group(0)}")
    return out.encode("ascii")


def _check_pins(plan, plan_bytes, pins):
    if not isinstance(pins, dict) or pins.get("schema") != PINS_SCHEMA:
        raise RenderError(f"pins schema must be {PINS_SCHEMA}")
    expected = {
        "plan_sha256": sha256_hex(plan_bytes),
        "boot_id": plan.boot_id,
        "expires_utc_epoch": plan.expires_utc_epoch,
        "expires_boottime_s": plan.expires_boottime_s,
        "paths": dict(plan.paths),
        "python_exe": schema.PYTHON_EXE,
    }
    for key, value in expected.items():
        if pins.get(key) != value:
            raise RenderError(f"pins {key} does not match the plan")
    for key in ("runner_sha256", "python_sha256"):
        if not re.fullmatch(r"[0-9a-f]{64}", str(pins.get(key, ""))):
            raise RenderError(f"pins {key} must be 64 lower-case hex digits")


def _common_values(plan):
    return {
        "OWNER_LOGIN": schema.validate_owner_login(plan.owner_login),
        "RUNNER_PATH": plan.runner_path,
        "LIBEXEC_DIR": plan.runner_path.rsplit("/", 1)[0],
        "STATE_DIR": plan.state_dir,
        "ARCHIVE_ROOT": plan.state_dir + "-archive",
        "REVIEW_DIR": plan.review_dir,
        "INPUTS_DIR": plan.inputs_dir,
        "LARGE_DIR": plan.large_dir,
        "SUDOERS_PATH": plan.sudoers_path,
        "STAGE_PATH": plan.sudoers_path.rsplit("/", 1)[0] + "/" + STAGE_NAME,
        "TIMER_UNIT": runner.TIMER_UNIT,
        "TIMER_SERVICE": runner.TIMER_SERVICE,
        "BOOT_UNIT": runner.BOOT_UNIT,
    }


def render_install_card(plan, plan_bytes, pins, sudoers):
    plan_sha = sha256_hex(plan_bytes)
    state_init = runner.encode_state(runner.initial_state(plan_sha, sha256_hex(sudoers)))
    state_json = state_init.decode("ascii").rstrip("\n")
    if "'" in state_json:
        raise RenderError("state JSON must not contain single quotes")
    timer_wait = schema.max_card_runtime(plan) + TIMER_EXTRA_SECONDS
    service, boot = _unit_texts(plan, plan_sha, timer_wait)
    private_dir = plan.python_path.rsplit("/", 1)[0]
    if plan.plan_path.rsplit("/", 1)[0] != private_dir:
        raise RenderError("plan and runner must share the private directory")
    values = _common_values(plan)
    values.update({
        "OWNER_UID": str(plan.owner_uid),
        "OWNER_GID": str(plan.owner_gid),
        "BOOT_ID": plan.boot_id,
        "SHAPE": plan.shape,
        "ISSUED": str(plan.issued_utc_epoch),
        "EXPIRES": str(plan.expires_utc_epoch),
        "ISSUED_BOOTTIME": str(plan.issued_boottime_s),
        "EXPIRES_BOOTTIME": str(plan.expires_boottime_s),
        "TAKE_OWNER_FILE": shared.framed("take_owner_file"),
        "MAX_BUNDLE_FILE": str(MAX_BUNDLE_FILE_BYTES),
        "MAX_PLAN": str(schema.MAX_PLAN_BYTES),
        "MAX_CARD": str(schema.MAX_CARD_BYTES),
        "INPUT_LINES": "\n".join(f"  '{entry.name} {entry.sha256} {entry.size} {entry.path}'"
                                 for entry in plan.inputs),
        "MAX_TTL": str(schema.MAX_TTL_SECONDS),
        "MACHINE_ID_SHA256": plan.machine_id_sha256,
        "BUNDLE_DIR": plan.bundle_dir,
        "PRIVATE_DIR": private_dir,
        "PYTHON_PATH": plan.python_path,
        "PLAN_PATH": plan.plan_path,
        "LOG_DIR": plan.cards_log_path.rsplit("/", 1)[0],
        "CARDS_LOG": plan.cards_log_path,
        "RUNNER_SHA256": pins["runner_sha256"],
        "PY_SHA256": pins["python_sha256"],
        "PLAN_SHA256": plan_sha,
        "SUDOERS_SHA256": sha256_hex(sudoers),
        "SUDOERS_SIZE": str(len(sudoers)),
        "STATE_INIT_SHA256": sha256_hex(state_init),
        "STATE_INIT_JSON": state_json,
        "REVIEW_CARD_LINES": "\n".join(f"  '{card.id} {card.review_sha256}'"
                                       for card in plan.cards),
        "TIMER_SERVICE_TEXT": service,
        "BOOT_UNIT_TEXT": boot,
        "SUDOERS_TEXT": sudoers.decode("ascii"),
        "ARXD_STATUS_COMMAND": ARXD_STATUS_COMMAND,
        "SUDO_LINES": schema.SUDO_LINES_KNOWN if plan.known_rules else schema.SUDO_LINES,
        "KNOWN_RULES": "".join(line + "\n" for line in plan.known_rules),
        "KNOWN_FILE_LINES": "\n".join(f"  '{' '.join(entry)}'" for entry in plan.known_files),
    })
    return _fill(INSTALL_TEMPLATE, values)


def render_revoke_card(plan):
    values = _common_values(plan)
    values["LOG_CAPACITY"] = shared.framed("log_capacity")
    return _fill(REVOKE_TEMPLATE, values)


def check_cards(plan, cards):
    """Every review card is the plan's and passes the text check the runner
    repeats as root; every input is read by at least one of them."""
    if set(cards) != {card.id for card in plan.cards}:
        raise RenderError(f"review cards must be exactly {[card.id for card in plan.cards]}")
    for card in plan.cards:
        if sha256_hex(cards[card.id]) != card.review_sha256:
            raise RenderError(f"{card.id}: review copy differs from the plan")
        schema.check_card_text(cards[card.id], card, plan)
    needed = schema.time_needed(cards, plan)
    if needed > plan.expires_utc_epoch - plan.issued_utc_epoch:
        raise RenderError(f"the cards and their deadlines need {needed} s, more than the grant")
    text = b"\n".join(cards.values()).decode("ascii")
    for entry in plan.inputs:
        if not re.search(re.escape(entry.path) + r"(?![A-Za-z0-9._-])", text):
            raise RenderError(f"input {entry.name} is read by no card")


# ---- What the owner reads: always generated, never typed by hand ----

HOSTILE_NOTICE = (
    "What reviewers read from this host has passed through the owner login. A hostile program "
    "there can falsify it and so mislead a later approval. It can also start the next card early, "
    "take a card's output or end the grant. The runner starts no card whose text differs from this "
    "plan, apart from its one-time number, boot ID and issue time, and the only input copies in "
    "root custody are the ones listed here.")


def _count(number, word):
    return f"{number} {word}" + ("" if number == 1 else "s")


def approval_overview():
    """The approval counts, derived from the shape and recovery tables."""
    shapes = tuple(schema.SHAPES)
    lines = ["PROPOSED, needs the owner's decision.", ""]
    total = sum(len(schema.SHAPES[name].cards) for name in shapes)
    lines.append(f"{_count(len(shapes), 'approval')} for {_count(total, 'root card')}, "
                 "one approval per grant:")
    for name in shapes:
        shape = schema.SHAPES[name]
        lines.append(f"  {name}, {shape.title}: {_count(len(shape.cards), 'card')}")
    lines += ["", f"{_count(len(schema.RECOVERY_CARDS), 'prepared recovery card')}, each with its "
              "own approval if it is needed:"]
    lines += [f"  {card}: {does}" for card, does in schema.RECOVERY_CARDS.items()]
    lines.append(f"  {schema.REVOKE_CARD}: remove a grant if the runner cannot")
    return "\n".join(lines) + "\n"


def render_approval(plan, plan_sha):
    """The text for one approval, generated from the plan and its shape."""
    shape = schema.SHAPES[plan.shape]
    last = plan.expires_utc_epoch - plan.issued_utc_epoch
    lines = ["PROPOSED, needs the owner's decision.", "",
             f"Grant {plan.shape}: {shape.title}. 1 approval, {_count(len(plan.cards), 'root card')}, "
             "in this order:"]
    does = {card.id: card.does for card in shape.cards}
    for number, card in enumerate(plan.cards, 1):
        lines.append(f"  {number}. {card.id}: {does[card.id]} "
                     f"(at most {card.max_runtime_seconds} s; if it fails: {card.recovery_card})")
    if plan.continuation:
        lines.append(f"  Already done in an earlier grant: {', '.join(plan.continuation[1])}")
    lines += ["", f"No card starts later than {last} s after the plan was written "
              f"(UTC second {plan.expires_utc_epoch}), on this boot only.",
              f"Inputs copied into root custody and checked: {len(plan.inputs)}"]
    lines += [f"  {entry.name}: {entry.size} bytes, SHA-256 {entry.sha256}" for entry in plan.inputs]
    if plan.known_rules:
        lines += ["", "Passwordless sudo rules this login already has. They were there before; this "
                  "grant does not create them. The install card refuses if one line is more, less or "
                  "different:", *plan.known_rules,
                  "Files behind these rules. The install card refuses if one has changed or if "
                  "anyone but root can change it:"]
        lines += [f"  {name}{'' if name == path else f' -> {path}'}: SHA-256 {sha256}"
                  for name, path, sha256 in plan.known_files]
    lines += ["", *shape.notices, HOSTILE_NOTICE, "",
              f"Plan SHA-256: {plan_sha}",
              f"Reviewed evidence SHA-256: {plan.reviewed_evidence_sha256}"]
    lines += [f"{card.id} SHA-256: {card.review_sha256}" for card in plan.cards]
    return ("\n".join(lines) + "\n").encode("ascii")


def render_all(plan_bytes, pins, cards):
    plan = schema.load_plan(plan_bytes, production=True)
    _check_pins(plan, plan_bytes, pins)
    check_cards(plan, cards)
    for name in UNIT_NAMES:
        if name.startswith("arxcovo-") or name.startswith("arxd"):
            raise RenderError(f"unit {name} would collide with arxd or S6 unit checks")
    sudoers = render_sudoers(plan, pins["runner_sha256"])
    files = {
        "arxcovo-session2.sudoers": sudoers,
        "S6-session2-grant-install.sh": render_install_card(plan, plan_bytes, pins, sudoers),
        "S6-session2-grant-revoke.sh": render_revoke_card(plan),
        "approval.txt": render_approval(plan, sha256_hex(plan_bytes)),
        # The static trap line each review card uses instead of STANDARD_TRAP.
        # It depends on no pin, so applying it before the build cannot form a cycle.
        "session2-review-trap.txt": (SESSION2_TRAP + "\n").encode("ascii"),
    }
    manifest = {"schema": MANIFEST_SCHEMA, "plan_sha256": sha256_hex(plan_bytes),
                "runner_sha256": pins["runner_sha256"],
                "files": {name: sha256_hex(data) for name, data in sorted(files.items())}}
    files["render-manifest.v1.json"] = (json.dumps(manifest, sort_keys=True, indent=2)
                                        + "\n").encode("ascii")
    return files


# ---- Babysitter point 1: sudoers checks inside Session 2 review cards ----

ENVELOPE_LINES = frozenset({
    "find /etc/sudoers.d -mindepth 1 -printf '%f %y %U:%G %m %s\\n' | sort",
    "find /etc/sudoers.d -type f -exec sha256sum {} + | sort",
    "before=$(snap)",
})
# The standard trap refuses any difference, so it would fail a card that was
# running when the grant expired or was revoked. Each Session 2 review card
# replaces it with SESSION2_TRAP. The trap is static: it reads the pinned
# drop-in digest at exit from GRANT_DIGEST_PATH, which the install card writes
# (root:root 0400, one link, 65 bytes) inside the root 0700 state directory.
# So review cards, the plan, the runner ELF, the drop-in and the install card
# pin each other in one direction only. Before must hold exactly the pinned
# drop-in; after may equal before, or before minus exactly that drop-in. A
# missing or loose digest file, or anything else, exits 72.
STANDARD_TRAP = ("trap 'rc=$?; if [ \"$before\" = \"$(snap)\" ]; then echo sudoers_d=unchanged; "
                 "else echo sudoers_d=CHANGED; rc=72; fi; exit $rc' EXIT")
GRANT_DIGEST_PATH = schema.PRODUCTION_PATHS["state_dir"] + "/grant.sha256"
SESSION2_TRAP = (
    "trap 'rc=$?; after=$(snap); gd=" + schema.PRODUCTION_PATHS["state_dir"] + "; gf=$gd/grant.sha256; gs=; "
    "if [ -d \"$gd\" ] && [ ! -L \"$gd\" ] && [ \"$(stat -c \"%u:%g %a\" -- \"$gd\")\" = \"0:0 700\" ] "
    "&& [ -f \"$gf\" ] && [ ! -L \"$gf\" ] && [ \"$(stat -c \"%u:%g %a %h %s\" -- \"$gf\")\" = \"0:0 400 1 65\" ]; "
    "then gs=$(cat -- \"$gf\") || gs=; fi; "
    "g2=\"$gs  /etc/sudoers.d/arxcovo-session2\"; "
    "g1=$(printf \"%s\\n\" \"$before\" | grep -x -E \"arxcovo-session2 f 0:0 440 [0-9]+\" || true); "
    "if ! printf \"%s\" \"$gs\" | grep -q -x -E \"[0-9a-f]{64}\" "
    "|| [ \"$(printf \"%s\\n\" \"$gs\" | /usr/bin/sha256sum | cut -c1-64)\" "
    "!= \"$(/usr/bin/sha256sum < \"$gf\" | cut -c1-64)\" ] "
    "|| [ \"$(printf \"%s\\n\" \"$before\" | grep -c -x -F -e \"$g2\")\" != 1 ] "
    "|| [ \"$(printf \"%s\\n\" \"$g1\" | grep -c .)\" != 1 ]; "
    "then echo sudoers_d=GRANT_MISSING; rc=72; "
    "elif [ \"$before\" = \"$after\" ]; then echo sudoers_d=unchanged; "
    "elif [ \"$(printf \"%s\\n\" \"$before\" | grep -v -x -F -e \"$g1\" -e \"$g2\")\" = \"$after\" ]; "
    "then echo sudoers_d=session2_grant_revoked; "
    "else echo sudoers_d=CHANGED; rc=72; fi; exit $rc' EXIT")

_SUDOERS_PATTERNS = (
    ("sudoers.d", re.compile(r"/etc/sudoers\.d")),
    ("sudo -l", re.compile(r"\bsudo\b[^|;&\n]*\s(?:-[A-Za-z]*l[A-Za-z]*|--list)\b")),
    ("arxcovo-sentinel", re.compile(r"arxcovo-sentinel")),
    ("sudoers", re.compile(r"sudoers", re.IGNORECASE)),
    ("visudo", re.compile(r"\bvisudo\b")),
)


def audit_cards_sudoers_checks(card_paths):
    """Classify every sudoers-related line in each Session 2 review card.

    `compatible`: the `snap` body, `before=$(snap)` and an already rendered
    `SESSION2_TRAP`. `flagged`: every other
    matching line. The standard before/after trap is flagged with
    `adjustment: session2_trap`: the grant can be revoked while a card runs,
    so the re-audit replaces it with `SESSION2_TRAP`, which accepts only the
    pinned drop-in being present before and present or absent after. Other
    flagged lines are changed during the Sentinel re-audit to accept the single
    pinned `arxcovo-session2` digest and still refuse any other entry.
    `comments`: comment-only lines, listed for context.
    """
    report = {}
    for path in card_paths:
        text = Path(path).read_bytes().decode("utf-8", "replace")
        entry = {"compatible": [], "flagged": [], "comments": []}
        for number, line in enumerate(text.splitlines(), 1):
            hits = [name for name, rx in _SUDOERS_PATTERNS if rx.search(line)]
            stripped = line.strip()
            if stripped == "before=$(snap)":
                entry["compatible"].append({"line": number, "text": stripped})
                continue
            if not hits:
                continue
            item = {"line": number, "text": stripped, "patterns": hits}
            if stripped == STANDARD_TRAP:
                entry["flagged"].append(dict(item, adjustment="session2_trap"))
            elif stripped in ENVELOPE_LINES or stripped == SESSION2_TRAP:
                entry["compatible"].append(item)
            elif stripped.startswith("#"):
                entry["comments"].append(item)
            else:
                entry["flagged"].append(item)
        report[str(path)] = entry
    return {"cards": report,
            "flagged_total": sum(len(v["flagged"]) for v in report.values())}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    render = sub.add_parser("render")
    render.add_argument("--plan", required=True)
    render.add_argument("--pins", required=True)
    render.add_argument("--cards", required=True, help="directory with <card-id>.sh")
    render.add_argument("--out", required=True)
    audit = sub.add_parser("audit-cards")
    audit.add_argument("cards", nargs="+")
    sub.add_parser("review-trap", help="print the static Session 2 review-card trap line")
    args = parser.parse_args(argv)
    if args.command == "review-trap":
        sys.stdout.write(SESSION2_TRAP + "\n")
        return 0
    if args.command == "audit-cards":
        result = audit_cards_sudoers_checks(args.cards)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 1 if result["flagged_total"] else 0
    try:
        plan_bytes = Path(args.plan).read_bytes()
        pins = json.loads(Path(args.pins).read_text(encoding="ascii"))
        cards = {}
        for path in sorted(Path(args.cards).iterdir()):
            if path.suffix != ".sh" or path.is_symlink() or not path.is_file():
                raise RenderError(f"--cards holds something else than <card-id>.sh files: {path.name}")
            cards[path.stem] = path.read_bytes()
        files = render_all(plan_bytes, pins, cards)
        out = Path(args.out)
        out.mkdir(mode=0o700)
        for name, data in files.items():
            (out / name).write_bytes(data)
    except (RenderError, schema.PlanError, OSError, ValueError) as exc:
        print(f"refuse: {exc}", file=sys.stderr)
        return 1
    for name, data in sorted(files.items()):
        print(f"{hashlib.sha256(data).hexdigest()}  {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
