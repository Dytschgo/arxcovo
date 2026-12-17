#!/bin/bash
# Installed paths belong only to this fresh disposable runner.
set -Eeuo pipefail
guest=/var/lib/arxcovo/guest
diagnose() {
    echo "::error::Confinement check failed at line $1" >&2
    systemctl status --no-pager --full arxcovo-guest-publisher.{service,socket} || true
    journalctl -b -n 40 --no-pager -u arxcovo-guest-publisher.service -u arxcovo-guest-publisher.socket || true
}
trap 'diagnose "$LINENO"' ERR
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $EUID == 0 ]]
[[ $(cat /proc/1/comm) == systemd ]]
cd "$(dirname "$0")/.."
for name in /var/lib/arxcovo /etc/arxcovo /usr/local/libexec/arxcovo /run/arxcovo /srv/test /srv/outer /srv/arxcovo-guest-observe /usr/lib/arxcovo /etc/systemd/system/arxcovo-guest-publisher.{service,socket}; do
    if [[ -e $name || -L $name ]]; then
        echo "::error::Disposable runner path already exists $name"
        exit 1
    fi
done
install -d -m700 /var/lib/arxcovo/guest /run/arxcovo/installed/{guest-export,service} /etc/arxcovo /srv/test/guest-observe /srv/arxcovo-guest-observe/outer /usr/lib/arxcovo/test-assets
touch /var/lib/arxcovo/{layout,journal.sqlite,key} /run/arxcovo/installed/service/actor.sock
touch /etc/arxcovo/linux-test-{candidate,distribution,host,release,preparation}.json
install -m444 guest-resolv.conf /etc/arxcovo/
install -m644 arxcovo-guest-publisher.{service,socket} /etc/systemd/system/
install -Dm755 tests/confined.py /usr/local/libexec/arxcovo/arxcovo-guest-publisher
systemctl daemon-reload
trap 'systemctl stop arxcovo-guest-publisher.{service,socket}' EXIT
systemctl start arxcovo-guest-publisher.service
for i in {1..70}; do
    if [[ -f $guest/failure ]]; then
        head -c 4096 "$guest/failure" >&2
        diagnose "$LINENO"
        exit 1
    fi
    if [[ -f $guest/ready ]]; then
        echo "Both replacements synced. Running the outside reader."
        result=$(ARX_DISPOSABLE_SYSTEMD_READER=1 "$1" --exact vm::linux_installed::journal::records::installed::files::tests::same_mount_confined_replacement --nocapture) || {
            echo "$result" >&2
            exit 1
        }
        echo "$result"
        grep -Fq '1 passed' <<< "$result"
        exit 0
    fi
    sleep .2
done
echo "::error::Timed out waiting for the second replacement and directory fsync"
diagnose "$LINENO"
exit 1
