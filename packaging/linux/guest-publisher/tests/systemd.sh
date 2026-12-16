#!/bin/bash
# Installed paths belong only to this fresh disposable runner.
set -euo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $EUID == 0 ]]
[[ $(cat /proc/1/comm) == systemd ]]
cd "$(dirname "$0")/.."
for name in /var/lib/arxcovo /etc/arxcovo /usr/local/libexec/arxcovo /run/arxcovo /srv/test /srv/outer /usr/lib/arxcovo /etc/systemd/system/arxcovo-guest-publisher.{service,socket}; do
    [[ ! -e $name && ! -L $name ]]
done
install -d -m700 /var/lib/arxcovo/guest /run/arxcovo/installed/{guest-export,service} /etc/arxcovo /srv/{test,outer}/guest-observe /usr/lib/arxcovo/test-assets
touch /var/lib/arxcovo/{layout,journal.sqlite,key} /run/arxcovo/installed/service/actor.sock
touch /etc/arxcovo/linux-test-{candidate,distribution,host,release,preparation}.json
install -m444 guest-resolv.conf /etc/arxcovo/
install -m644 arxcovo-guest-publisher.{service,socket} /etc/systemd/system/
install -Dm755 tests/confined.py /usr/local/libexec/arxcovo/arxcovo-guest-publisher
systemctl daemon-reload
trap 'systemctl stop arxcovo-guest-publisher.{service,socket}' EXIT
systemctl start arxcovo-guest-publisher.service
for i in {1..70}; do
    if [[ -f /var/lib/arxcovo/guest/linux-test-guest.v1 ]]; then
        ARX_DISPOSABLE_SYSTEMD_READER=1 "$1" --exact vm::linux_installed::journal::records::installed::files::tests::same_mount_confined_replacement | grep -F '1 passed'
        exit 0
    fi
    sleep .2
done
exit 1
