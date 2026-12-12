"""Fixed, test-linked services for the two sealed ADR 0101 guest boots.

base_stage supplies default.target and the mandatory bus/userdb drop-ins.
Type=exec orders the launches only. The roles still have to authenticate
their peers, wait for readiness and enforce their own tighter deadlines.
"""

_SYSTEM = "etc/systemd/system/"
_TEST = "service::owner_agreement::account_exchange::guest_custody::live::"


def _service(role, binary, unit, service):
    # The test entry installs its no-further-exec filter after PID 1's exec.
    # Never send libtest output or panic diagnostics to the proof channel.
    return (
        "[Unit]\n"
        "StartLimitIntervalSec=infinity\n"
        "StartLimitBurst=1\n"
        f"{unit}"
        "[Service]\n"
        "Type=exec\n"
        f"User=arx-{role}\n"
        f"Group=arx-{role}\n"
        f"{service}"
        "NoNewPrivileges=yes\n"
        "CapabilityBoundingSet=\n"
        "AmbientCapabilities=\n"
        "RestrictNamespaces=yes\n"
        "RestrictSUIDSGID=yes\n"
        "LimitCORE=0\n"
        "Restart=no\n"
        "RuntimeMaxSec=100s\n"
        "TimeoutStopSec=1s\n"
        "StandardOutput=null\n"
        "StandardError=null\n"
        f"ExecStart=/usr/libexec/arxcovo/{binary} --exact {_TEST}{role} "
        "--ignored --test-threads=1 --nocapture\n"
    ).encode("ascii")


def units() -> dict[str, bytes]:
    """Return fresh root-relative entries, identical for control and changed."""
    return {
        # PID 1 opens the root-only devtmpfs node O_RDWR once. Start the
        # service explicitly too: the host waits for READY before writing.
        # StandardInput=socket consumes the single fd. The candidate must
        # duplicate stdin, never reopen the exclusive virtio device.
        _SYSTEM + "arx-candidate.socket": (
            b"[Socket]\nListenSpecial=/dev/vport0p1\nWritable=yes\n"
            b"Service=arx-candidate.service\n"
        ),
        _SYSTEM + "arx-candidate.service": _service(
            "candidate", "candidate",
            "Requires=arx-candidate.socket\n"
            "After=arx-candidate.socket arx-lookup.service arx-observer.service\n"
            "SuccessAction=poweroff-force\n",
            "StandardInput=socket\n",
        ),
        # Only the owner can bind in either directory. The socket nodes
        # allow cross-UID connects, with identity checked by the protocol.
        _SYSTEM + "arx-lookup.service": _service(
            "lookup", "gnu", "After=arx-observer.service\n",
            "DynamicUser=yes\n"
            "RuntimeDirectory=arxcovo-account-proof\n"
            "RuntimeDirectoryMode=0755\n"
            "UMask=0000\n"
            "StandardInput=null\n",
        ),
        _SYSTEM + "arx-observer.service": _service(
            "observer", "gnu", "",
            "RuntimeDirectory=arxcovo-observer\n"
            "RuntimeDirectoryMode=0755\n"
            "UMask=0000\n"
            "StandardInput=null\n",
        ),
    }
