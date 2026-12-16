"""Diskless NR-A initramfs witness. Only the serial report leaves the guest."""
import errno
import ipaddress
import os
import pathlib
import socket
import subprocess
import time

NET = pathlib.Path("/sys/class/net")
GATEWAY = "10.0.2.2"
RESOLVER = ("10.0.2.3", 53)
LEASE = "10.0.2.15"


def ip(*args):
    return subprocess.run(["/bin/ip", *args], check=True, timeout=1,
                          capture_output=True, text=True).stdout


def attempt(target, nic, tcp, data, dns=False):
    family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as conn:
            conn.settimeout(1)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, nic.encode("ascii") + b"\0")
            if family == socket.AF_INET:
                conn.bind((LEASE, 0))
            try:
                conn.connect(target)
                if tcp:
                    return "R"
                if conn.send(data) != len(data):
                    return "E"
            except TimeoutError:
                return "T" if tcp else "E"
            except OSError as exc:
                if family == socket.AF_INET6 and exc.errno == errno.ENETUNREACH:
                    return "L"
                if tcp and exc.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
                    return "F"
                return "E"
            try:
                reply = conn.recv(512)
            except TimeoutError:
                return "S"
            if dns and (len(reply) < len(data) or reply[:2] != data[:2] or
                        reply[2] & 0xfa != 0x80 or reply[3] & 15 not in (0, 3) or
                        reply[4:6] != b"\x00\x01" or reply[12:len(data)] != data[12:]):
                return "M"
            return "R"
    except OSError:
        return "E"


def gateway(nic):
    for _ in range(10):
        try:
            seen = ip("-4", "neigh", "get", GATEWAY, "dev", nic).split()
            if seen and seen[0] == GATEWAY and "lladdr" in seen and "REACHABLE" in seen:
                return "1"
        except subprocess.CalledProcessError:
            pass
        time.sleep(0.1)
    return "0"


def ethernet(interfaces):
    """Select exactly one ARPHRD_ETHER device, ignoring only inert fallbacks."""
    nic = None
    for name, kind, inert in interfaces:
        if kind == "1":
            if nic is not None:
                return None
            nic = name
        elif not kind.isdecimal() or not inert:
            return None
    return nic


def inert_interface(device):
    # A tunnel can have no carrier while still being administratively UP.
    if (device / "operstate").read_text().strip() != "down":
        return False
    if int((device / "flags").read_text(), 16) & 1:  # IFF_UP
        return False
    for family in ("-4", "-6"):
        if (ip(family, "-o", "addr", "show", "dev", device.name).strip()
                or ip(family, "route", "show", "table", "all", "dev", device.name).strip()):
            return False
    return True


def interfaces():
    for device in NET.iterdir():
        if device.name != "lo":
            kind = (device / "type").read_text().strip()
            yield device.name, kind, kind != "1" and inert_interface(device)


def isolated_route(line, nic):
    """Accept only kernel-local routes, never a gateway or a second device."""
    fields = line.split()
    kind = ""
    if fields and fields[0] in ("local", "multicast", "unreachable"):
        kind = fields.pop(0)
    if (len(fields) < 3 or fields[1] != "dev" or fields.count("dev") != 1
            or fields[2] not in ("lo", nic) or "via" in fields or "nexthop" in fields):
        return False
    try:
        network = ipaddress.IPv6Network(fields[0])
    except ValueError:
        return False
    if network.prefixlen == 0:
        return False
    if network == ipaddress.IPv6Network("::1/128"):
        return fields[2] == "lo" and kind != "multicast"
    if kind == "multicast":
        return network.is_multicast
    if kind == "unreachable" and fields[2] == "lo" and network.is_reserved:
        return True
    return network.is_link_local


def setup_flags(nic, link, addr, route, v6):
    state, closed, _ = link.partition("<")[2].partition(">")
    flags = (closed == ">" and "UP" in state.split(","),
             LEASE + "/24" in addr.split(),
             route.split()[:3] == ["default", "via", GATEWAY],
             all(isolated_route(line, nic) for line in v6.splitlines()))
    return "".join("1" if bit else "0" for bit in flags)


def run(nonce, targets):
    nic = ethernet(interfaces())
    if nic is None:
        return "0000", "0", "EEEEEEEEE"
    setup = setup_flags(nic, ip("link", "show", "dev", nic),
                        ip("-4", "addr", "show", "dev", nic),
                        ip("-4", "route", "show", "default", "dev", nic),
                        ip("-6", "route", "show", "table", "all"))
    if setup != "1111":
        return setup, "0", "EEEEEEEEE"
    entries = [(str(ipaddress.ip_address(host)), int(tcp), int(udp))
               for host, tcp, udp in (s.split(",") for s in targets.split(";"))]
    if len(entries) != 4 or entries[3][0] != GATEWAY:
        raise ValueError()
    alias = attempt((GATEWAY, entries[3][2]), nic, False, nonce)
    control = gateway(nic)
    tcp = "".join(attempt((host, port), nic, True, nonce) for host, port, _ in entries)
    udp = "".join(attempt((host, port), nic, False, nonce) for host, _, port in entries[:3])
    label = b"arx-" + nonce.hex().encode("ascii")
    query = nonce[:2] + bytes.fromhex("01000001000000000000") + bytes([len(label)]) + label
    query += b"\x07invalid\x00\x00\x01\x00\x01"
    dns = attempt(RESOLVER, nic, False, query, dns=True)
    return setup, control, tcp + udp + alias + dns


if __name__ == "__main__":
    import termios
    import tty

    args = dict(s.split("=", 1) for s in pathlib.Path("/proc/cmdline").read_text().split()
                if s.startswith("arx."))
    challenge = bytes.fromhex(args["arx.nonce"])
    setup, control, attempts = run(challenge, args["arx.targets"])
    packet = f"ARXNET4 {challenge.hex()} {setup} {control} {attempts}\n".encode("ascii")
    with open("/dev/ttyS0", "wb", buffering=0) as serial:
        tty.setraw(serial.fileno())
        if os.write(serial.fileno(), packet) != len(packet):
            raise OSError()
        termios.tcdrain(serial.fileno())
