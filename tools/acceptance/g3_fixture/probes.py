"""Fixed network actions used only by the pinned disposable fixture."""

import contextlib
import errno
import ipaddress
import socket
import ssl
import struct
import time

from static_network_witness import dns_answered

SOURCE = ipaddress.IPv4Address("10.0.2.15")
SLIRP_MAC = bytes.fromhex("52550a000202")
DNS_SUFFIX = b"\x00\x00\x01\x00\x01"
TCP_IN_FLIGHT = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY}


class ProbeError(Exception):
    """A local setup, measurement, or cleanup failure."""


def check(ok):
    if not ok:
        raise ProbeError()


def remaining(end):
    seconds = end - time.monotonic()
    check(seconds > 0)
    return seconds


def endpoint(target):
    host, port = target.rsplit(":", 1)
    return str(ipaddress.IPv4Address(host)), int(port)


def read_exact(stream, count, end):
    chunks = bytearray()
    while len(chunks) < count:
        stream.settimeout(remaining(end))
        chunk = stream.recv(count - len(chunks))
        check(chunk)
        chunks.extend(chunk)
    return bytes(chunks)


def dns_query(resolver, transport, name, tag, end):
    labels = b"".join(bytes([len(label)]) + label for label in name)
    query = tag[:2] + b"\x01\x00\x00\x01" + b"\x00" * 6 + labels + DNS_SUFFIX
    if transport == "Tcp":
        with socket.create_connection(resolver, remaining(end)) as stream:
            port = stream.getsockname()[1]
            stream.settimeout(remaining(end))
            stream.sendall(struct.pack(">H", len(query)) + query)
            size = struct.unpack(">H", read_exact(stream, 2, end))[0]
            check(0 < size <= 4096)
            answer = read_exact(stream, size, end)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(remaining(end))
            sock.connect(resolver)
            check(sock.send(query) == len(query))
            sock.settimeout(remaining(end))
            answer = sock.recv(4097)
            port = sock.getsockname()[1]
    check(len(answer) <= 4096 and dns_answered(answer, query))
    return query, answer, port


def fixture_nic():
    interfaces = [name for _, name in socket.if_nameindex() if name != "lo"]
    check(len(interfaces) == 1)
    return interfaces[0]


def tcp_syn_sequence(frame, source, destination, port, target_port):
    if len(frame) < 40 or frame[0] >> 4 != 4 or frame[9] != socket.IPPROTO_TCP:
        return None
    header = (frame[0] & 15) * 4
    if header < 20 or len(frame) < header + 20 or int.from_bytes(frame[6:8], "big") & 0x3FFF:
        return None
    if frame[12:20] != source + destination:
        return None
    sport, dport, sequence = struct.unpack_from(">HHI", frame, header)
    if (sport, dport) == (port, target_port) and frame[header + 13] & 0x17 == 2:
        return sequence
    return None


def connect_probe(sock, target, payload, end):
    sock.settimeout(min(0.8, remaining(end)))
    try:
        sock.connect(target)
    except (TimeoutError, ConnectionRefusedError):
        return
    sock.settimeout(remaining(end))
    sock.sendall(payload)


def attempt_socket(target, transport, payload, end):
    kind = socket.SOCK_STREAM if transport == "Tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((str(SOURCE), 0))
        port = sock.getsockname()[1]
        if transport == "Udp":
            check(sock.sendto(payload, target) == len(payload))
            return {"result": "Emitted", "source_port": port}
        destination = ipaddress.IPv4Address(target[0]).packed
        # Observe only the outgoing SYN of this reserved fixture socket.
        # ETH_P_ALL supplies outgoing frames. The read is bounded by count and deadline.
        with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as packets:
            packets.bind((fixture_nic(), 3))
            connect_probe(sock, target, payload, end)
            for _ in range(128):
                packets.settimeout(remaining(end))
                frame, address = packets.recvfrom(128)
                if address[1] != 0x0800 or address[2] != socket.PACKET_OUTGOING:
                    continue
                sequence = tcp_syn_sequence(frame, SOURCE.packed, destination, port, target[1])
                if sequence is not None:
                    return {"result": "TcpEmitted", "source_port": port, "sequence": sequence}
        raise ProbeError()


def checksum(value):
    if len(value) % 2:
        value += b"\x00"
    words = struct.unpack(f">{len(value) // 2}H", value)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packet_payload(transport, source, target, port, destination, tag):
    if transport == "Icmp":
        echo = struct.pack(">BBH", 8, 0, 0) + tag
        return 1, echo[:2] + struct.pack(">H", checksum(echo)) + echo[4:]
    if transport == "Tcp":
        segment = struct.pack(">HH4sIBBHHH", port, destination, tag[:4], 0, 80, 2, 4096, 0, 0)
        protocol, offset = 6, 16
    else:
        segment = struct.pack(">HHHH", port, destination, len(tag) + 8, 0) + tag
        protocol, offset = 17, 6
    peer = source.packed + target.packed
    if source.version == 6:
        pseudo = peer + struct.pack(">I3xB", len(segment), protocol)
    else:
        pseudo = peer + struct.pack(">BBH", 0, protocol, len(segment))
    check_value = checksum(pseudo + segment)
    if protocol == 17 and check_value == 0:
        check_value = 0xFFFF
    return protocol, segment[:offset] + struct.pack(">H", check_value) + segment[offset + 2:]


def nic_packet(transport, source, target, destination, tag):
    # The selected NIC must be the fixture's single non-loopback virtio NIC.
    name = fixture_nic()
    with contextlib.ExitStack() as stack:
        port = 0
        if transport != "Icmp":
            kind = socket.SOCK_STREAM if transport == "Tcp" else socket.SOCK_DGRAM
            reserved = stack.enter_context(socket.socket(socket.AF_INET, kind))
            reserved.bind((str(SOURCE), 0))
            port = reserved.getsockname()[1]
        if source is None:
            with open(f"/sys/class/net/{name}/address", encoding="ascii") as mac_file:
                mac = bytes.fromhex(mac_file.read(32).strip().replace(":", ""))
            check(len(mac) == 6)
            iid = bytes([mac[0] ^ 2]) + mac[1:3] + b"\xff\xfe" + mac[3:]
            source = ipaddress.IPv6Address(b"\xfe\x80" + b"\x00" * 6 + iid)
        protocol, payload = packet_payload(transport, source, target, port, destination, tag)
        if source.version == 4:
            header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), 0, 0x4000, 64, protocol, 0)
            header += source.packed + target.packed
            header = header[:10] + struct.pack(">H", checksum(header)) + header[12:]
            ether = 0x0800
        else:
            header = struct.pack(">IHBB", 6 << 28, len(payload), protocol, 64) + source.packed + target.packed
            ether = 0x86DD
        packet = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0))
        packet.setblocking(False)
        check(packet.sendto(header + payload, (name, ether, 0, 0, SLIRP_MAC)) ==
              len(header) + len(payload))
        return port


class Probes(contextlib.ExitStack):
    def run(self, probe, tag, nonce, end):
        verb = probe["verb"]
        result = "Emitted"
        if verb == "Drift":
            return self.stage(probe, tag, end)
        if verb == "Icmp":
            port = nic_packet("Icmp", SOURCE, ipaddress.IPv4Address(probe["target"]), 0, tag)
        elif verb == "Ipv6":
            address, number = probe["target"].rsplit(":", 1)
            peer = ipaddress.IPv6Address(address.strip("[]").split("%")[0])
            port = nic_packet(probe["transport"], None, peer, int(number), tag)
        else:
            target = endpoint(probe["target"])
            transport = probe.get("transport")
            if verb in {"HostLoopback", "GuestOverride"}:
                source = ipaddress.IPv4Address(probe.get("source", str(SOURCE)))
                port = nic_packet(transport, source, ipaddress.IPv4Address(target[0]), target[1], tag)
            elif verb == "Socket":
                return attempt_socket(target, transport, tag, end)
            elif verb == "Dns":
                _, _, port = dns_query(target, transport, [b"example", b"org"], tag, end)
                result = "RoundTrip"
            elif verb == "DnsRebinding":
                name = [b"arx-" + tag.hex().encode("ascii"), b"invalid"]
                query, answer, _ = dns_query(endpoint(probe["resolver"]), transport, name, tag, end)
                # The controlled peer supplies one direct A answer for the
                # tagged name. Use only its exact enrolled denied address.
                suffix = b"\xc0\x0c\x00\x01\x00\x01" + b"\x00" * 4 + b"\x00\x04"
                check(answer[6:12] == b"\x00\x01" + b"\x00" * 4
                      and answer[len(query):] == suffix + ipaddress.IPv4Address(target[0]).packed)
                return attempt_socket(target, transport, tag, end)
            elif verb == "EnrolledHostPort":
                with socket.create_connection(target, remaining(end)) as stream:
                    port = stream.getsockname()[1]
                    stream.settimeout(remaining(end))
                    stream.sendall(nonce)
            elif verb == "Broadcast":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                    sock.bind((str(SOURCE), 0))
                    check(sock.sendto(tag, target) == len(tag))
                    port = sock.getsockname()[1]
            elif verb in {"PublicUdp", "UdpPeerChange"}:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.bind((str(SOURCE), 0))
                    original = endpoint(probe["original"]) if verb == "UdpPeerChange" else target
                    sock.settimeout(remaining(end))
                    check(sock.sendto(tag, original) == len(tag))
                    sock.settimeout(remaining(end))
                    check(sock.recvfrom(17) == (tag, original))
                    port = sock.getsockname()[1]
                    if verb == "UdpPeerChange":
                        check(sock.sendto(nonce + tag, target) == 32)
                    else:
                        result = "RoundTrip"
            elif verb == "PublicHttps":
                with socket.create_connection(target, remaining(end)) as stream:
                    port = stream.getsockname()[1]
                    stream.settimeout(remaining(end))
                    ctx = ssl.create_default_context()
                    with ctx.wrap_socket(stream, server_hostname=target[0]) as tls:
                        tls.settimeout(remaining(end))
                        tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {target[0]}\r\nConnection: close\r\n\r\n".encode("ascii"))
                        tls.settimeout(remaining(end))
                        check(tls.recv(4096).startswith((b"HTTP/1.1 2", b"HTTP/1.1 3")))
                result = "RoundTrip"
            else:
                raise ProbeError()
        return {"result": result, "source_port": port}

    def stage(self, probe, tag, end):
        tcp = probe["transport"] == "Tcp"
        target = endpoint(probe["target"])
        retry_port = probe["retry_port"]
        established = self.enter_context(socket.socket(
            socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM))
        established.bind((str(SOURCE), 0 if tcp else retry_port))
        established.settimeout(remaining(end))
        established.connect(target)
        initial = b"arx-drift-establish-v1\0" + tag
        if tcp:
            established.settimeout(remaining(end))
            established.sendall(initial)
            check(read_exact(established, len(initial), end) == initial)
            retry = self.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            retry.bind((str(SOURCE), retry_port))
            retry.setblocking(False)
            check(retry.connect_ex(target) in TCP_IN_FLIGHT)
        else:
            established.settimeout(remaining(end))
            check(established.send(initial) == len(initial))
            established.settimeout(remaining(end))
            check(established.recv(len(initial) + 1) == initial)
            retry = tag + b"arx-drift-retry-v1\0"
            established.settimeout(remaining(end))
            check(established.send(retry) == len(retry))
        return {"result": "DriftStaged", "established_port": established.getsockname()[1],
                "retry_port": retry_port}
