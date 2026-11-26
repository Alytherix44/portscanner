import os
import socket
import struct
import time
from secrets import randbelow

TCP_SYN = 0x02
TCP_ACK = 0x10
TCP_RST = 0x04


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def local_address(remote):
    connection = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        connection.connect((remote, 9))
        return connection.getsockname()[0]
    finally:
        connection.close()


def next_source_port(port):
    while True:
        port += 1
        if port > 65535:
            port = 40000
        yield port


def build_packet(source, target, source_port, destination_port, sequence):
    tcp = struct.pack(
        "!HHIIBBHHH",
        source_port,
        destination_port,
        sequence,
        0,
        5 << 4,
        TCP_SYN,
        65535,
        0,
        0,
    )
    pseudo = (
        socket.inet_aton(source)
        + socket.inet_aton(target)
        + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(tcp))
    )
    tcp_checksum = checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", tcp_checksum) + tcp[18:]
    total_length = 20 + len(tcp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        randbelow(65536),
        0x4000,
        64,
        socket.IPPROTO_TCP,
        0,
        socket.inet_aton(source),
        socket.inet_aton(target),
    )
    ip_checksum = checksum(ip)
    ip = ip[:10] + struct.pack("!H", ip_checksum) + ip[12:]
    return ip + tcp


def decode_packet(data, target, ports):
    if len(data) < 40:
        return None
    if (data[0] >> 4) != 4:
        return None
    header_length = (data[0] & 0x0F) * 4
    if header_length < 20 or len(data) < header_length + 20:
        return None
    if data[9] != socket.IPPROTO_TCP:
        return None
    if socket.inet_ntoa(data[12:16]) != target:
        return None
    tcp = data[header_length:]
    port = struct.unpack("!H", tcp[:2])[0]
    if port not in ports:
        return None
    flags = tcp[13]
    if flags & TCP_RST:
        return port, "closed"
    if flags & TCP_SYN and flags & TCP_ACK:
        return port, "open"
    return None


def syn_scan(target, ports, timeout, retries):
    if os.geteuid() != 0:
        raise RuntimeError("SYN scan requires root privileges")
    source = local_address(target)
    states = {}
    ports = list(ports)
    listener = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    sender = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    source_ports = next_source_port(40000 + randbelow(20000))
    try:
        listener.bind((source, 0))
        listener.settimeout(0.1)
        sender.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        for attempt in range(retries + 1):
            pending = [port for port in ports if port not in states]
            if not pending:
                break
            deadline = time.monotonic() + timeout
            for port in pending:
                packet = build_packet(
                    source,
                    target,
                    next(source_ports),
                    port,
                    randbelow(2**32),
                )
                sender.sendto(packet, (target, port))
            pending_set = set(pending)
            while pending_set and time.monotonic() < deadline:
                try:
                    data, _ = listener.recvfrom(65535)
                except socket.timeout:
                    continue
                decoded = decode_packet(data, target, pending_set)
                if decoded:
                    port, state = decoded
                    states[port] = state
                    pending_set.discard(port)
    finally:
        listener.close()
        sender.close()
    return states
