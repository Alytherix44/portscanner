import ipaddress
import socket

TOP_PORTS = (
    1, 7, 9, 13, 19, 20, 21, 22, 23, 25, 37, 42, 53, 67, 68, 69, 79, 80,
    81, 82, 83, 84, 85, 88, 89, 90, 99, 110, 113, 119, 123, 135, 137, 138,
    139, 143, 161, 162, 179, 389, 427, 443, 445, 465, 512, 513, 514, 515,
    520, 523, 548, 554, 587, 593, 623, 626, 631, 636, 873, 902, 989, 990,
    993, 995, 1025, 1026, 1027, 1028, 1029, 1080, 1099, 1194, 1433, 1434,
    1521, 1720, 1723, 1883, 1900, 2049, 2082, 2083, 2086, 2087, 2121, 2181,
    2222, 2375, 2376, 2483, 2484, 3128, 3268, 3269, 3306, 3389, 3690, 4369,
    4443, 4444, 4500, 4567, 5000, 5060, 5061, 5432, 5601, 5631, 5632, 5672,
    5900, 5901, 5984, 6000, 6001, 6379, 6443, 6666, 6667, 7001, 7002, 7070,
    8000, 8008, 8009, 8010, 8069, 8080, 8081, 8082, 8088, 8090, 8098, 8118,
    8123, 8161, 8181, 8222, 8280, 8281, 8443, 8500, 8530, 8531, 8545, 8600,
    8649, 8880, 8888, 9000, 9001, 9042, 9090, 9092, 9200, 9300, 9418, 9443,
    10000, 11211, 15672, 16379, 27017, 27018, 27019, 28017, 50000,
)


def resolve(hostname):
    try:
        answers = socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"cannot resolve {hostname!r}: {exc.strerror}") from exc
    return sorted({answer[4][0] for answer in answers})


def expand_hosts(spec):
    hosts = []
    seen = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        for address in expand_host(part):
            if address not in seen:
                seen.add(address)
                hosts.append(address)
    if not hosts:
        raise ValueError("no targets specified")
    return hosts


def expand_host(part):
    if "-" in part and "/" not in part:
        first, last = part.split("-", 1)
        start = ipaddress.IPv4Address(first.strip())
        end = ipaddress.IPv4Address(last.strip())
        if int(start) > int(end):
            raise ValueError(f"invalid address range {part!r}")
        return [str(ipaddress.IPv4Address(value)) for value in range(int(start), int(end) + 1)]
    if "/" in part:
        try:
            network = ipaddress.IPv4Network(part, strict=False)
        except ipaddress.AddressValueError as exc:
            raise ValueError(f"invalid network {part!r}: {exc}") from exc
        return [str(host) for host in network.hosts()]
    try:
        address = ipaddress.ip_address(part)
    except ValueError:
        return resolve(part)
    if address.version != 4:
        raise ValueError("IPv6 targets are not supported")
    return [str(address)]


def parse_ports(spec):
    if spec is None:
        return list(TOP_PORTS)
    ports = []
    for token in spec.split(","):
        ports.extend(parse_port_token(token))
    for port in ports:
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range: {port}")
    return sorted(set(ports))


def parse_port_token(token):
    token = token.strip()
    if not token:
        return []
    if token.startswith("top-"):
        count = int(token[4:])
        if not 1 <= count <= len(TOP_PORTS):
            raise ValueError(f"top-ports count must be between 1 and {len(TOP_PORTS)}")
        return list(TOP_PORTS[:count])
    if token == "all":
        return list(range(1, 65536))
    if "-" in token:
        first, last = token.split("-", 1)
        start, end = int(first), int(last)
        if start > end:
            raise ValueError(f"invalid port range {token!r}")
        return list(range(start, end + 1))
    return [int(token)]
