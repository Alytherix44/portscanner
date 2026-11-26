import re
import socket

SERVICE_NAMES = {
    1: "tcpmux", 7: "echo", 9: "discard", 13: "daytime", 19: "chargen",
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    37: "time", 42: "nameserver", 53: "domain", 67: "dhcp", 68: "bootpc",
    69: "tftp", 79: "finger", 80: "http", 81: "http-alt", 82: "http-alt",
    83: "http-alt", 84: "http-alt", 85: "http-alt", 88: "kerberos",
    89: "http-alt", 90: "http-alt", 99: "metaconf", 110: "pop3",
    113: "ident", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp",
    162: "snmptrap", 179: "bgp", 389: "ldap", 427: "svrloc", 443: "https",
    445: "microsoft-ds", 465: "smtps", 512: "exec", 513: "login",
    514: "shell", 515: "printer", 520: "rip", 523: "rvd-control",
    548: "afp", 554: "rtsp", 587: "submission", 593: "http-epmap",
    623: "ipmi", 626: "asf-rmcp", 631: "ipp", 636: "ldaps", 873: "rsync",
    902: "vmware-auth", 989: "ftps-data", 990: "ftps", 993: "imaps",
    995: "pop3s", 1080: "socks-proxy", 1099: "rmi", 1194: "openvpn",
    1433: "mssql", 1434: "mssql-monitor", 1521: "oracle", 1720: "h323",
    1723: "pptp", 1883: "mqtt", 1900: "upnp", 2049: "nfs", 2082: "http-alt",
    2083: "https-alt", 2086: "http-alt", 2087: "https-alt", 2121: "ftp-alt",
    2181: "zookeeper", 2222: "ssh-alt", 2375: "docker", 2376: "docker-tls",
    2483: "microfocus", 2484: "microfocus-tls", 3128: "squid-http",
    3268: "ldap-global", 3269: "ldaps-global", 3306: "mysql",
    3389: "ms-wbt-server", 3690: "svn", 4369: "epmd", 4443: "https-alt",
    4444: "krb524", 4500: "ipsec-nat-t", 4567: "sinatra", 5000: "upnp",
    5060: "sip", 5061: "sips", 5432: "postgresql", 5601: "kibana",
    5631: "pcanywhere", 5632: "pcanywhere-data", 5672: "amqp",
    5900: "vnc", 5901: "vnc-1", 5984: "couchdb", 6000: "x11",
    6001: "x11-1", 6379: "redis", 6443: "kubernetes", 6666: "irc",
    6667: "irc", 7001: "weblogic", 7002: "weblogic-ssl", 7070: "rtsp-alt",
    8000: "http-alt", 8008: "http-alt", 8009: "ajp13", 8010: "http-alt",
    8069: "http-alt", 8080: "http-proxy", 8081: "http-alt",
    8082: "http-alt", 8088: "http-alt", 8090: "http-alt",
    8098: "http-alt", 8118: "privoxy", 8123: "polipo", 8161: "activemq",
    8181: "http-alt", 8222: "http-alt", 8280: "http-alt", 8281: "https-alt",
    8443: "https-alt", 8500: "http-alt", 8530: "ms-wbt", 8531: "ms-wbt-ssl",
    8545: "ethereum-json-rpc", 8600: "dns-alt", 8649: "ganglia",
    8880: "http-alt", 8888: "http-alt", 9000: "http-alt", 9001: "http-alt",
    9042: "cassandra", 9090: "http-admin", 9092: "kafka", 9200: "elasticsearch",
    9300: "elasticsearch-cluster", 9418: "git", 9443: "https-alt",
    10000: "webmin", 11211: "memcached", 15672: "rabbitmq",
    16379: "redis-cluster", 27017: "mongodb", 27018: "mongodb-shard",
    27019: "mongodb-config", 28017: "mongodb-web", 50000: "http-alt",
}

HTTP_PORTS = {
    80, 81, 82, 83, 84, 85, 89, 90, 8000, 8008, 8009, 8010, 8069, 8080,
    8081, 8082, 8088, 8090, 8098, 8118, 8123, 8181, 8222, 8280, 8281,
    8443, 8500, 8880, 8888, 9000, 9001, 9200, 9443, 10000, 15672, 50000,
}

PROBES = {
    "http": b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: pscan\r\n\r\n",
    "https": b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: pscan\r\n\r\n",
    "smtp": b"EHLO localhost\r\n",
    "submission": b"EHLO localhost\r\n",
    "smtps": b"EHLO localhost\r\n",
    "redis": b"INFO\r\n",
    "redis-cluster": b"INFO\r\n",
    "memcached": b"stats\r\n",
    "elasticsearch": b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",
    "mongodb-web": b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",
}

VERSION_PATTERNS = (
    (re.compile(r"Apache Tomcat/([\d.]+)", re.I), "Tomcat"),
    (re.compile(r"OpenSSH[_-]([\d][\w.\-]*)", re.I), "OpenSSH"),
    (re.compile(r"nginx/([\d.]+)", re.I), "nginx"),
    (re.compile(r"Apache/([\d.]+)", re.I), "Apache"),
    (re.compile(r"redis_version:([\d.]+)", re.I), "Redis"),
    (re.compile(r"PostgreSQL\s+([\d][\d.]*)", re.I), "PostgreSQL"),
    (re.compile(r"MariaDB\s+([\d][\d.]*)", re.I), "MariaDB"),
    (re.compile(r"MySQL\s+([\d][\d.]*)", re.I), "MySQL"),
    (re.compile(r"vsftpd\s+([\d][\d.]*)", re.I), "vsftpd"),
    (re.compile(r"Exim\s+([\d][\d.]*)", re.I), "Exim"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "IIS"),
    (re.compile(r"OpenSSL/([\d][\w.]*)", re.I), "OpenSSL"),
    (re.compile(r"PHP/([\d.]+)", re.I), "PHP"),
    (re.compile(r"Docker", re.I), "Docker"),
    (re.compile(r"Elasticsearch", re.I), "Elasticsearch"),
    (re.compile(r"Postfix", re.I), "Postfix"),
    (re.compile(r"Sendmail", re.I), "Sendmail"),
)


def service_name(port):
    known = SERVICE_NAMES.get(port)
    if known:
        return known
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def probe_for(port, service):
    if port in HTTP_PORTS or service in ("http", "https"):
        return PROBES["http"]
    return PROBES.get(service, b"")


def identify(banner, service):
    text = banner.decode("utf-8", "replace") if isinstance(banner, bytes) else banner
    for pattern, label in VERSION_PATTERNS:
        match = pattern.search(text)
        if match:
            version = match.group(1) if match.groups() else ""
            return f"{label} {version}".strip()
    if "HTTP/" in text and ("http" in service.lower() or service == "unknown"):
        return "HTTP"
    return ""


def _receive(connection, limit):
    ttl_option = getattr(socket, "IP_RECVTTL", None)
    if ttl_option is not None:
        try:
            connection.setsockopt(socket.IPPROTO_IP, ttl_option, 1)
            data, ancillary, _, _ = connection.recvmsg(limit, 1024)
            ttl = None
            for level, kind, value in ancillary:
                if level == socket.IPPROTO_IP and kind == ttl_option and value:
                    ttl = value[0]
            return data, ttl
        except (OSError, AttributeError):
            pass
    return connection.recv(limit), None


def grab_banner(connection, port, timeout):
    connection.settimeout(timeout)
    probe = probe_for(port, service_name(port))
    if probe:
        try:
            connection.sendall(probe)
        except OSError:
            return b"", None
    chunks = []
    total = 0
    ttl = None
    while total < 4096:
        try:
            data, observed_ttl = _receive(connection, 2048)
        except (OSError, TimeoutError):
            break
        if not data:
            break
        chunks.append(data)
        total += len(data)
        if ttl is None and observed_ttl is not None:
            ttl = observed_ttl
        combined = b"".join(chunks)
        if b"\r\n\r\n" in combined or b"\n\n" in combined:
            break
        if b"\n" in data and len(chunks) >= 2:
            break
    return combined, ttl
