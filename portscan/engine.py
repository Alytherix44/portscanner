import errno
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from . import services


@dataclass(slots=True)
class ScanConfig:
    timeout: float = 1.0
    banner_timeout: float = 1.0
    workers: int = 100
    retries: int = 0
    banners: bool = True
    syn: bool = False


@dataclass(slots=True)
class PortResult:
    port: int
    state: str
    service: str
    version: str
    banner: str


@dataclass(slots=True)
class HostResult:
    address: str
    state: str
    latency: float
    os_guess: str
    ports: list
    closed: int = 0
    filtered: int = 0


def guess_os(ttl_values):
    if not ttl_values:
        return ""
    observed = max(set(ttl_values), key=ttl_values.count)
    if observed <= 64:
        initial = 64
    elif observed <= 128:
        initial = 128
    else:
        initial = 255
    return {
        64: "Linux / macOS",
        128: "Windows",
        255: "Cisco / network equipment",
    }.get(initial, "")


def clean_banner(banner):
    text = banner.decode("utf-8", "replace") if isinstance(banner, bytes) else str(banner)
    readable = "".join(character if character.isprintable() else " " for character in text)
    return " ".join(readable.split())[:240]


class Engine:
    def __init__(self, config):
        self.config = config

    def probe(self, address, port):
        for attempt in range(self.config.retries + 1):
            started = time.perf_counter()
            connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            connection.settimeout(self.config.timeout)
            try:
                code = connection.connect_ex((address, port))
            except OSError as exc:
                connection.close()
                if exc.errno in (errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH):
                    continue
                return "filtered", 0.0, "", None
            if code != 0:
                connection.close()
                if code in (errno.ECONNREFUSED, errno.ECONNRESET, errno.EHOSTUNREACH):
                    return "closed", 0.0, "", None
                continue
            latency = (time.perf_counter() - started) * 1000
            banner = b""
            ttl = None
            if self.config.banners:
                try:
                    banner, ttl = services.grab_banner(connection, port, self.config.banner_timeout)
                except OSError:
                    pass
            connection.close()
            return "open", latency, banner, ttl
        return "filtered", 0.0, "", None

    def scan(self, address, ports):
        if self.config.syn:
            records = self._scan_syn(address, ports)
        else:
            records = self._scan_connect(address, ports)

        results = []
        ttl_values = []
        latencies = []
        for port, state, latency, banner, ttl in sorted(records):
            service = services.service_name(port)
            version = services.identify(banner, service) if banner else ""
            results.append(PortResult(port, state, service, version, clean_banner(banner)))
            if ttl is not None:
                ttl_values.append(ttl)
            if state == "open":
                latencies.append(latency)

        responding = sum(1 for item in results if item.state in ("open", "closed"))
        return HostResult(
            address=address,
            state="up" if responding else "down",
            latency=sum(latencies) / len(latencies) if latencies else 0.0,
            os_guess=guess_os(ttl_values),
            ports=results,
            closed=sum(1 for item in results if item.state == "closed"),
            filtered=sum(1 for item in results if item.state == "filtered"),
        )

    def _scan_connect(self, address, ports):
        records = []
        with ThreadPoolExecutor(max_workers=self.config.workers) as pool:
            futures = {pool.submit(self.probe, address, port): port for port in ports}
            for future in as_completed(futures):
                port = futures[future]
                try:
                    state, latency, banner, ttl = future.result()
                except Exception:
                    state, latency, banner, ttl = "filtered", 0.0, b"", None
                records.append((port, state, latency, banner, ttl))
        return records

    def _scan_syn(self, address, ports):
        from .synscan import syn_scan

        states = syn_scan(address, ports, self.config.timeout, self.config.retries)
        records = []
        for port in ports:
            state = states.get(port, "filtered")
            if state == "open":
                _, latency, banner, ttl = self.probe(address, port)
            else:
                latency, banner, ttl = 0.0, b"", None
            records.append((port, state, latency, banner, ttl))
        return records
