import argparse
import sys
import time
from datetime import datetime

from . import __version__
from .engine import Engine, ScanConfig
from .reporting import render
from .targets import TOP_PORTS, expand_hosts, parse_ports

TIMINGS = {
    0: (0.6, 5.0, 10, 2),
    1: (1.0, 3.0, 25, 1),
    2: (0.8, 2.0, 50, 1),
    3: (1.0, 1.0, 100, 0),
    4: (0.6, 0.5, 200, 0),
    5: (0.3, 0.25, 400, 0),
}


def build_parser():
    parser = argparse.ArgumentParser(
        prog="pscan",
        description="TCP port scanner with service and version detection",
    )
    parser.add_argument("targets", nargs="?", help="targets, ranges, CIDRs or hostnames")
    parser.add_argument("-iL", dest="input_file", help="read targets from a file")
    parser.add_argument("-p", "--ports", help="ports, ranges or top-N")
    parser.add_argument("--top-ports", type=int, dest="top_ports", help="scan the first N common ports")
    parser.add_argument("-sT", "--tcp", action="store_true", help="TCP connect scan")
    parser.add_argument("-sS", "--syn", action="store_true", help="TCP SYN scan")
    parser.add_argument("-T", "--timing", type=int, choices=range(0, 6), default=3, help="timing template 0-5")
    parser.add_argument("--timeout", type=float, help="per-port timeout in seconds")
    parser.add_argument("--banner-timeout", type=float, help="banner read timeout in seconds")
    parser.add_argument("-w", "--workers", type=int, help="maximum parallel connections")
    parser.add_argument("--no-banner", action="store_true", help="skip banner grabbing")
    parser.add_argument("--show-closed", action="store_true", help="show closed and filtered ports")
    parser.add_argument("-oN", dest="normal_out", help="write normal output")
    parser.add_argument("-oJ", dest="json_out", help="write JSON output")
    parser.add_argument("-oX", dest="xml_out", help="write XML output")
    parser.add_argument("-oG", dest="grep_out", help="write grepable output")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="increase verbosity")
    parser.add_argument("--version", action="version", version=f"pscan {__version__}")
    return parser


def read_targets(options):
    if options.targets and options.input_file:
        raise ValueError("use either targets or -iL, not both")
    if options.input_file:
        if options.input_file == "-":
            text = sys.stdin.read()
        else:
            with open(options.input_file, encoding="utf-8") as handle:
                text = handle.read()
        specs = []
        for line in text.splitlines():
            line = line.partition(chr(35))[0].strip()
            if line:
                specs.append(line)
        return expand_hosts(",".join(specs))
    if not options.targets:
        raise ValueError("no targets specified")
    return expand_hosts(options.targets)


def select_ports(options):
    if options.top_ports is not None:
        if not 1 <= options.top_ports <= len(TOP_PORTS):
            raise ValueError(f"top-ports count must be between 1 and {len(TOP_PORTS)}")
        return list(TOP_PORTS[: options.top_ports])
    return parse_ports(options.ports)


def make_config(options):
    timeout, banner_timeout, workers, retries = TIMINGS[options.timing]
    if options.timeout is not None:
        timeout = options.timeout
    if options.banner_timeout is not None:
        banner_timeout = options.banner_timeout
    if options.workers is not None:
        workers = options.workers
    if timeout <= 0 or banner_timeout <= 0 or workers < 1:
        raise ValueError("timeout and worker values must be positive")
    if options.syn and options.tcp:
        raise ValueError("select one scan type")
    return ScanConfig(
        timeout=timeout,
        banner_timeout=banner_timeout,
        workers=workers,
        retries=retries,
        banners=not options.no_banner,
        syn=options.syn,
    )


def command_line():
    return " ".join(["python3", "scan.py", *sys.argv[1:]])


def output_targets(options):
    return {
        "normal": options.normal_out,
        "json": options.json_out,
        "xml": options.xml_out,
        "grepable": options.grep_out,
    }


def run(options):
    hosts = read_targets(options)
    ports = select_ports(options)
    config = make_config(options)
    engine = Engine(config)
    started = datetime.now().astimezone()
    clock = time.perf_counter()
    results = []
    for index, address in enumerate(hosts, 1):
        if options.verbose:
            print(f"[*] scanning {address} ({index}/{len(hosts)})", file=sys.stderr)
        results.append(engine.scan(address, ports))
    duration = time.perf_counter() - clock
    command = command_line()
    outputs = output_targets(options)
    selected = {name: path for name, path in outputs.items() if path}
    if not selected:
        selected = {"normal": None}
    for name, path in selected.items():
        text = render(name, results, command, started, duration, options.show_closed)
        if path:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text + "\n")
        else:
            print(text)
    return 0


def main(argv=None):
    parser = build_parser()
    options = parser.parse_args(argv)
    try:
        return run(options)
    except KeyboardInterrupt:
        print("\npscan: interrupted", file=sys.stderr)
        return 130
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"pscan: {exc}", file=sys.stderr)
        return 2
