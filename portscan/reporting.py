import json
import xml.etree.ElementTree as ET
from datetime import datetime


def timestamp(value):
    return value.strftime("%a %b %d %H:%M:%S %Z %Y")


def shown_ports(host, show_closed):
    if show_closed:
        return host.ports
    return [item for item in host.ports if item.state == "open"]


def format_normal(hosts, command, started, duration, show_closed):
    lines = [
        f"pscan 1.0",
        f"scan initiated {timestamp(started)}",
        f"command: {command}",
    ]
    for host in hosts:
        rows = shown_ports(host, show_closed)
        hidden = len(host.ports) - len(rows)
        lines.append("")
        lines.append(f"Nmap scan report for {host.address}")
        if host.state == "up":
            lines.append(f"Host is up ({host.latency / 1000:.3f}s latency).")
        else:
            lines.append("Host is down.")
        if hidden:
            lines.append(f"Not shown: {hidden} closed or filtered tcp ports")
        lines.append("PORT       STATE    SERVICE         VERSION")
        for item in rows:
            lines.append(
                f"{item.port:<10}{item.state:<9}{item.service:<16}{item.version}"
            )
        if host.os_guess:
            lines.append(f"OS guess: {host.os_guess}")
    finished = datetime.now().astimezone()
    lines.append("")
    lines.append(f"pscan done at {timestamp(finished)} in {duration:.2f} seconds")
    return "\n".join(lines)


def host_record(host, show_closed):
    return {
        "address": host.address,
        "state": host.state,
        "latency_ms": round(host.latency, 3),
        "os_guess": host.os_guess,
        "ports": [
            {
                "port": item.port,
                "state": item.state,
                "service": item.service,
                "version": item.version,
                "banner": item.banner,
            }
            for item in shown_ports(host, show_closed)
        ],
    }


def format_json(hosts, command, started, duration, show_closed):
    payload = {
        "scanner": "pscan",
        "version": "1.0",
        "command": command,
        "started": started.isoformat(),
        "duration_seconds": round(duration, 3),
        "hosts": [host_record(host, show_closed) for host in hosts],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_xml(hosts, command, started, duration, show_closed):
    root = ET.Element("pscanrun", {"version": "1.0"})
    ET.SubElement(root, "command").text = command
    ET.SubElement(root, "started", {"epoch": str(int(started.timestamp()))}).text = started.isoformat()
    ET.SubElement(root, "finished", {"seconds": f"{duration:.3f}"})
    for host in hosts:
        node = ET.SubElement(
            root,
            "host",
            {"address": host.address, "state": host.state},
        )
        ET.SubElement(node, "latency", {"unit": "ms"}).text = f"{host.latency:.3f}"
        if host.os_guess:
            ET.SubElement(node, "os").text = host.os_guess
        ports = ET.SubElement(node, "ports")
        for item in shown_ports(host, show_closed):
            port = ET.SubElement(
                ports,
                "port",
                {"portid": str(item.port), "protocol": "tcp", "state": item.state},
            )
            ET.SubElement(port, "service", {"name": item.service})
            if item.version:
                ET.SubElement(port, "version").text = item.version
    return ET.tostring(root, encoding="unicode")


def format_grepable(hosts, show_closed):
    lines = []
    for host in hosts:
        ports = []
        for item in shown_ports(host, show_closed):
            ports.append(
                f"{item.port}/{item.state}/tcp//{item.service}/{item.version}//"
            )
        lines.append(
            f"Host: {host.address} () Ports: {','.join(ports)}"
        )
    return "\n".join(lines)


def render(format_name, hosts, command, started, duration, show_closed):
    if format_name == "json":
        return format_json(hosts, command, started, duration, show_closed)
    if format_name == "xml":
        return format_xml(hosts, command, started, duration, show_closed)
    if format_name == "grepable":
        return format_grepable(hosts, show_closed)
    return format_normal(hosts, command, started, duration, show_closed)
