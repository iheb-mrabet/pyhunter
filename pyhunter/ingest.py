"""Offline parsing only: no packets are transmitted or live traffic captured."""
import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree as ET
from .model import Event


def parse_pcap(path):
    from scapy.all import DNS, DNSQR, IP, IPv6, TCP, PcapReader
    name = Path(path).name
    with PcapReader(str(path)) as packets:
        for i, p in enumerate(packets, 1):
            net = p[IP] if IP in p else p[IPv6] if IPv6 in p else None
            if net is None:
                continue
            src, dst = net.src, net.dst
            if TCP in p and int(p[TCP].flags) & 0x12 == 0x02:
                yield Event(float(p.time), "syn", src, dst, name, f"packet:{i}", port=int(p[TCP].dport))
            if DNS in p and DNSQR in p and p[DNS].qr == 0:
                raw = p[DNSQR].qname
                domain = raw.decode("ascii", errors="replace").rstrip(".").lower()
                if domain:
                    yield Event(float(p.time), "dns", src, dst, name, f"packet:{i}", domain=domain)


# OpenSSH failed-password and invalid-user events; successful logins are ignored.
FAILED = re.compile(r"sshd(?:\[\d+\])?:\s+Failed password for (?:invalid user )?\S+ from ([0-9a-fA-F:.]+) port \d+", re.I)
SYSLOG = re.compile(r"^(\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+(\S+)")
ISOLOG = re.compile(r"^(\d{4}-\d\d-\d\dT\S+)\s+(\S+)")


def parse_auth(path, year=2026):
    name = Path(path).name
    with open(path, encoding="utf-8", errors="replace") as stream:
        for i, line in enumerate(stream, 1):
            failed = FAILED.search(line)
            if not failed:
                continue
            try:
                src = str(ipaddress.ip_address(failed.group(1)))
                stamp = ISOLOG.match(line)
                if stamp:
                    dt = datetime.fromisoformat(stamp.group(1).replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                else:
                    stamp = SYSLOG.match(line)
                    if not stamp:
                        continue
                    dt = datetime.strptime(f"{year} {stamp.group(1)}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            yield Event(dt.timestamp(), "auth_failure", src, stamp.group(2), name, f"line:{i}", service="ssh")


def parse_evtx_xml(xml, source="Security.evtx", ref="record:1"):
    """Normalize Windows 4625 failed remote-interactive (RDP) logons."""
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    root = ET.fromstring(xml)
    if root.findtext("e:System/e:EventID", namespaces=ns) != "4625":
        return None
    data = {n.get("Name"): n.text for n in root.findall("e:EventData/e:Data", ns)}
    if data.get("LogonType") != "10":
        return None
    try:
        src = str(ipaddress.ip_address(data.get("IpAddress") or ""))
        stamp = root.find("e:System/e:TimeCreated", ns)
        dt = datetime.fromisoformat(stamp.get("SystemTime").replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    host = root.findtext("e:System/e:Computer", default="unknown", namespaces=ns)
    return Event(dt.timestamp(), "auth_failure", src, host, source, ref, service="rdp")


def parse_evtx(path):
    from Evtx.Evtx import Evtx
    with Evtx(str(path)) as log:
        for i, record in enumerate(log.records(), 1):
            try:
                event = parse_evtx_xml(record.xml(), Path(path).name, f"record:{i}")
            except ET.ParseError:
                continue
            if event:
                yield event
