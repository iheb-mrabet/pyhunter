"""Create entirely synthetic packet/log fixtures. No network activity."""
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap

BASE = datetime(2026, 12, 19, 15, 0, 0, tzinfo=timezone.utc)
SRC_SCAN = "192.0.2.10"
SRC_AUTH = "192.0.2.20"
SRC_DNS = "192.0.2.30"
DST = "198.51.100.10"
DOMAIN = "a9z8x7w6v5u4t3s2r1q0p9n8m7k6j5h4.test"


def generate(out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    packets = []

    def add(packet, sec):
        # Explicit Ethernet addresses avoid interface discovery and resolution.
        p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / packet
        p.time = BASE.timestamp() + sec
        packets.append(p)

    # Benign: a few connections to the same web service; not a scan.
    for i in range(5):
        add(IP(src="192.0.2.40", dst=DST) / TCP(sport=43000+i, dport=443, flags="S"), i)
    # Synthetic scan-shaped evidence: 12 distinct TCP destination ports in 12 s.
    for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3389]):
        add(IP(src=SRC_SCAN, dst=DST) / TCP(sport=45000+i, dport=port, flags="S"), 10+i)
    add(IP(src="192.0.2.41", dst="198.51.100.53") / UDP(sport=53001, dport=53) / DNS(rd=1, qd=DNSQR(qname="intranet.test")), 30)
    add(IP(src=SRC_DNS, dst="198.51.100.53") / UDP(sport=53002, dport=53) / DNS(rd=1, qd=DNSQR(qname=DOMAIN)), 40)
    wrpcap(str(out / "lab.pcap"), packets)

    lines = [f"{BASE.isoformat()} lab-server sshd[100]: Accepted password for labuser from 192.0.2.40 port 50000 ssh2"]
    for i in range(12):
        stamp = (BASE + timedelta(seconds=60 + i * 3)).isoformat()
        lines.append(f"{stamp} lab-server sshd[200]: Failed password for invalid user labuser from {SRC_AUTH} port {52000+i} ssh2")
    for i in range(2):
        stamp = (BASE + timedelta(seconds=120+i)).isoformat()
        lines.append(f"{stamp} lab-server sshd[300]: Failed password for labuser from 192.0.2.50 port {53000+i} ssh2")
    (out / "auth.log").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # These are explicit synthetic fixtures, not VirusTotal results or live reputation.
    cache = {f"ip:{ip}": {"provider": "synthetic_lab_fixture", "status": "fixture_only", "saved_at": time.time(), "note": "Reserved example IP; no real reputation claim"} for ip in [SRC_SCAN, SRC_AUTH, SRC_DNS]}
    cache[f"domain:{DOMAIN}"] = {"provider": "synthetic_lab_fixture", "status": "fixture_only", "saved_at": time.time(), "note": "Synthetic .test domain; no real reputation claim"}
    # Do not silently overwrite an analyst's cache. Demo output must be a dedicated directory.
    target = out / "ioc_cache.json"
    if not target.exists():
        target.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    print(f"Synthetic lab fixtures: {out}/lab.pcap, {out}/auth.log, {target}")


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", default="data")
    generate(p.parse_args().out)
