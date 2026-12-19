"""Simple explainable, configurable rolling-window detectors."""
from collections import defaultdict, deque, Counter
from math import log2
from pathlib import Path
import yaml
from .model import utc

KINDS = {"port_scan", "brute_force", "suspicious_dns"}
RESPONSES = {
    "port_scan": ["Validate that the source is not an authorized scanner; preserve the PCAP.", "If confirmed unauthorized, restrict the source at the lab firewall and review exposed services.", "Remove unnecessary exposures, correct firewall rules, and verify legitimate connectivity."],
    "brute_force": ["Check the authentication timeline and look for subsequent successful logins.", "If confirmed, restrict the source and protect the targeted accounts without locking out legitimate users.", "Reset affected credentials if compromise is confirmed, strengthen MFA/rate limits, and verify normal access."],
    "suspicious_dns": ["Inspect the query labels, frequency, destination and owning process; entropy alone is not proof.", "If investigation confirms malicious traffic, restrict the domain or isolate the affected lab host.", "Remove the confirmed cause, restore legitimate DNS access, and monitor for recurrence."],
}


def load_rules(path):
    cfg = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    rows = cfg["rules"]
    if not isinstance(rows, list) or not rows:
        raise ValueError("Rules must be a non-empty list")
    seen = set()
    for r in rows:
        for key in ("id", "kind", "title", "threshold", "window_seconds", "severity", "attack"):
            if key not in r:
                raise ValueError(f"Missing rule field: {key}")
        if r["kind"] not in KINDS or r["id"] in seen:
            raise ValueError("Unknown detector or duplicate rule ID")
        seen.add(r["id"])
        if not isinstance(r["threshold"], int) or r["threshold"] < 1 or r["window_seconds"] <= 0:
            raise ValueError("Rule thresholds/windows must be positive")
        if r["severity"] not in {"low", "medium", "high", "critical"}:
            raise ValueError("Invalid severity")
        if r["kind"] == "suspicious_dns" and not (0 <= float(r["min_entropy"]) <= 8 and int(r["min_label_length"]) > 0):
            raise ValueError("Invalid DNS parameters")
    return rows


def entropy(label):
    if not label:
        return 0.0
    return -sum((n / len(label)) * log2(n / len(label)) for n in Counter(label).values())


def group_and_score(e, r):
    kind = r["kind"]
    if kind == "port_scan" and e.kind == "syn":
        return (e.src, e.dst), None
    if kind == "brute_force" and e.kind == "auth_failure":
        return (e.src, e.dst, e.service), None
    if kind == "suspicious_dns" and e.kind == "dns":
        candidates = [s for s in e.domain.split(".")[:-1] if len(s) >= r["min_label_length"]]
        score = max(map(entropy, candidates), default=0.0)
        if score >= r["min_entropy"]:
            return (e.src, e.domain), score
    return None, None


def detect(events, rules):
    events = sorted(events, key=lambda e: e.ts)
    findings = []
    for r in rules:
        windows = defaultdict(deque)
        last_alert = {}
        for e in events:
            key, score = group_and_score(e, r)
            if key is None:
                continue
            q = windows[key]
            while q and e.ts - q[0][0].ts > r["window_seconds"]:
                q.popleft()
            q.append((e, score))
            if r["kind"] == "port_scan":
                value = len({v.port for v, _ in q})
                metric = "distinct_destination_ports"
            else:
                value = len(q)
                metric = "failed_logins" if r["kind"] == "brute_force" else "suspicious_dns_queries"
            if value < r["threshold"] or e.ts - last_alert.get(key, float("-inf")) < r["window_seconds"]:
                continue
            last_alert[key] = e.ts
            indicators = [{"type": "ip", "value": e.src}]
            if e.domain:
                indicators.append({"type": "domain", "value": e.domain})
            evidence = [v.as_evidence() for v, _ in q]
            details = {"metric": metric, "observed": value, "threshold": r["threshold"], "window_seconds": r["window_seconds"]}
            if score is not None:
                details.update(entropy_bits=round(score, 3), min_entropy=r["min_entropy"], min_label_length=r["min_label_length"])
            findings.append({
                "rule_id": r["id"], "title": r["title"], "severity": r["severity"], "mitre": r["attack"],
                "status": "suspected — analyst review required", "first_seen": utc(q[0][0].ts), "last_seen": utc(e.ts),
                "source": e.src, "target": e.dst, "service": e.service, "indicators": indicators,
                "details": details, "evidence": evidence,
                "response": {"investigate": RESPONSES[r["kind"]][0], "contain": RESPONSES[r["kind"]][1], "eradicate_recover": RESPONSES[r["kind"]][2]},
            })
    findings.sort(key=lambda f: (f["last_seen"], f["rule_id"], f["source"]))
    for i, f in enumerate(findings, 1):
        f["alert_id"] = f"A-{i:04d}"
    return findings
