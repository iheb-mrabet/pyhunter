"""PyHunter CLI. Run with python -m pyhunter --help."""
import argparse
import os
import sys
from pathlib import Path
from .ingest import parse_pcap, parse_auth, parse_evtx
from .detect import detect, load_rules
from .enrich import Enricher
from .report import build_report, save_report


def main(argv=None):
    parser = argparse.ArgumentParser(description="PyHunter: offline PCAP/auth-log analysis and IOC enrichment")
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--auth-log", type=Path, required=True)
    parser.add_argument("--evtx", type=Path, help="Optional Windows Security.evtx input")
    parser.add_argument("--year", type=int, default=2026, help="Year for classic syslog timestamps (assumed UTC)")
    parser.add_argument("--rules", type=Path, default=Path("config/rules.yaml"))
    parser.add_argument("--cache", type=Path, default=Path("data/ioc_cache.json"))
    parser.add_argument("--out", type=Path, default=Path("reports"))
    parser.add_argument("--online", action="store_true", help="Enable public IOC queries (off by default)")
    parser.add_argument("--allow-ioc", action="append", default=[], help="Explicitly authorize a non-sensitive public IOC for online lookup; repeat for each")
    args = parser.parse_args(argv)
    inputs = [args.pcap, args.auth_log] + ([args.evtx] if args.evtx else [])
    try:
        rules = load_rules(args.rules)
        events = list(parse_pcap(args.pcap)) + list(parse_auth(args.auth_log, args.year))
        if args.evtx:
            events += list(parse_evtx(args.evtx))
        alerts = detect(events, rules)
        enricher = Enricher(args.cache, online=args.online, api_key=os.getenv("VT_API_KEY"), allowed=args.allow_ioc)
        looked_up = {}
        for a in alerts:
            a["enrichment"] = []
            for ioc in a["indicators"]:
                key = (ioc["type"], ioc["value"])
                if key not in looked_up:
                    looked_up[key] = enricher.enrich(*key)
                a["enrichment"].append(looked_up[key])
        report = build_report(events, alerts, inputs, args.rules, args.online)
        save_report(report, args.out)
    except (OSError, ValueError, ImportError, KeyError) as exc:
        print(f"PyHunter error: {exc}", file=sys.stderr)
        return 2
    print(f"[PyHunter] {len(events)} normalized events | {len(alerts)} suspected alerts")
    for a in alerts:
        print(f"  {a['alert_id']} {a['severity'].upper()} {a['rule_id']} {a['source']} -> {a['mitre']}")
    print(f"Reports: {args.out / 'report.html'} and {args.out / 'report.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
