"""Shared, normalized event model. Timestamps are epoch seconds in UTC."""
from dataclasses import dataclass
from datetime import datetime, timezone


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


@dataclass(frozen=True)
class Event:
    ts: float
    kind: str
    src: str
    dst: str
    source: str
    ref: str
    port: int | None = None
    service: str = ""
    domain: str = ""

    def as_evidence(self):
        return {
            "time": utc(self.ts), "kind": self.kind, "src": self.src,
            "dst": self.dst, "port": self.port, "service": self.service,
            "domain": self.domain, "source": self.source, "ref": self.ref,
        }
