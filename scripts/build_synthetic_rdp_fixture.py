"""Build the explicitly SYNTHETIC EVTX test fixture from a public training log.

Input: unmodified DeepBlueCLI evtx/smb-password-guessing-security.evtx.
No live traffic, no authentication, no changes to any Windows log.
"""
import argparse
import hashlib
import struct
import zlib
from pathlib import Path
from xml.etree import ElementTree as ET
from Evtx.Evtx import Evtx
from Evtx.Nodes import BXmlTypeNode, UnsignedDwordTypeNode

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SOURCE_BLOB_SHA1 = "e7ad9b8453d10b8c822c237684759f07639677e3"

def build(source, output):
    original = source.read_bytes()
    blob_sha = hashlib.sha1(b"blob " + str(len(original)).encode() + b"\0" + original).hexdigest()
    if blob_sha != SOURCE_BLOB_SHA1:
        raise ValueError("Source must match the documented DeepBlueCLI lab file")
    data = bytearray(original[:4096+65536])
    patch_count = 0
    with Evtx(str(source)) as evtx:
        chunk = next(evtx.chunks())
        assert chunk.offset() == 4096 and chunk.verify()
        for rec in chunk.records():
            if patch_count == 12:
                break
            root = ET.fromstring(rec.xml())
            fields = {n.get("Name"): n.text for n in root.findall("e:EventData/e:Data", NS)}
            assert root.findtext("e:System/e:EventID", namespaces=NS) == "4625"
            assert fields["LogonType"] == "3"
            nested = rec.root().substitutions()[-1]
            assert isinstance(nested, BXmlTypeNode)
            logon = nested.root().substitutions()[10]
            assert isinstance(logon, UnsignedDwordTypeNode) and logon.string() == "3"
            struct.pack_into("<I", data, logon.offset(), 10)
            patch_count += 1
        next_offset = chunk.next_record_offset()
        last_record_number = chunk.log_last_record_number()
    assert patch_count == 12
    # Retain exactly one original 64-KiB chunk and its existing internal templates.
    struct.pack_into("<QQQ", data, 8, 0, 0, last_record_number+1)
    struct.pack_into("<H", data, 0x2a, 1)
    struct.pack_into("<I", data, 0x78, 0)
    struct.pack_into("<I", data, 0x7c, zlib.crc32(data[:0x78]))
    off = 4096
    struct.pack_into("<I", data, off+0x34, zlib.crc32(data[off+0x200:off+next_offset]))
    struct.pack_into("<I", data, off+0x7c, zlib.crc32(data[off:off+0x78]+data[off+0x80:off+0x200]))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)
    with Evtx(str(output)) as log:
        assert log.get_file_header().verify()
        assert all(chunk.verify() for chunk in log.chunks())
        result = []
        for rec in log.records():
            root = ET.fromstring(rec.xml())
            fields = {n.get("Name"): n.text for n in root.findall("e:EventData/e:Data", NS)}
            result.append(fields["LogonType"])
        assert result.count("10")==12 and result.count("3")==95
    print("SYNTHETIC fixture:", output)
    print("12 type-10 positives; 95 type-3 controls; valid EVTX checksums")
    print("SHA256:", hashlib.sha256(data).hexdigest())

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    p.add_argument("output",type=Path)
    a=p.parse_args()
    build(a.source,a.output)
