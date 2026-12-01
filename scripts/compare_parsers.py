"""Compare our packet parser with Scapy on whole captures, field by field. Needs Scapy (a test tool).

    python -m scripts.compare_parsers FILE.pcap ... > result.json       (exit code 1 on any difference)
"""
import hashlib
import json
import os
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ngfw.dataplane.packet import decode_frame, read_capture  # noqa: E402


def main() -> int:
    import scapy.layers.inet6  # noqa: F401
    import scapy.layers.l2  # noqa: F401
    from scapy.utils import PcapReader

    from tests.network.scapy_reference import reference
    total, kinds, different, examples, files, ours, theirs = 0, Counter(), Counter(), [], [], 0.0, 0.0
    for path in sys.argv[1:]:
        with open(path, "rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        n = 0
        with open(path, "rb") as f, PcapReader(path) as reader:
            for (ts, link, frame), raw in zip(read_capture(f), reader, strict=True):
                t0 = time.perf_counter()
                got, why, _ = decode_frame(frame, link, ts)
                t1 = time.perf_counter()
                want, want_why = reference(raw)
                theirs += time.perf_counter() - t1
                ours += t1 - t0
                if want is not None:
                    want.ts = float(raw.time)
                    if got is not None and abs(got.ts - want.ts) < 1e-6:
                        got.ts = want.ts
                n += 1
                kinds[got.proto if got else why] += 1
                if (got, why) != (want, want_why):
                    different[f"{why or 'packet'} / {want_why or 'packet'}"] += 1
                    if len(examples) < 10:
                        examples.append({"file": os.path.basename(path), "packet": n, "ours": str((got, why)),
                                         "scapy": str((want, want_why))})
        total += n
        files.append({"file": os.path.basename(path), "sha256": digest, "packets": n})
    print(json.dumps({"packets": total, "different": sum(different.values()), "kinds_of_difference": dict(different),
                      "examples": examples, "packet_kinds": dict(kinds), "our_parse_seconds": round(ours, 1),
                      "reference_classify_seconds_excluding_scapy_parsing": round(theirs, 1), "files": files}, indent=1))
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main())
