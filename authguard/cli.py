"""
AuthGuard CLI — run authentication vulnerability scans against a target
you own or are explicitly authorized to test, and print a summary report.
"""
import argparse
import json
import sys

from authguard.timing_scanner import scan_usernames
from authguard.idor_scanner import scan_resource_ids, flagged_only


def run_timing_scan(args):
    candidates = args.usernames.split(",")
    results = scan_usernames(args.login_url, candidates, samples=args.samples)

    print(f"\n== Username Enumeration (Timing) Scan: {args.login_url} ==")
    for r in sorted(results, key=lambda r: -r.mean_ms):
        flag = f"LIKELY VALID ({r.confidence})" if r.likely_valid else "no signal"
        print(f"  {r.username:<20} mean={r.mean_ms:>7.2f}ms  stdev={r.stdev_ms:>6.2f}ms   {flag}")

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump([r.__dict__ for r in results], f, indent=2)
        print(f"  (report written to {args.json_out})")


def run_idor_scan(args):
    findings = scan_resource_ids(args.url_template, range(args.start, args.end + 1))
    flagged = flagged_only(findings)

    print(f"\n== IDOR / Access Control Scan: {args.url_template} ==")
    print(f"  probed IDs {args.start}-{args.end}: {len(flagged)} accessible / {len(findings)} total")
    for f in flagged:
        print(f"  [FLAGGED] id={f.resource_id}  status={f.status_code}  {f.note}")

    if args.json_out:
        with open(args.json_out, "w") as fh:
            json.dump([f.__dict__ for f in findings], fh, indent=2)
        print(f"  (report written to {args.json_out})")


def main():
    parser = argparse.ArgumentParser(
        description="AuthGuard — authentication & access-control vulnerability scanner. "
        "Use only against systems you own or are authorized to test."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    timing = sub.add_parser("timing", help="Scan for username enumeration via response timing")
    timing.add_argument("--login-url", required=True)
    timing.add_argument("--usernames", required=True, help="comma-separated candidate usernames")
    timing.add_argument("--samples", type=int, default=15)
    timing.add_argument("--json-out")
    timing.set_defaults(func=run_timing_scan)

    idor = sub.add_parser("idor", help="Scan a numeric-ID endpoint for broken access control")
    idor.add_argument("--url-template", required=True, help='e.g. "http://host/api/orders/{id}"')
    idor.add_argument("--start", type=int, default=1)
    idor.add_argument("--end", type=int, default=20)
    idor.add_argument("--json-out")
    idor.set_defaults(func=run_idor_scan)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    sys.exit(main())
