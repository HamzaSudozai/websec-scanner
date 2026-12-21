#!/usr/bin/env python3
"""
WebSec Scanner - CLI entry point.

Usage:
  python3 main.py -u https://example.com -o report.html
  python3 main.py -f targets.txt -o combined_report.html --json results.json
  python3 main.py -u example.com --verbose

IMPORTANT: Only run this against systems you are explicitly authorized to
test (e.g. a signed engagement / rules of authorization). Running this
against systems you don't have permission to test may be illegal in your
jurisdiction (e.g. under the Computer Fraud and Abuse Act, PECA, etc.).
"""
import argparse
import concurrent.futures
import dataclasses
import json
import os
import sys

from scanner import WebSecScanner
from report import generate_html_report


def try_generate_pdf(html_path, pdf_path):
    """Converts the HTML report to PDF using WeasyPrint. Returns True on success.
    Never lets a PDF failure take down the rest of the run - the HTML report
    is already written by the time this is called."""
    try:
        from weasyprint import HTML
    except ImportError:
        print("\n[!] --pdf requires the 'weasyprint' package, which isn't installed.\n"
              "    Install it with:\n"
              "      pip install weasyprint --break-system-packages\n"
              "    (or inside a venv: pip install weasyprint)\n"
              "    Skipping PDF generation - the HTML report is still available.",
              file=sys.stderr)
        return False
    try:
        HTML(html_path).write_pdf(pdf_path)
        return True
    except Exception as e:
        # Broad catch on purpose: OSError for missing system libs (pango/cairo),
        # AttributeError/TypeError for weasyprint<->pydyf version mismatches
        # (common when one came from apt and the other from pip) - either way
        # this should degrade to "no PDF" rather than crash the whole scan.
        print(f"\n[!] PDF generation failed: {type(e).__name__}: {e}\n"
              "    This is usually a version mismatch between 'weasyprint' and 'pydyf'\n"
              "    (e.g. one installed via apt, the other via pip). Try forcing matching\n"
              "    versions with:\n"
              "      pip install --upgrade --break-system-packages weasyprint pydyf\n"
              "    If that doesn't resolve it, use the browser fallback instead:\n"
              "    open the HTML report and use Print -> Save as PDF (Ctrl+P).\n"
              "    Skipping PDF generation - the HTML report is still available.",
              file=sys.stderr)
        return False


def run_single(target, timeout, verbose, cve_db=None, include_inferred=False):
    s = WebSecScanner(target, timeout=timeout, cve_db=cve_db, include_inferred=include_inferred)
    if verbose:
        print(f"\n=== Scanning {s.target_url} ===")
    return s.run(verbose=verbose)


def main():
    parser = argparse.ArgumentParser(
        description="Automated web vulnerability scanner and report generator."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-u", "--url", help="Single target URL/hostname to scan.")
    group.add_argument("-f", "--file", help="Path to a text file with one target URL/hostname per line.")

    parser.add_argument("-o", "--output", default="vulnerability_report.html",
                         help="Path to write the HTML report (default: vulnerability_report.html)")
    parser.add_argument("--json", dest="json_output", default=None,
                         help="Optional path to also write raw findings as JSON.")
    parser.add_argument("--pdf", dest="pdf_output", default=None,
                         help="Optional path to also write the report as PDF "
                              "(e.g. --pdf report.pdf). Requires 'weasyprint' "
                              "(pip install weasyprint --break-system-packages).")
    parser.add_argument("--timeout", type=int, default=10, help="Per-request timeout in seconds.")
    parser.add_argument("--threads", type=int, default=4,
                         help="Number of targets to scan concurrently when using -f.")
    parser.add_argument("--title", default="Web Vulnerability Assessment Report",
                         help="Title shown at the top of the HTML report.")
    parser.add_argument("--cve-db", default=None,
                         help="Optional path to an offline CVE index (SQLite). Enables the 'Component CVE candidates' "
                              "stage: banner versions are matched to CVEs with evidence labels. No network lookups.")
    parser.add_argument("--cve-include-inferred", action="store_true",
                         help="Also report matches inferred only from advisory text (experimental, lower precision).")
    parser.add_argument("--verbose", action="store_true", help="Print progress to stdout.")
    parser.add_argument("--i-am-authorized", action="store_true",
                         help="Confirms you have written authorization to test the target(s). "
                              "Required flag - the scan will not run without it.")

    args = parser.parse_args()

    if not args.i_am_authorized:
        print("ERROR: refusing to run without --i-am-authorized.\n"
              "This flag confirms you have explicit, written authorization (e.g. a signed\n"
              "engagement letter / rules of authorization) to security-test every target you pass in.",
              file=sys.stderr)
        sys.exit(1)

    if args.cve_db and not os.path.isfile(args.cve_db):
        print(f"ERROR: --cve-db file not found: {args.cve_db}", file=sys.stderr)
        sys.exit(2)

    targets = []
    if args.url:
        targets = [args.url]
    else:
        with open(args.file) as fh:
            targets = [line.strip() for line in fh if line.strip() and not line.strip().startswith("#")]

    results = []
    if len(targets) == 1:
        results.append(run_single(targets[0], args.timeout, args.verbose, args.cve_db, args.cve_include_inferred))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as ex:
            futures = {ex.submit(run_single, t, args.timeout, args.verbose, args.cve_db, args.cve_include_inferred): t for t in targets}
            for fut in concurrent.futures.as_completed(futures):
                try:
                    results.append(fut.result())
                except Exception as e:
                    print(f"[!] Failed to scan {futures[fut]}: {e}", file=sys.stderr)

    out_path = generate_html_report(results, args.output, report_title=args.title)
    print(f"\n[+] HTML report written to: {out_path}")

    if args.pdf_output:
        if try_generate_pdf(out_path, args.pdf_output):
            print(f"[+] PDF report written to: {args.pdf_output}")

    if args.json_output:
        serializable = []
        for r in results:
            serializable.append({
                "target": r.target,
                "started_at": r.started_at,
                "finished_at": r.finished_at,
                "errors": r.errors,
                "findings": [dataclasses.asdict(f) for f in r.sorted_findings()],
            })
        with open(args.json_output, "w") as f:
            json.dump(serializable, f, indent=2)
        print(f"[+] JSON results written to: {args.json_output}")

    # print quick summary to stdout
    for r in results:
        counts = r.counts_by_severity()
        print(f"  {r.target}: "
              f"CRIT={counts['CRITICAL']} HIGH={counts['HIGH']} MED={counts['MEDIUM']} "
              f"LOW={counts['LOW']} INFO={counts['INFO']}")


if __name__ == "__main__":
    main()
