"""Command line: python -m appsec_aggregator ingest --semgrep r.json --zap z.json ..."""
from __future__ import annotations

import argparse
import os
import sys

from .parsers import GrypeParser, SemgrepParser, SonarQubeParser, ZapParser
from .prioritization import Prioritizer
from .repository import FindingRepository


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="appsec_aggregator", description=__doc__)
    ap.add_argument("--dsn", default=os.environ.get("DATABASE_URL", "postgresql://appsec@localhost/appsec"))
    sub = ap.add_subparsers(dest="command", required=True)

    ing = sub.add_parser("ingest", help="parse reports, prioritise and store findings")
    ing.add_argument("--target", default="juice-shop")
    ing.add_argument("--schema", default="/app/db/schema.sql")
    ing.add_argument("--semgrep")
    ing.add_argument("--sonarqube")
    ing.add_argument("--zap")
    ing.add_argument("--zap-scope", default="juice-shop", help="host kept in ZAP results")
    ing.add_argument("--grype")
    ing.add_argument("--triage", help="JSON file of locations confirmed by exploitation")

    sub.add_parser("summary", help="print findings per tool and priority")
    args = ap.parse_args(argv)

    repo = FindingRepository(args.dsn)
    try:
        if args.command == "ingest":
            repo.init_schema(args.schema)
            prioritizer = Prioritizer.with_triage_file(args.triage)
            jobs = [
                ("semgrep", args.semgrep, SemgrepParser()),
                ("sonarqube", args.sonarqube, SonarQubeParser()),
                ("zap", args.zap, ZapParser(in_scope_host=args.zap_scope)),
                ("grype", args.grype, GrypeParser()),
            ]
            for tool, path, parser in jobs:
                if not path:
                    continue
                findings = prioritizer.apply(parser.parse_file(path))
                run_id = repo.start_run(tool, args.target, path)
                saved = repo.save(findings, run_id)
                print(f"{tool:<10} {saved:>4} findings from {path}")
        for tool, priority, count in repo.summary():
            print(f"{tool:<10} {priority} {count:>4}")
    finally:
        repo.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
