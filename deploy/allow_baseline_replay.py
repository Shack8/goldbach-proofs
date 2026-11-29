"""List finished desk runs for one baseline replay.

`deploy/desk.py` authorizes a new run on an already-finished head only when the finished run
is listed in `goldbach_baseline_replays`, and each listing is consumed by the first
authorization that uses it. Feed this script the plan written by
`deploy/jenkins/baseline_replay.py`.

    python3 deploy/allow_baseline_replay.py --database "$STATE_DIRECTORY/verdicts.sqlite3" \
        --plan /tmp/replay-plan.jsonl

Without `--apply` it only reports what it would list. Run it before the queued replay jobs
reach the runner: the desk refuses a replay it cannot find in the table.
"""

import argparse
import json
import sqlite3
import time
from collections import Counter
from contextlib import closing
from pathlib import Path

REQUIRED = ("run_id", "pr", "head", "gap")


def read_plan(path):
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError:
            raise SystemExit(f"{path}:{number}: not a JSON object")
        if not isinstance(item, dict) or any(key not in item for key in REQUIRED):
            raise SystemExit(f"{path}:{number}: plan rows need {', '.join(REQUIRED)}")
        yield item


def check(conn, item):
    """Why this finished run cannot be listed, or None when it can."""
    lease = conn.execute(
        "SELECT * FROM goldbach_leases WHERE run_id = ?", (item["run_id"],)).fetchone()
    if lease is None:
        return "no lease carries this run"
    if lease["pr"] != item["pr"] or lease["head"] != item["head"] or lease["gap"] != item["gap"]:
        return "the lease does not match the planned pull request, head and task"
    if lease["released_at"] is not None:
        return "the lease was released"
    if lease["finished_at"] is None:
        return "the run has not finished"
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--reason", default="trusted baseline changed; replay against current main")
    parser.add_argument("--apply", action="store_true", help="write the listings")
    args = parser.parse_args()

    listed, refused = [], []
    with closing(sqlite3.connect(args.database, timeout=15)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("""CREATE TABLE IF NOT EXISTS goldbach_baseline_replays (
            run_id INTEGER PRIMARY KEY, at INTEGER NOT NULL, reason TEXT NOT NULL,
            used_at INTEGER, used_run INTEGER)""")
        for item in read_plan(args.plan):
            reason = check(conn, item)
            if reason:
                refused.append({**item, "skip": reason})
                continue
            prior = conn.execute("SELECT verdict FROM goldbach_leases WHERE run_id = ?",
                                 (item["run_id"],)).fetchone()["verdict"]
            listed.append({**item, "prior_verdict": prior})
        if args.apply:
            now = int(time.time())
            with conn:
                for item in listed:
                    conn.execute("""INSERT OR IGNORE INTO goldbach_baseline_replays
                                    (run_id, at, reason) VALUES (?, ?, ?)""",
                                 (item["run_id"], now,
                                  f"{args.reason} (prior verdict {item['prior_verdict']})"))

    print(json.dumps({
        "listed": len(listed) if args.apply else 0,
        "eligible": len(listed),
        "prior_verdicts": dict(Counter(item["prior_verdict"] for item in listed)),
        "refused": len(refused),
        "refusal_reasons": dict(Counter(item["skip"] for item in refused)),
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
