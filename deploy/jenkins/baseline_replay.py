"""Plan and queue baseline replays for accepted verdicts that name retired modules.

A trusted-baseline change (for example the namespace migration that retired `PEqualNP.*`)
leaves finished ACCEPTED verdicts whose dependency manifest no longer resolves on main, so
`merge_proofs.py` can never merge them. The manifest is only refreshed by a new verification
run against the current baseline.

Run this on the CI host, against the routed-jobs database:

    python3 baseline_replay.py --database /opt/goldbach-ci/jobs.sqlite3 \
        --github-key /etc/goldbach-ci/github-app.pem --plan-out /tmp/replay-plan.jsonl

Without `--enqueue` it only writes the plan. With `--enqueue` it queues one authoritative job
per planned head, using the `baseline-replay:<finished run>:<gap>` trigger that
`formal_proof.judge` understands. Use `--only-pr` to rehearse a few pull requests first.

The desk authorizes a replayed run only when its finished run is listed in
`goldbach_baseline_replays`, so feed the same plan to `deploy/allow_baseline_replay.py` on
the desk host before the queued jobs reach the runner.

GitHub calls stay minimal: one tree read and one GraphQL query per hundred candidates. The
whole CI shares one App installation token, so per-pull-request REST calls exhaust it.
"""

import argparse
import json
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path

from event_jobs import initialize
from github_app import GitHubApp
from github_revision import REPO, SHA
from verdict_manifest import MODULE, module_path


def retired_modules(record):
    """Modules the current manifest grammar rejects, i.e. dependencies that no longer resolve."""
    manifest = record.get("manifest") or {}
    entries = list(manifest.get("rests_on") or []) + list(manifest.get("defs") or [])
    names = {entry.get("module") for entry in entries if isinstance(entry, dict)}
    return sorted(name for name in names
                  if isinstance(name, str) and not MODULE.fullmatch(name))


def candidates(db):
    """Every delivered ACCEPTED verdict whose manifest still names retired modules."""
    rows = db.execute("""
        SELECT j.id, j.sha, j.pr, r.run_id, o.payload
        FROM ci_jobs j JOIN desk_runs r ON r.job_id = j.id
        JOIN desk_outbox o ON o.run = r.run_id AND o.attempt = 1
        WHERE j.kind = 'authoritative' AND j.pr > 0 ORDER BY j.id
    """)
    for job_id, sha, pr, run_id, payload in rows:
        record = json.loads(payload)
        stale = retired_modules(record)
        if record.get("verdict") != "ACCEPTED" or not stale:
            continue
        yield {
            "job_id": job_id,
            "pr": pr,
            "head": sha,
            "run_id": run_id,
            "gap": record.get("lemma_id"),
            "kind": record.get("kind", "prove"),
            "module": record.get("module"),
            "retired": stale,
        }


def local_skip_reason(item, tree, merged_jobs):
    """Checks that need no GitHub call. Most retired manifests belong to published proofs."""
    if not isinstance(item["gap"], str) or not item["gap"].startswith("L-"):
        return "verdict has no task id"
    module = item["module"]
    if isinstance(module, str) and module and "lean/" + module_path(module) in tree:
        return "the proof path already exists on main"
    if item["job_id"] in merged_jobs:
        return "this job was already merged"
    return None


def remote_skip_reason(item, state):
    if state is None:
        return "GitHub does not list this pull request"
    if state[0] != "OPEN":
        return "pull request is not open"
    if state[1] != item["head"]:
        return "pull request head changed since the accepted run"
    return None


def pull_request_states(app, numbers):
    """(state, head SHA) per pull request, a hundred per GraphQL query."""
    _, owner, name = REPO.strip("/").split("/")
    repository = (owner, name)
    states = {}
    ordered = sorted(set(numbers))
    for start in range(0, len(ordered), 100):
        chunk = ordered[start:start + 100]
        fields = "\n".join(
            f"    pr{number}: pullRequest(number: {number}) {{ number state headRefOid }}"
            for number in chunk)
        query = ('query {\n  repository(owner: "%s", name: "%s") {\n' % repository
                 + fields + "\n  }\n}")
        payload = app.request("POST", "/graphql", {"query": query})
        if not isinstance(payload, dict) or payload.get("errors"):
            raise ValueError("GitHub GraphQL reported errors: "
                             + json.dumps((payload or {}).get("errors"))[:400])
        data = (payload.get("data") or {}).get("repository") or {}
        for value in data.values():
            if value:
                states[value["number"]] = (value["state"], value["headRefOid"])
    return states


def revision_tree(app, revision):
    """Main tree paths, mirroring merge_proofs.revision_tree without importing the merger."""
    if not SHA.fullmatch(revision):
        raise ValueError("Expected a full GitHub revision")
    commit = app.request("GET", f"{REPO}/git/commits/{revision}")
    tree_sha = commit["tree"]["sha"]
    if commit["sha"] != revision or not SHA.fullmatch(tree_sha):
        raise ValueError("GitHub returned a different merge base")
    tree = app.request("GET", f"{REPO}/git/trees/{tree_sha}?recursive=1")
    if tree["sha"] != tree_sha or tree["truncated"]:
        raise ValueError("GitHub did not return the complete main tree")
    return {entry["path"]: entry for entry in tree["tree"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--github-key", required=True, type=Path)
    parser.add_argument("--plan-out", type=Path)
    parser.add_argument("--only-pr", type=int, action="append", default=[],
                        help="restrict the plan and the queue to these pull requests")
    parser.add_argument("--enqueue", action="store_true",
                        help="queue one authoritative replay job per planned head")
    args = parser.parse_args()

    app = GitHubApp(str(args.github_key))
    main_sha = app.request("GET", f"{REPO}/git/ref/heads/main")["object"]["sha"]
    tree = revision_tree(app, main_sha)

    planned, skipped, pending = [], [], []
    with closing(sqlite3.connect(args.database, timeout=15)) as db:
        initialize(db)
        # proof_merges records every attempt; only state='merged' means the proof is published.
        merged_jobs = {row[0] for row in db.execute(
            "SELECT job_id FROM proof_merges WHERE state='merged'")} if db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='proof_merges'").fetchone() else set()
        only = set(args.only_pr)
        for item in candidates(db):
            if only and item["pr"] not in only:
                continue
            reason = local_skip_reason(item, tree, merged_jobs)
            if reason:
                skipped.append({**item, "skip": reason})
            else:
                pending.append(item)

        states = pull_request_states(app, [item["pr"] for item in pending])
        for item in pending:
            reason = remote_skip_reason(item, states.get(item["pr"]))
            if reason:
                skipped.append({**item, "skip": reason})
                continue
            # ci_jobs is unique per (kind, sha, pr, trigger): a failed replay needs a new attempt.
            prefix = f"baseline-replay:{item['run_id']}:{item['gap']}"
            attempt = db.execute(
                "SELECT count(*) FROM ci_jobs WHERE kind='authoritative' AND sha=? AND pr=?"
                " AND (trigger=? OR trigger LIKE ?)",
                (item["head"], item["pr"], prefix, prefix + ":%")).fetchone()[0] + 1
            item["trigger"] = f"{prefix}:{attempt}"
            planned.append(item)

        if args.enqueue:
            with db:
                for item in planned:
                    db.execute("""INSERT OR IGNORE INTO ci_jobs
                                  (kind, sha, pr, trigger, source_delivery)
                                  VALUES ('authoritative', ?, ?, ?, ?)""",
                               (item["head"], item["pr"], item["trigger"],
                                f"baseline-replay:{item['run_id']}"))

    if args.plan_out:
        args.plan_out.write_text(
            "".join(json.dumps(item, sort_keys=True) + "\n" for item in planned), encoding="utf-8")

    print(json.dumps({
        "planned": len(planned),
        "enqueued": len(planned) if args.enqueue else 0,
        "skipped": len(skipped),
        "skip_reasons": dict(Counter(item["skip"] for item in skipped)),
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
