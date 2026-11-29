"""Persist Jenkins dispatches and collect results for queued CI tasks."""

import logging
import os
from urllib.error import HTTPError, URLError


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS jenkins_dispatches (
        job_id INTEGER PRIMARY KEY, jenkins_job TEXT NOT NULL,
        queue_id INTEGER, build_number INTEGER, result TEXT
    )""")


TOTAL_AUTHORITATIVE_SLOTS = 12
FAST_TRACK_RESERVE = 4
MAX_SLOW_AUTHORITATIVE_INFLIGHT = TOTAL_AUTHORITATIVE_SLOTS - FAST_TRACK_RESERVE
# Temporary slots that only pull request checks may use, to drain a backlog. Unset or 0
# keeps the normal schedule, so removing the override closes them again.
PR_BACKLOG_SLOTS = max(0, int(os.environ.get("GOLDBACH_PR_BACKLOG_SLOTS", "0")))


def slow_authoritative_cap(fast_inflight):
    """Slow jobs fill every slot the fast lane is not using, up to the runner's slow limit.

    The runner admits MAX_SLOW_FORMAL_CHECKS slow checks at once, and the fast lane's
    reserved slots stay free because slow jobs never exceed TOTAL - FAST_TRACK_RESERVE.
    """
    return min(MAX_SLOW_AUTHORITATIVE_INFLIGHT, max(0, TOTAL_AUTHORITATIVE_SLOTS - fast_inflight))


def fast_authoritative_cap(slow_inflight):
    """Fast jobs use their reserved slots first and only then borrow idle slow slots."""
    return max(FAST_TRACK_RESERVE, TOTAL_AUTHORITATIVE_SLOTS - slow_inflight)


def pr_backlog_cap(fast_inflight, slow_inflight):
    """Pull request checks may also use the temporary backlog slots; private bundles may not."""
    return min(MAX_SLOW_AUTHORITATIVE_INFLIGHT + PR_BACKLOG_SLOTS,
               max(0, TOTAL_AUTHORITATIVE_SLOTS + PR_BACKLOG_SLOTS - fast_inflight))


def is_fast_bundle(pr, trigger):
    return pr == 0 and isinstance(trigger, str) and trigger.startswith("bundle:fast:")


def dispatch(db, client, job_names, prepare=None, *, first_job_id=1):
    """Dispatch configured jobs. An ambiguous enqueue requires reconciliation."""
    fast_inflight, slow_inflight = db.execute("""
        SELECT
            COALESCE(SUM(CASE WHEN j.pr = 0 AND j.trigger LIKE 'bundle:fast:%' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN NOT (j.pr = 0 AND j.trigger LIKE 'bundle:fast:%') THEN 1 ELSE 0 END), 0)
        FROM jenkins_dispatches d
        JOIN ci_jobs j ON j.id = d.job_id
        WHERE d.result IS NULL AND j.kind = 'authoritative'
    """).fetchone()
    rows = db.execute("""SELECT id,kind,sha,pr,trigger FROM ci_jobs j
                         WHERE j.id>=? AND NOT EXISTS (
                             SELECT 1 FROM jenkins_dispatches d WHERE d.job_id=j.id)
                         ORDER BY
                             CASE
                                 WHEN j.kind = 'authoritative' AND j.pr = 0 AND j.trigger LIKE 'bundle:fast:%' THEN 2
                                 WHEN j.kind = 'authoritative' AND j.pr = 0 THEN 1
                                 ELSE 0
                             END DESC,
                             j.id""",
                      (first_job_id,)).fetchall()
    for job_id, kind, sha, pr, trigger in rows:
        name = job_names.get(kind + '-pr', job_names.get(kind)) if pr else job_names.get(kind)
        if name is None:
            continue
        is_fast_auth = kind == "authoritative" and is_fast_bundle(pr, trigger)
        is_slow_auth = kind == "authoritative" and not is_fast_auth
        is_pr_auth = is_slow_auth and pr > 0
        if is_fast_auth and fast_inflight >= fast_authoritative_cap(slow_inflight):
            continue
        if is_slow_auth and not is_pr_auth and slow_inflight >= slow_authoritative_cap(fast_inflight):
            continue
        if is_pr_auth and slow_inflight >= pr_backlog_cap(fast_inflight, slow_inflight):
            continue
        if prepare is not None and prepare(job_id, kind, sha, pr, name) is False:
            continue
        with db:
            claimed = db.execute(
                "INSERT OR IGNORE INTO jenkins_dispatches (job_id,jenkins_job) VALUES (?,?)",
                (job_id, name),
            ).rowcount
        if not claimed:
            continue
        if is_fast_auth:
            fast_inflight += 1
        elif is_slow_auth:
            slow_inflight += 1
        try:
            queue = client.enqueue(name, {"CI_JOB_ID": job_id, "CI_HEAD": sha,
                                          "CI_PR": pr, "CI_TRIGGER": trigger})
        except HTTPError as error:
            if error.code in (400, 401, 403, 404, 405):
                # Jenkins explicitly refused the request. Retry after the job or access is fixed.
                with db:
                    db.execute("DELETE FROM jenkins_dispatches WHERE job_id=? AND queue_id IS NULL",
                               (job_id,))
                if is_fast_auth:
                    fast_inflight -= 1
                elif is_slow_auth:
                    slow_inflight -= 1
            logging.warning("Jenkins enqueue for job %s returned HTTP %s", job_id, error.code)
            continue
        except (URLError, TimeoutError, RuntimeError) as error:
            # Jenkins may have received the request. Reconcile instead of submitting again.
            logging.warning("Jenkins enqueue for job %s is unconfirmed (%s)", job_id, type(error).__name__)
            continue
        with db:
            db.execute("UPDATE jenkins_dispatches SET queue_id=? WHERE job_id=?", (queue, job_id))


def collect(db, client):
    rows = db.execute("""SELECT job_id,jenkins_job,queue_id,build_number FROM jenkins_dispatches
                         WHERE queue_id IS NOT NULL AND result IS NULL ORDER BY job_id""").fetchall()
    for job_id, name, queue, build in rows:
        if build is None:
            try:
                item = client.queued(queue)
            except HTTPError as error:
                if error.code != 404:
                    raise
                # Jenkins expires queue items. Recover using the job's recorded queue ID.
                builds = client.get(f"{client.job_path(name)}/api/json?tree=builds[number,queueId]")["builds"]
                build = next((entry["number"] for entry in builds if entry["queueId"] == queue), None)
                if build is None:
                    continue
            else:
                if item.get("cancelled"):
                    with db:
                        db.execute("UPDATE jenkins_dispatches SET result='CANCELLED' WHERE job_id=?",
                                   (job_id,))
                    continue
                if not item.get("executable"):
                    continue
                build = item["executable"]["number"]
            with db:
                db.execute("UPDATE jenkins_dispatches SET build_number=? WHERE job_id=?", (build, job_id))
        result = client.result(name, build)
        if result["queueId"] != queue:
            raise ValueError("Jenkins build does not match the recorded queue item")
        if result.get("result"):
            with db:
                db.execute("UPDATE jenkins_dispatches SET result=? WHERE job_id=?",
                           (result["result"], job_id))


def reconcile(db, client):
    rows = db.execute("""SELECT d.job_id,d.jenkins_job,j.sha,j.pr,j.trigger
                         FROM jenkins_dispatches d JOIN ci_jobs j ON j.id=d.job_id
                         WHERE d.queue_id IS NULL ORDER BY d.job_id""").fetchall()
    if not rows:
        return
    queued = client.get("/queue/api/json?tree=items[id,task[name],actions[parameters[name,value]]]")["items"]

    def matches(item, expected):
        params = {param["name"]: str(param["value"])
                  for action in item.get("actions", ()) if action
                  for param in action.get("parameters", ())}
        return all(params.get(key) == value for key, value in expected.items())

    for job_id, name, sha, pr, trigger in rows:
        expected = {"CI_JOB_ID": str(job_id), "CI_HEAD": sha, "CI_PR": str(pr), "CI_TRIGGER": trigger}
        queues = {item["id"] for item in queued
                  if item.get("task", {}).get("name") == name and matches(item, expected)}
        builds = client.get(f"{client.job_path(name)}/api/json?tree=builds[number,queueId,actions[parameters[name,value]]]")["builds"]
        queues.update(item["queueId"] for item in builds if matches(item, expected))
        if len(queues) > 1:
            raise ValueError("Multiple Jenkins queue items match a single CI task")
        if queues:
            with db:
                db.execute("UPDATE jenkins_dispatches SET queue_id=? WHERE job_id=? AND queue_id IS NULL",
                           (queues.pop(), job_id))
