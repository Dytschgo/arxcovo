"""Admission for the one reviewed main dispatch of linux-entry-proof-live.yml.

The read-only Actions/Git client is the frozen proof 2 one
(`paired_nss/live_dispatch.py`: token on stdin, no redirects or retries,
bounded responses). Only the workflow identity differs.
"""

import os
from pathlib import Path
import re
import sys
import time

if __package__:
    from . import pinned
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import pinned

paired = pinned.live_dispatch
ReadError = paired.ReadError
take_token = paired.take_token
REPO = paired.REPO
REF = paired.REF
WORKFLOW = "linux-entry-proof-live.yml"


def _require(ok):
    if not ok:
        raise ValueError("entry dispatch refused")


def context():
    env = os.environ
    expected = {
        "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REPOSITORY": REPO, "GITHUB_REPOSITORY_OWNER": "Dytschgo",
        "GITHUB_ACTOR": "Dytschgo", "GITHUB_TRIGGERING_ACTOR": "Dytschgo",
        "GITHUB_RUN_ATTEMPT": "1", "GITHUB_REF": REF,
        "GITHUB_WORKFLOW_REF": f"{REPO}/.github/workflows/{WORKFLOW}@{REF}",
        "ARX_VISIBILITY": "public", "ARX_PRIVATE": "false", "ARX_FORK": "false",
    }
    _require("GLIBC_TUNABLES" not in env)
    _require(all(env.get(k) == v for k, v in expected.items()))
    sha = env.get("ARX_EXPECTED_SHA", "")
    _require(re.fullmatch("[0-9a-f]{40}", sha) and sha == env.get("GITHUB_SHA") == env.get("GITHUB_WORKFLOW_SHA"))
    _require(re.fullmatch("[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", "")))
    return sha


def history(sha):
    _require(re.fullmatch("[0-9a-f]{40}", sha))
    return f"actions/workflows/{WORKFLOW}/runs?event=workflow_dispatch&head_sha={sha}&per_page=2"


def confirm(deadline, *, token):
    # run_attempt alone cannot tell a second manual dispatch apart. Require
    # this run to be the only dispatch of this workflow on record for the SHA.
    sha = context()
    runs = paired._get(history(sha), deadline, token=token)
    _require(runs["total_count"] == 1)
    run, = runs["workflow_runs"]
    _require(run["id"] == int(os.environ["GITHUB_RUN_ID"]) and run["run_attempt"] == 1
             and run["event"] == "workflow_dispatch" and run["head_branch"] == "main"
             and run["head_sha"] == sha and run["actor"]["login"] == "Dytschgo"
             and run["repository"]["full_name"] == REPO and run["repository"]["private"] is False)
    paired._main(sha, deadline, token)


def check_reads():
    """PR smoke test of both endpoints. No build, staging or dispatch credit."""
    token = take_token()
    _require(os.environ.get("GITHUB_EVENT_NAME") == "pull_request")
    sha = os.environ.get("ARX_BASE_SHA", "")
    deadline = time.monotonic_ns() + 25_000_000_000
    runs = paired._get(history(sha), deadline, token=token)
    _require(type(runs["total_count"]) is int and runs["total_count"] >= 0
             and len(runs["workflow_runs"]) == min(2, runs["total_count"]))
    for run in runs["workflow_runs"]:
        _require(run["head_sha"] == sha and run["event"] == "workflow_dispatch")
    paired._main(sha, deadline, token)


if __name__ == "__main__":
    try:
        check_reads()
    except ReadError as error:
        raise SystemExit(f"FAIL entry proof API reads {error.label}") from None
    except Exception:
        raise SystemExit("FAIL entry proof API reads") from None
    print("PASS entry proof dispatch history and main reads")
