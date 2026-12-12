"""Admission for the one reviewed main dispatch. Read-only Actions and Git refs."""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

if __package__:
    from . import boots
elif __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import boots
    sys.path.pop(0)
else:
    import boots


REPO = "Dytschgo/arxcovo"
WORKFLOW = "linux-paired-nss-live.yml"
REF = "refs/heads/main"


def _require(ok):
    if not ok:
        raise ValueError("paired dispatch refused")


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
    sha = env["ARX_EXPECTED_SHA"]
    _require(re.fullmatch("[0-9a-f]{40}", sha) and sha == env["GITHUB_SHA"] == env["GITHUB_WORKFLOW_SHA"])
    _require(re.fullmatch("[1-9][0-9]{0,19}", env["GITHUB_RUN_ID"]))
    return sha


class ReadError(ValueError):
    def __init__(self, endpoint, code, status):
        self.label = f"{endpoint} curl={code} http={status}"
        super().__init__("paired dispatch read failed")


def take_token():
    # Remove the step-scoped variable before starting any children.
    token = os.environ.pop("GH_TOKEN", "")
    _require(re.fullmatch(r"[!-~]{1,4096}", token))
    return token


def _history(sha):
    _require(re.fullmatch("[0-9a-f]{40}", sha))
    return f"actions/workflows/{WORKFLOW}/runs?event=workflow_dispatch&head_sha={sha}&per_page=2"


def _get(path, deadline, *, token):
    # Pass the read-only header through stdin. No redirects, inherited config,
    # retries, response bodies in diagnostics or token in argv or child env.
    _require(re.fullmatch(r"[!-~]{1,4096}", token))
    endpoint = "main" if path == "git/ref/heads/main" else "history"
    result = subprocess.run(
        ["/usr/bin/curl", "--disable", "--noproxy", "*", "--proto", "=https",
         "--fail", "--silent", "--max-time", "10", "--max-filesize", "262144",
         "--header", "@-",
         "--header", "Cache-Control: no-cache", "--write-out", "%{http_code}",
         f"https://api.github.com/repos/{REPO}/{path}"],
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=boots._left(deadline),
        input=f"Authorization: Bearer {token}\n".encode("ascii"),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    boots._left(deadline)
    suffix = result.stdout[-3:]
    if result.returncode or suffix != b"200":
        status = suffix.decode("ascii") if re.fullmatch(rb"[0-9]{3}", suffix) else "unknown"
        raise ReadError(endpoint, result.returncode, status)
    _require(len(result.stdout) <= 262147)
    return json.loads(result.stdout[:-3])


def _main(sha, deadline, token):
    head = _get("git/ref/heads/main", deadline, token=token)
    _require(head["ref"] == REF and head["object"]["type"] == "commit" and head["object"]["sha"] == sha)


def confirm(deadline, *, token):
    # run_attempt alone cannot distinguish a second manual dispatch. Serialize
    # by SHA in Actions and require our run to be the sole dispatch on record.
    sha = context()
    runs = _get(_history(sha), deadline, token=token)
    _require(runs["total_count"] == 1)
    run, = runs["workflow_runs"]
    _require(run["id"] == int(os.environ["GITHUB_RUN_ID"]) and run["run_attempt"] == 1
             and run["event"] == "workflow_dispatch" and run["head_branch"] == "main"
             and run["head_sha"] == sha and run["actor"]["login"] == "Dytschgo"
             and run["repository"]["full_name"] == REPO and run["repository"]["private"] is False)
    _main(sha, deadline, token)


def check_reads():
    """PR smoke test for both endpoints. No staging or dispatch authorization."""
    token = take_token()
    _require(os.environ["GITHUB_EVENT_NAME"] == "pull_request")
    sha = os.environ["ARX_BASE_SHA"]
    deadline = time.monotonic_ns() + 25_000_000_000
    runs = _get(_history(sha), deadline, token=token)
    _require(type(runs["total_count"]) is int and runs["total_count"] >= 0
             and len(runs["workflow_runs"]) == min(2, runs["total_count"]))
    for run in runs["workflow_runs"]:
        _require(run["head_sha"] == sha and run["event"] == "workflow_dispatch")
    _main(sha, deadline, token)


if __name__ == "__main__":
    try:
        check_reads()
    except ReadError as error:
        raise SystemExit(f"FAIL paired API reads {error.label}") from None
    except Exception:
        raise SystemExit("FAIL paired API reads") from None
    print("PASS paired dispatch history and main reads")
