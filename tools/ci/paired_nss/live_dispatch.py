"""Admission for the one reviewed main dispatch. No credentials or API writes."""

import json
import os
import re
import subprocess

if __package__:
    from . import boots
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


def _get(path, deadline):
    # Only fixed public repository endpoints. No redirects, inherited config,
    # credentials, retries, or diagnostics from the network.
    result = subprocess.run(
        ["/usr/bin/curl", "--disable", "--noproxy", "*", "--proto", "=https",
         "--fail", "--silent", "--max-time", "10", "--max-filesize", "262144",
         "--header", "Cache-Control: no-cache", "--write-out", "%{http_code}",
         f"https://api.github.com/repos/{REPO}/{path}"],
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=boots._left(deadline),
        check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    boots._left(deadline)
    _require(result.stdout.endswith(b"200") and len(result.stdout) <= 262147)
    return json.loads(result.stdout[:-3])


def confirm(deadline):
    # run_attempt alone cannot distinguish a second manual dispatch. Serialize
    # by SHA in Actions and require our run to be the sole dispatch on record.
    sha = context()
    runs = _get(f"actions/workflows/{WORKFLOW}/runs?event=workflow_dispatch&head_sha={sha}&per_page=2",
                deadline)
    _require(runs["total_count"] == 1)
    run, = runs["workflow_runs"]
    _require(run["id"] == int(os.environ["GITHUB_RUN_ID"]) and run["run_attempt"] == 1
             and run["event"] == "workflow_dispatch" and run["head_branch"] == "main"
             and run["head_sha"] == sha and run["actor"]["login"] == "Dytschgo"
             and run["repository"]["full_name"] == REPO and run["repository"]["private"] is False)
    head = _get("git/ref/heads/main", deadline)
    _require(head["ref"] == REF and head["object"]["type"] == "commit" and head["object"]["sha"] == sha)
