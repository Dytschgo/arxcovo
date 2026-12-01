"""Check the disarmed installed service via the existing bounded MCP relay."""
import hashlib
import os
import re
import runpy
import sys
from pathlib import Path

REASON = "owner_dispatch_unverified"
RELAY = runpy.run_path(str(Path(__file__).resolve().parents[1] / "m2" / "acceptance-stdio.py"))


def check_dispatch(request):
    hello = request("initialize", 1, {
        "protocolVersion": "2025-03-26", "capabilities": {},
        "clientInfo": {"name": "arxcovo-g2-acceptance", "version": "1"},
    })
    if "result" not in hello:
        raise ValueError("initialize")
    request("notifications/initialized", None, {})

    def tool(ident, name, arguments):
        return request("tools/call", ident, {"name": name, "arguments": arguments})

    hosts = RELAY["payload"](tool(2, "list_hosts", {}))["hosts"]
    if len(hosts) != 1 or hosts[0]["os"] != "windows":
        raise ValueError("inventory")
    execution = hosts[0]["execution"]
    if (execution.get("mode"), execution.get("available"), execution.get("reason")) != (
        "current_user", False, REASON,
    ) or execution["available"] is not False:
        raise ValueError("execution fence")
    activities = RELAY["payload"](tool(3, "list_activity", {"limit": 20}))["activities"]
    if not isinstance(activities, list):
        raise ValueError("activity")
    failure = tool(4, "run_command", {"tool": "cargo", "args": ["--version"], "timeout_s": 2})["error"]
    data = failure["data"]
    if (failure["message"], data["outcome"], data["execution_mode"], data["execution_reason"]) != (
        REASON, "refused", "current_user", REASON,
    ):
        raise ValueError("command refusal")


def observe(client, expected_hash):
    if os.name != "nt" or not re.fullmatch("[0-9a-f]{64}", expected_hash):
        raise ValueError("pin")
    arxd = r"C:\Program Files\Arxcovo\arxd.exe"
    with RELAY["checked_file"](arxd, share_read=True) as binary, RELAY["checked_file"](client, share_read=True):
        if os.fstat(binary.fileno()).st_size > 128 * 1024 * 1024:
            raise ValueError("binary bound")
        if hashlib.file_digest(binary, "sha256").hexdigest() != expected_hash:
            raise ValueError("binary pin")
        child = RELAY["open_child"](arxd, client)
        try:
            def request(method, ident, params):
                frame = {"jsonrpc": "2.0", "method": method}
                if ident is not None:
                    frame.update(id=ident, params=params)
                return RELAY["rpc"](child, frame)

            check_dispatch(request)
            child.stdin.close()
            if child.wait(timeout=5):
                raise ValueError("bridge exit")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            child.stdin.close()
            child.stdout.close()


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("arguments")
        observe(*sys.argv[1:])
        print("G2_MCP_PASS owner_dispatch_unverified")
    except Exception:
        print("G2_MCP_FAILED", file=sys.stderr)
        sys.exit(1)
