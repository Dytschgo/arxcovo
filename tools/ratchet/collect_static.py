"""Collect the four guarded metrics from a Rust workspace checkout."""

import json
from pathlib import Path
import re
import stat
import subprocess


ISSUE_HEADING = "## Known issues / later release"
ISSUE_WEIGHTS = {"P1": 10, "P2": 3, "P3": 1}
SEVERITY = re.compile(r"^\[?(P[123])\b\]?\s*:?\s*")
FIXED_LABEL = re.compile(r"^Fixed(?: in (?:#\d+(?: \(`[0-9a-f]+`\))?|Batch \d+))?:\s*")
FENCE = re.compile(r"^ {0,3}(\x60{3,}|~{3,})(.*)$")
SOURCE_LIMIT = 16 * 1024 * 1024
RUST_HOST = "x86_64-pc-windows-msvc"
CLIPPY_COMMAND = [
    "cargo", "clippy", "--workspace", "--all-targets", "--locked",
    "--message-format=json", "--", "--cap-lints", "warn", "-W", "clippy::pedantic",
]


def issue_bullets(text):
    in_section = False
    found = False
    fence = None
    for line_number, line in enumerate(text.splitlines(), start=1):
        marker = FENCE.match(line)
        if fence:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = None
            continue
        if marker:
            fence = marker[1]
            continue
        if line.rstrip() == ISSUE_HEADING:
            if found:
                raise ValueError("Duplicate known issues heading in ROADMAP.md")
            found = in_section = True
            continue
        if not in_section:
            continue
        if re.match(r"^#{1,2}(?:\s|$)", line):
            in_section = False
            continue
        bullet = re.match(r"^[-+*](?:[ \t]+(.*))?$", line)
        if bullet:
            yield line_number, bullet[1] or ""
    if not found:
        raise ValueError("Known issues heading not found in ROADMAP.md")
    if in_section and fence:
        raise ValueError("Unclosed fence in ROADMAP.md known issues")


def issue_status(bullet):
    """Return whether the bullet is fixed and its explicit open severity."""
    entry = bullet.lstrip("*_ ")
    if re.match(r"Fixed\b", entry):
        return True, None
    severity = SEVERITY.match(entry)
    if not severity and bullet.startswith("**"):
        _, delimiter, body = entry.partition("**")
        if delimiter:
            severity = SEVERITY.match(body.lstrip("*_ "))
    return False, severity[1] if severity else None


def known_issues(text):
    counts = dict.fromkeys(ISSUE_WEIGHTS, 0)
    closed = defaulted = 0
    for _, bullet in issue_bullets(text):
        if not bullet.lstrip("*_ ").strip():
            continue
        fixed, severity = issue_status(bullet)
        if fixed:
            closed += 1
            continue
        if not severity:
            defaulted += 1
        counts[severity or "P3"] += 1
    return {
        "value": sum(counts[level] * weight for level, weight in ISSUE_WEIGHTS.items()),
        "defaulted": defaulted,
        "open_by_severity": counts,
        "closed": closed,
    }


def issue_entries(text):
    """Map stable bold titles to open severities, with None for fixed entries."""
    entries = {}
    for line_number, bullet in issue_bullets(text):
        title = re.match(r"^\*\*(.+?)\*\*", bullet)
        if not title:
            raise ValueError(f"ROADMAP.md line {line_number}: expected a bold issue title")
        identity = FIXED_LABEL.sub("", title[1].strip())
        identity = SEVERITY.sub("", identity).strip()
        if not identity or identity in entries:
            raise ValueError(f"ROADMAP.md line {line_number}: empty or duplicate issue title")
        fixed, severity = issue_status(bullet)
        entries[identity] = None if fixed else severity or "P3"
    return entries


RUST_TOKEN = re.compile(
    r'(?P<raw>(?:br|cr|r)(?P<hashes>\#*)")'
    r'|(?P<block>/\*)|(?P<line>//[^\n]*)'
    r'|(?P<quoted>"(?:\\[\s\S]|[^"\\])*")'
    r"|(?P<char>'(?:\\u\{[0-9a-fA-F_]+\}|\\x[0-9a-fA-F]{2}|\\.|[^'\\\n])')"
    r"|(?P<space>\s+)|(?:r\#)?[^\W\d]\w*|.",
    re.DOTALL,
)
BLOCK_DELIMITER = re.compile(r"/\*|\*/")


def unsafe_blocks(text):
    count = 0
    previous = ""
    offset = 0
    while offset < len(text):
        token = RUST_TOKEN.match(text, offset)
        offset = token.end()
        if token["raw"]:
            terminator = '"' + token["hashes"]
            end = text.find(terminator, offset)
            if end < 0:
                raise ValueError("Unterminated Rust raw string")
            offset = end + len(terminator)
        elif token["block"]:
            depth = 1
            for delimiter in BLOCK_DELIMITER.finditer(text, offset):
                depth += 1 if delimiter[0] == "/*" else -1
                if not depth:
                    offset = delimiter.end()
                    break
            else:
                raise ValueError("Unterminated Rust block comment")
            continue
        elif token["line"] or token["space"]:
            continue
        if previous == "unsafe" and token[0] == "{":
            count += 1
        previous = token[0]
    return count


def command(root, args, timeout=30):
    result = subprocess.run(args, cwd=root, capture_output=True, timeout=timeout)
    if result.returncode:
        raise ValueError(f"{' '.join(args[:2])} exited with code {result.returncode}")
    return result.stdout


def read_source(root, path):
    current = root
    for part in path.relative_to(root).parts:
        if part == "..":
            raise ValueError("Source path escapes the checkout")
        current /= part
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Source path is a link or reparse point")
    if not stat.S_ISREG(current.stat().st_mode):
        raise ValueError("Source path must be a regular file")
    with current.open("rb") as source:
        data = source.read(SOURCE_LIMIT + 1)
    if len(data) > SOURCE_LIMIT:
        raise ValueError("Source file exceeds the ratchet read limit")
    return data.decode("utf-8-sig")


def workspace_code(root):
    metadata = json.loads(command(root, [
        "cargo", "metadata", "--locked", "--no-deps", "--format-version", "1",
    ]))
    members = set(metadata["workspace_members"])
    directories = {
        Path(package["manifest_path"]).parent.relative_to(root)
        for package in metadata["packages"] if package["id"] in members
    }
    if not directories:
        raise ValueError("Cargo metadata returned no workspace members")
    files = command(root, ["git", "ls-files", "-z", "--", "*.rs"]).decode().split("\0")
    unsafe = large = scanned = 0
    for name in filter(None, files):
        path = Path(name)
        if any(path.is_relative_to(directory) for directory in directories):
            source = read_source(root, root / path)
            unsafe += unsafe_blocks(source)
            lines = source.count("\n") + bool(source and not source.endswith("\n"))
            large += lines > 2000
            scanned += 1
    if not scanned:
        raise ValueError("No tracked Rust workspace source files")
    return {"unsafe_blocks": unsafe, "rust_files_over_2000_lines": large}, scanned


def pedantic_lints(help_text):
    for line in help_text.splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) == 2 and fields[0] == "clippy::pedantic":
            lints = {lint.strip().replace("-", "_") for lint in fields[1].split(",")}
            if lints and all(re.fullmatch(r"clippy::\w+", lint) for lint in lints):
                return lints
    raise ValueError("Clippy help does not contain a valid pedantic lint group")


def count_pedantic(messages, lints):
    warnings = set()
    finished = False
    for line in messages:
        row = json.loads(line)
        if row["reason"] == "build-finished":
            finished = row["success"] is True
        if row["reason"] != "compiler-message":
            continue
        diagnostic = row["message"]
        code = (diagnostic["code"] or {}).get("code")
        if diagnostic["level"] != "warning" or code not in lints:
            continue
        spans = tuple((span["file_name"], span["byte_start"], span["byte_end"])
                      for span in diagnostic["spans"] if span["is_primary"])
        location = spans or (row["target"]["name"],)
        warnings.add((row["package_id"], code, diagnostic["message"], location))
    if not finished:
        raise ValueError("Clippy JSON lacks a successful build-finished record")
    return len(warnings)


def clippy_count(root):
    rust_version = command(root, ["rustc", "--version", "--verbose"]).decode()
    if f"host: {RUST_HOST}" not in rust_version.splitlines():
        raise ValueError(f"The Clippy metric requires Rust host {RUST_HOST}")
    lints = pedantic_lints(command(root, ["clippy-driver", "-W", "help"]).decode())
    command(root, ["python", "-I", "-B", "scripts/check-bound-sqlite.py", "--check-loader-env"])
    count = count_pedantic(command(root, CLIPPY_COMMAND, timeout=300).splitlines(), lints)
    return count, {"rust_version": rust_version.splitlines()[0], "rust_host": RUST_HOST}
