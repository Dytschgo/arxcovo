"""Check each first-party, Git-tracked Rust file directly with rustfmt.

Literal `include!` targets with another extension are invisible to the `*.rs`
listing. Those fragments are checked too when they are tracked regular files.
`env!("OUT_DIR")` and `vendor/**` stay out of the gate. A literal non-`.rs`
path that escapes the checkout, is not tracked, or is not a regular file fails
closed.
"""

from collections import namedtuple
from functools import cache
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


EDITION = "2024"
# All files are passed explicitly. Do not follow modules into untracked or vendored files.
RUSTFMT = ["rustfmt", "--edition", EDITION, "--check", "--config", "skip_children=true", "--"]
OPENERS = {"(": ")", "[": "]", "{": "}"}
CLOSERS = set(OPENERS.values())
Token = namedtuple("Token", ["kind", "text"])
_SKIP = object()
# Same shape as tools/ratchet/collect_static.py so comments and literals stay opaque.
RUST_TOKEN = re.compile(
    r'(?P<raw>(?:br|cr|r)(?P<hashes>\#*)")'
    r'|(?P<block>/\*)|(?P<line>//[^\n]*)'
    r'|(?P<quoted>"(?:\\[\s\S]|[^"\\])*")'
    r"|(?P<char>'(?:\\u\{[0-9a-fA-F_]+\}|\\x[0-9a-fA-F]{2}|\\.|[^'\\\n])')"
    r"|(?P<space>\s+)|(?P<ident>(?:r\#)?[^\W\d]\w*)|(?P<other>.)",
    re.DOTALL,
)
BLOCK_DELIMITER = re.compile(r"/\*|\*/")
_SIMPLE_ESCAPES = {
    "n": "\n", "r": "\r", "t": "\t", "\\": "\\", "0": "\0", "'": "'", '"': '"',
}


def assert_edition(root):
    result = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"],
        cwd=root, check=True, stdout=subprocess.PIPE,
    )
    for package in json.loads(result.stdout)["packages"]:
        if package["edition"] != EDITION:
            raise ValueError(f"{package['name']} uses edition {package['edition']}; expected {EDITION}")
        for target in package["targets"]:
            if target["edition"] != EDITION:
                raise ValueError(
                    f"{package['name']} target {target['name']} uses edition {target['edition']}; expected {EDITION}"
                )


def git_paths(root, *pathspecs):
    result = subprocess.run(
        ["git", "ls-files", "-z", "--deduplicate", "--", *pathspecs],
        cwd=root, check=True, stdout=subprocess.PIPE,
    )
    return [name for name in os.fsdecode(result.stdout).split("\0") if name]


def source_guard(root):
    @cache
    def check_path(path):
        metadata = (root / path).lstat()
        if stat.S_ISLNK(metadata.st_mode) or (
            getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError(f"Rust source path crosses a symlink or reparse point: {path}")
        return metadata.st_mode

    def guard(name):
        path = Path(name)
        for parent in reversed(path.parents):
            check_path(parent)
        if not stat.S_ISREG(check_path(path)):
            raise ValueError(f"tracked Rust source must be a regular file: {name}")

    return guard


def tracked_sources(root):
    files = git_paths(root, "*.rs", ":(exclude,top)vendor/**")
    if not files:
        raise ValueError("no first-party Rust files are tracked by Git")
    tracked = set(git_paths(root))
    guard = source_guard(root)
    for name in files:
        guard(name)
    extras = included_fragments(root, files, tracked, guard)
    return sorted(set(files).union(extras))


def included_fragments(root, files, tracked, guard):
    seen = set()
    pending = []
    extras = []

    def push(name, fragment):
        if name in seen:
            return
        seen.add(name)
        pending.append(name)
        if fragment:
            extras.append(name)

    for name in files:
        push(name, False)
    manifests = {}
    current = {}

    def manifest_dir():
        source = current["source"]
        if source not in manifests:
            manifests[source] = package_manifest(root, source, guard)
        return manifests[source][0]

    while pending:
        source = pending.pop()
        current["source"] = source
        text = read_rust(root, source, guard)
        for literal in include_literals(text, source, manifest_dir):
            located = manifests.get(source)
            relative = repo_relative(
                root, source, literal,
                None if located is None else located[0],
                None if located is None else located[1],
            )
            if relative == "vendor" or relative.startswith("vendor/"):
                continue
            if relative.endswith(".rs"):
                if relative in tracked:
                    push(relative, False)
                continue
            if relative not in tracked:
                raise ValueError(
                    f"include fragment is not a Git-tracked file: {relative} (included from {source})"
                )
            guard(relative)
            push(relative, True)
    return extras


def package_manifest(root, source, guard):
    for directory in Path(source).parents:
        manifest = Path("Cargo.toml") if directory == Path(".") else directory / "Cargo.toml"
        full = root / manifest
        if not full.is_symlink() and not full.is_file():
            continue
        guard(manifest.as_posix())
        try:
            text = full.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as error:
            raise ValueError(f"package manifest is not UTF-8: {manifest.as_posix()}") from error
        if re.search(r"(?m)^\s*\[package\]\s*(?:#.*)?$", text):
            relative = "." if directory == Path(".") else directory.as_posix()
            absolute = os.path.normpath(os.fspath(root if relative == "." else root / directory))
            return absolute, relative
    raise ValueError(f"include! uses CARGO_MANIFEST_DIR but {source} has no package manifest")


def read_rust(root, name, guard):
    guard(name)
    try:
        return (root / name).read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as error:
        raise ValueError(f"Rust source is not UTF-8: {name}") from error


def ident_name(text):
    return text[2:] if text.startswith("r#") else text


def unescape_rust(body, name):
    output = []
    index = 0
    while index < len(body):
        if body[index] != "\\":
            output.append(body[index])
            index += 1
            continue
        if index + 1 >= len(body):
            raise ValueError(f"truncated string escape in {name}")
        escaped = body[index + 1]
        index += 2
        if escaped in _SIMPLE_ESCAPES:
            output.append(_SIMPLE_ESCAPES[escaped])
            continue
        if escaped in "\n\r":
            if escaped == "\r" and index < len(body) and body[index] == "\n":
                index += 1
            while index < len(body) and body[index] in " \t":
                index += 1
            continue
        if escaped == "x":
            digits = body[index:index + 2]
            if len(digits) != 2 or any(char not in "0123456789abcdefABCDEF" for char in digits):
                raise ValueError(f"bad hex escape in {name}")
            output.append(chr(int(digits, 16)))
            index += 2
            continue
        if escaped == "u":
            end = body.find("}", index + 1)
            digits = "" if end < 0 or index >= len(body) or body[index] != "{" else body[index + 1:end]
            if not digits or len(digits) > 6 or any(char not in "0123456789abcdefABCDEF_" for char in digits):
                raise ValueError(f"bad unicode escape in {name}")
            code = int(digits.replace("_", ""), 16)
            if code > 0x10FFFF:
                raise ValueError(f"bad unicode escape in {name}")
            output.append(chr(code))
            index = end + 1
            continue
        raise ValueError(f"bad string escape in {name}")
    return "".join(output)


def rust_tokens(text, name):
    tokens = []
    offset = 0
    while offset < len(text):
        token = RUST_TOKEN.match(text, offset)
        if token is None:
            raise ValueError(f"Rust lexer stalled in {name}")
        if token["raw"]:
            hashes = token["hashes"] or ""
            end = text.find('"' + hashes, token.end())
            if end < 0:
                raise ValueError(f"unterminated Rust raw string in {name}")
            prefix = token["raw"][:token["raw"].index('"')].replace("#", "")
            content = text[token.end():end]
            offset = end + 1 + len(hashes)
            if prefix == "r":
                tokens.append(Token("string", content))
            continue
        offset = token.end()
        if token["block"]:
            depth = 1
            for delimiter in BLOCK_DELIMITER.finditer(text, offset):
                depth += 1 if delimiter.group(0) == "/*" else -1
                if depth == 0:
                    offset = delimiter.end()
                    break
            else:
                raise ValueError(f"unterminated Rust block comment in {name}")
            continue
        if token["line"] or token["space"] or token["char"]:
            continue
        if token["quoted"]:
            tokens.append(Token("string", unescape_rust(token["quoted"][1:-1], name)))
            continue
        if token["ident"]:
            tokens.append(Token("ident", token["ident"]))
            continue
        punct = token.group(0)
        if punct == ":" and offset < len(text) and text[offset] == ":":
            tokens.append(Token("punct", "::"))
            offset += 1
            continue
        tokens.append(Token("punct", punct))
    return tokens


def take_delimited(tokens, index, name):
    if index >= len(tokens) or tokens[index].kind != "punct" or tokens[index].text not in OPENERS:
        return None
    stack = [OPENERS[tokens[index].text]]
    inner = []
    for cursor in range(index + 1, len(tokens)):
        token = tokens[cursor]
        if token.kind == "punct" and token.text in OPENERS:
            stack.append(OPENERS[token.text])
            inner.append(token)
            continue
        if token.kind == "punct" and token.text in CLOSERS:
            if token.text != stack[-1]:
                raise ValueError(f"unbalanced delimiter in {name}")
            stack.pop()
            if not stack:
                return inner, cursor
            inner.append(token)
            continue
        inner.append(token)
    raise ValueError(f"unterminated delimiter in {name}")


def include_at(tokens, index):
    token = tokens[index]
    if token.kind != "ident" or ident_name(token.text) != "include":
        return False
    if index + 1 >= len(tokens) or tokens[index + 1].kind != "punct" or tokens[index + 1].text != "!":
        return False
    if index == 0:
        return True
    previous = tokens[index - 1]
    if previous.kind == "punct" and previous.text in {".", ":"}:
        return False
    if previous.kind != "punct" or previous.text != "::":
        return True
    if index < 2 or tokens[index - 2].kind != "ident":
        return False
    if ident_name(tokens[index - 2].text) not in {"std", "core"}:
        return False
    if index == 2:
        return True
    root = tokens[index - 3]
    if root.kind == "punct" and root.text == "::":
        if index == 3:
            return True
        before = tokens[index - 4]
        if before.kind == "ident" or (before.kind == "punct" and before.text == "::"):
            return False
    return True


def split_args(tokens, name):
    parts = []
    current = []
    stack = []
    for token in tokens:
        if token.kind == "punct" and token.text in OPENERS:
            stack.append(OPENERS[token.text])
            current.append(token)
            continue
        if token.kind == "punct" and token.text in CLOSERS:
            if not stack or token.text != stack[-1]:
                raise ValueError(f"unbalanced delimiter in {name}")
            stack.pop()
            current.append(token)
            continue
        if token.kind == "punct" and token.text == "," and not stack:
            if not current:
                raise ValueError(f"unresolved include! in {name}")
            parts.append(current)
            current = []
            continue
        current.append(token)
    if stack:
        raise ValueError(f"unterminated delimiter in {name}")
    if current:
        parts.append(current)
    return parts


def macro_call(tokens, name):
    if len(tokens) < 3 or tokens[0].kind != "ident" or tokens[1].kind != "punct" or tokens[1].text != "!":
        return None
    opened = take_delimited(tokens, 2, name)
    if opened is None or opened[1] != len(tokens) - 1:
        return None
    return ident_name(tokens[0].text), opened[0]


def eval_expr(tokens, name, manifest_dir):
    if len(tokens) == 1 and tokens[0].kind == "string":
        return tokens[0].text
    called = macro_call(tokens, name)
    if called is None:
        return None
    callee, inner = called
    if callee == "env":
        if len(inner) != 1 or inner[0].kind != "string":
            return None
        if inner[0].text == "OUT_DIR":
            return _SKIP
        if inner[0].text == "CARGO_MANIFEST_DIR":
            return manifest_dir()
        return None
    if callee == "concat":
        values = []
        for piece in split_args(inner, name):
            value = eval_expr(piece, name, manifest_dir)
            if value is None:
                return None
            if value is _SKIP:
                return _SKIP
            values.append(value)
        return "".join(values)
    return None


def include_literals(text, name, manifest_dir):
    tokens = rust_tokens(text, name)
    literals = []
    index = 0
    while index < len(tokens):
        if not include_at(tokens, index):
            index += 1
            continue
        opened = None if index + 2 >= len(tokens) else take_delimited(tokens, index + 2, name)
        if opened is None:
            raise ValueError(f"unresolved include! in {name}")
        inner, end = opened
        args = split_args(inner, name)
        if len(args) != 1:
            raise ValueError(f"unresolved include! in {name}")
        value = eval_expr(args[0], name, manifest_dir)
        if value is None:
            raise ValueError(f"unresolved include! in {name}")
        if value is not _SKIP:
            if value == "" or any(char in value for char in "\x00\n\r"):
                raise ValueError(f"include path is empty or contains a control character in {name}")
            literals.append(value)
        index = end + 1
    return literals


def is_absolute(literal):
    if Path(literal).is_absolute() or literal.startswith(("/", "\\")):
        return True
    return len(literal) >= 2 and literal[1] == ":"


def lexical_path(base_parts, literal, source):
    parts = list(base_parts)
    for part in Path(literal).parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                raise ValueError(f"include path escapes the repository: {source} includes {literal}")
            parts.pop()
            continue
        if part in {"/", "\\"} or ":" in part:
            raise ValueError(f"include path escapes the repository: {source} includes {literal}")
        parts.append(part)
    if not parts:
        raise ValueError(f"include path escapes the repository: {source} includes {literal}")
    return "/".join(parts)


def repo_relative(root, source, literal, manifest_abs, manifest_rel):
    if manifest_abs:
        for separator in ("/", "\\"):
            prefix = manifest_abs + separator
            if literal.startswith(prefix):
                base = [] if manifest_rel in (None, ".") else manifest_rel.split("/")
                return lexical_path(base, literal[len(prefix):], source)
        if literal == manifest_abs:
            raise ValueError(f"include path escapes the repository: {source} includes {literal}")
    if is_absolute(literal):
        full = Path(os.path.normpath(literal))
        base = Path(os.path.normpath(os.fspath(root)))
        try:
            relative = full.relative_to(base)
        except ValueError:
            raise ValueError(f"include path escapes the repository: {source} includes {literal}") from None
        if not relative.parts or ".." in relative.parts:
            raise ValueError(f"include path escapes the repository: {source} includes {literal}")
        return relative.as_posix()
    parent = Path(source).parent
    base = [] if parent == Path(".") else list(parent.parts)
    return lexical_path(base, literal, source)


def windows_batches(files, limit=30_000):
    """Leave room for the Windows process command line after argument quoting."""
    def quoted_length(args):
        return len(subprocess.list2cmdline(args).encode("utf-16-le")) // 2

    base_length = quoted_length(RUSTFMT)
    length = base_length
    batch = []
    for file in files:
        added = 1 + quoted_length([file])
        if batch and length + added > limit:
            yield batch
            batch = []
            length = base_length
        batch.append(file)
        length += added
    if batch:
        yield batch


def main():
    root = Path.cwd()
    try:
        assert_edition(root)
        files = tracked_sources(root)
        fragments = sum(not name.endswith(".rs") for name in files)
        detail = f", including {fragments} non-.rs include fragment(s)" if fragments else ""
        batches = list(windows_batches(files)) if os.name == "nt" else [files]
        print(
            f"Checking {len(files)} Git-tracked Rust files with rustfmt{detail} ({len(batches)} invocation(s))",
            flush=True,
        )
        for batch in batches:
            status = subprocess.run([*RUSTFMT, *batch], cwd=root).returncode
            if status:
                return status
        return 0
    except subprocess.CalledProcessError as error:
        print(f"Tracked Rust formatting check: {error.cmd[0]} exited with status {error.returncode}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"Tracked Rust formatting check: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
