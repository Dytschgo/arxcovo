"""Check Rust files reached through include!, which cargo fmt does not follow."""

from functools import cache
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tomllib


TOKENS = re.compile(
    r'//[^\n]*|/\*|(?:b|c)?r(?P<hashes>\#*)".*?"(?P=hashes)'
    r'|(?:b|c)?"(?:[^"\\]|\\.)*"'
    r"|'(?:\\(?:u\{[\da-fA-F_]+\}|x[\da-fA-F]{2}|.)|[^'\\\n])'"
    r"|(?:r\#)?\w+|\S",
    re.DOTALL,
)
BLOCK_COMMENT = re.compile(r"/\*|\*/")
DELIMITERS = {"(": ")", "[": "]", "{": "}"}
ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", '"': '"', "'": "'", "\\": "\\"}


def rust_tokens(text):
    position = 0
    while match := TOKENS.search(text, position):
        token = match[0]
        position = match.end()
        if token == "/*":
            depth = 1
            for marker in BLOCK_COMMENT.finditer(text, position):
                depth += 1 if marker[0] == "/*" else -1
                if depth == 0:
                    position = marker.end()
                    break
            else:
                raise ValueError("unterminated block comment")
        elif not token.startswith("//"):
            yield token, match.start()


def string_value(token):
    if re.match(r'r#*"', token):
        prefix, _, content = token.partition('"')
        return content[:-len(prefix)]
    if not token.startswith('"'):
        raise ValueError("expected a Rust string literal")

    def unescape(match):
        escape = match[0][1:]
        if escape.startswith("\n"):
            return ""
        if escape.startswith("x") and len(escape) == 3:
            return chr(int(escape[1:], 16))
        if escape.startswith("u{"):
            return chr(int(escape[2:-1].replace("_", ""), 16))
        if escape in ESCAPES:
            return ESCAPES[escape]
        raise ValueError(f"unsupported string escape {escape!r}")

    return re.sub(r"\\(?:x[\da-fA-F]{2}|u\{[\da-fA-F_]+\}|\n[ \t\r\n]*|.)", unescape, token[1:-1], flags=re.DOTALL)


def include_expression(tokens):
    """Return the literal path or the suffix that needs a crate manifest dir."""
    if tokens[-1:] == [","]:
        tokens = tokens[:-1]
    if len(tokens) == 1:
        return False, string_value(tokens[0])
    if tokens[:3] != ["concat", "!", "("] or tokens[-1:] != [")"]:
        raise ValueError("unsupported path expression (expected a literal or concat!)")

    parts = tokens[3:-1]
    manifest_dir = ["env", "!", "(", '"CARGO_MANIFEST_DIR"', ")"]
    uses_manifest = parts[:5] == manifest_dir
    if uses_manifest:
        if parts[5:6] != [","]:
            raise ValueError("CARGO_MANIFEST_DIR requires a path suffix")
        parts = parts[6:]
    if not parts or any(separator != "," for separator in parts[1::2]):
        raise ValueError("expected comma-separated concat! arguments")
    return uses_manifest, "".join(map(string_value, parts[::2]))


def is_reparse(path):
    metadata = path.lstat()
    return stat.S_ISLNK(metadata.st_mode) or bool(
        getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def source_files(crates):
    def fail(error):
        raise error

    if is_reparse(crates):
        raise ValueError("crates/ must be a real directory")
    for directory, dirs, files in os.walk(crates, onerror=fail):
        parent = Path(directory)
        dirs[:] = [name for name in dirs if not is_reparse(parent / name)]
        for name in files:
            if name.endswith(".rs"):
                source = parent / name
                if is_reparse(source):
                    raise ValueError(f"Rust source cannot be a symlink or reparse point: {source}")
                yield source


def include_invocations(source):
    text = source.read_text(encoding="utf-8")
    if "include" not in text:
        return

    stream = iter(rust_tokens(text))
    previous = ("", 0)
    for token, offset in stream:
        name, name_offset = previous
        previous = token, offset
        if token != "!" or name not in {"include", "r#include"}:
            continue
        try:
            opener = next(stream, ("", 0))[0]
            if opener not in DELIMITERS:
                raise ValueError("expected a delimited include! invocation")
            ends = [DELIMITERS[opener]]
            expression = []
            for part, _ in stream:
                if part == ends[-1]:
                    ends.pop()
                    if not ends:
                        break
                elif part in DELIMITERS:
                    ends.append(DELIMITERS[part])
                expression.append(part)
            if ends:
                raise ValueError("unclosed include! invocation")

            uses_manifest, suffix = include_expression(expression)
        except ValueError as error:
            yield text.count("\n", 0, name_offset) + 1, False, error
        else:
            yield text.count("\n", 0, name_offset) + 1, uses_manifest, suffix


def repository_file(root, path):
    # Walk the lexical path first so a symlink followed by '..' cannot hide.
    for component in (*reversed(path.parents), path):
        if component.is_relative_to(root) and is_reparse(component):
            raise ValueError(f"path traverses a symlink or reparse point: {path}")
    target = path.resolve(strict=True)
    if not target.is_relative_to(root) or not target.is_file():
        raise ValueError(f"expected a file inside the repository: {path}")
    return target


def resolve_target(source, root, manifest, uses_manifest, suffix):
    if isinstance(suffix, ValueError):
        raise suffix
    if uses_manifest and manifest is None:
        raise ValueError("cannot determine the compiling crate for CARGO_MANIFEST_DIR")
    path = source.parent / (str(manifest) + suffix if uses_manifest else suffix)
    return repository_file(root, path)


def cargo_target_roots(root):
    try:
        result = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"],
            cwd=root, check=True, stdout=subprocess.PIPE, encoding="utf-8",
        )
    except subprocess.CalledProcessError as error:
        raise ValueError(f"cargo metadata failed with exit code {error.returncode}") from error

    roots = set()
    for package in json.loads(result.stdout)["packages"]:
        manifest = repository_file(root, Path(package["manifest_path"])).parent
        for target in package["targets"]:
            roots.add((repository_file(root, Path(target["src_path"])), manifest))
    return roots


def discover_targets(root):
    crates = root / "crates"
    declared_roots = cargo_target_roots(root)

    @cache
    def is_package(directory):
        manifest = directory / "Cargo.toml"
        if not manifest.is_file():
            return False
        with manifest.open("rb") as file:
            return "package" in tomllib.load(file)

    sources = {
        source: next((parent for parent in source.parents
                      if parent.is_relative_to(crates) and is_package(parent)), None)
        for source in source_files(crates)
    }
    manifests = (set(sources.values()) - {None}) | {manifest for _, manifest in declared_roots}
    invocations = {}
    fragments = set()
    pending = sorted(sources.keys() | {source for source, _ in declared_roots})

    # Identify potential fragments before assigning inferred contexts. Cargo's
    # declared roots always retain their own context, even when used as fragments.
    while pending:
        source = pending.pop()
        if source in invocations:
            continue
        invocations[source] = list(include_invocations(source))
        for _, uses_manifest, suffix in invocations[source]:
            for manifest in manifests if uses_manifest else (None,):
                try:
                    target = resolve_target(source, root, manifest, uses_manifest, suffix)
                except (OSError, ValueError):
                    continue  # Only an actual include chain can establish a missing target.
                fragments.add(target)
                pending.append(target)

    targets = set()
    visited = set()
    active = set()
    roots = declared_roots | {(source, sources[source]) for source in sources.keys() - fragments}
    pending = [(key, False) for key in sorted(roots, key=lambda key: (key[0], str(key[1])))]
    while pending:
        key, exiting = pending.pop()
        source, manifest = key
        if exiting:
            active.remove(key)
            continue
        if key in active:
            raise ValueError(f"{source.relative_to(root)}: cyclic include! chain in {manifest or root}")
        if key in visited:
            continue
        active.add(key)
        visited.add(key)
        pending.append((key, True))
        for line, uses_manifest, suffix in invocations[source]:
            try:
                target = resolve_target(source, root, manifest, uses_manifest, suffix)
            except (OSError, ValueError) as error:
                context = f" (crate {manifest.relative_to(root)})" if manifest else ""
                raise ValueError(f"{source.relative_to(root)}:{line}: cannot resolve include!{context}: {error}") from error
            targets.add(target)
            pending.append(((target, manifest), False))

    for source in sorted(sources.keys() - {path for path, _ in visited}):
        if invocations[source]:
            raise ValueError(f"{source.relative_to(root)}: ambiguous include! chain has no compiling root")
    return targets


def main():
    root = Path.cwd().resolve()
    try:
        targets = discover_targets(root)
        if not targets:
            raise ValueError("no Rust include! targets found under crates/")

        files = sorted(target.relative_to(root).as_posix() for target in targets)
        print(f"Checking {len(files)} Rust include! targets with rustfmt", flush=True)
        print("\n".join(files), flush=True)
        return subprocess.run(["rustfmt", "--edition", "2024", "--check", "--", *files]).returncode
    except (OSError, ValueError) as error:
        print(f"Rust include! formatting check: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
