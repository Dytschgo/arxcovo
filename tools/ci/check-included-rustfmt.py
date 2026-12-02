"""Check Rust files reached through include!, which cargo fmt does not follow."""

import os
from pathlib import Path
import re
import stat
import subprocess
import sys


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


def include_expression(tokens, source):
    """Evaluate literals and concat! with literals or CARGO_MANIFEST_DIR."""
    if tokens[-1:] == [","]:
        tokens = tokens[:-1]
    if len(tokens) == 1:
        return string_value(tokens[0])
    if tokens[:3] != ["concat", "!", "("] or tokens[-1:] != [")"]:
        raise ValueError("unsupported path expression (expected a literal or concat!)")

    parts = tokens[3:-1]
    manifest_dir = ["env", "!", "(", '"CARGO_MANIFEST_DIR"', ")"]
    prefix = ""
    if parts[:5] == manifest_dir:
        manifest = next((parent for parent in source.parents if (parent / "Cargo.toml").is_file()), None)
        if manifest is None or parts[5:6] != [","]:
            raise ValueError("CARGO_MANIFEST_DIR requires a crate manifest and a path suffix")
        prefix = str(manifest)
        parts = parts[6:]
    if not parts or any(separator != "," for separator in parts[1::2]):
        raise ValueError("expected comma-separated concat! arguments")
    return prefix + "".join(map(string_value, parts[::2]))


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


def included_files(source, root):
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

            path = source.parent / include_expression(expression, source)
            # Walk the lexical path first so a symlink followed by '..' cannot hide.
            for component in (*reversed(path.parents), path):
                if component.is_relative_to(root) and is_reparse(component):
                    raise ValueError(f"include target traverses a symlink or reparse point: {path}")
            target = path.resolve(strict=True)
            if not target.is_relative_to(root) or not target.is_file():
                raise ValueError(f"include target must be a file inside the repository: {path}")
        except (OSError, ValueError) as error:
            line = text.count("\n", 0, name_offset) + 1
            raise ValueError(f"{source.relative_to(root)}:{line}: cannot resolve include!: {error}") from error

        if target.suffix == ".rs":
            yield target


def main():
    root = Path.cwd().resolve()
    try:
        sources = set(source_files(root / "crates"))
        targets = set()
        pending = sorted(sources)
        while pending:
            for target in included_files(pending.pop(), root):
                targets.add(target)
                if target not in sources:
                    sources.add(target)
                    pending.append(target)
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
