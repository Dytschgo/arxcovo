"""Check the production visibility of the Linux owner-custody issuer."""

from collections import Counter
from pathlib import Path
import stat
import subprocess
import re
import unittest


SOURCE = (
    Path(__file__).resolve().parents[3]
    / "crates/arxd/src/vm/linux_test_admission/owner_custody.rs"
)


class LinuxOwnerCustodyVisibilityTests(unittest.TestCase):
    def test_vm_siblings_can_use_proofs_but_cannot_implement_witnesses_or_issue_them(self):
        source = SOURCE.read_text(encoding="utf-8")
        for witness in ("ScopeWitness", "ChildWitness", "EndpointWitness"):
            with self.subTest(witness=witness):
                self.assertRegex(source, rf"(?m)^trait {witness}\b")

        for proof, issuer in (
            ("InstalledOwnerScope", "attest"),
            ("OwnerChildProof", "observe"),
            ("EndpointProof", "observe"),
        ):
            with self.subTest(proof=proof):
                fields = re.search(
                    rf"(?ms)^pub\(in crate::vm\) struct {proof}(.*?)(?=^impl {proof})",
                    source,
                ).group(1)
                self.assertNotRegex(fields, r"\bpub\b")
                implementation = re.search(
                    rf"(?ms)^impl {proof} \{{(.*?)^\}}", source
                ).group(1)
                self.assertRegex(implementation, rf"(?m)^    fn {issuer}\(")


# ADR 0100 Decision 3. Keep offsets in the original source, including nested comments.
TOKEN = re.compile(
    r'(?P<raw>(?:br|cr|r)(?P<hashes>#*)")'
    r'|(?P<block>/\*)|(?P<line>//[^\n]*)'
    r'|(?P<quoted>[bc]?"(?:\\[\s\S]|[^"\\])*")'
    r"|(?P<char>b?'(?:\\u\{[0-9a-fA-F_]+\}|\\x[0-9a-fA-F]{2}|\\.|[^'\\\n])')"
    r"|(?P<lifetime>'(?:r#)?[^\W\d]\w*)"
    r'|(?P<ident>(?:r#)?[^\W\d]\w*)'
    r'|(?P<code>\s+|[0-9;,.(){}\[\]@#~?:$=!<>+\-*/%&|^_])'
)
BLOCK_DELIMITER = re.compile(r"/\*|\*/")
PREFIX = re.compile(r'#*"')


def mask(source):
    pieces = []
    pos = 0
    while pos < len(source):
        token = TOKEN.match(source, pos)
        if not token:
            raise ValueError(f"unclassified Rust token at offset {pos}")
        end = token.end()
        kind = token.lastgroup
        if kind in ("ident", "lifetime", "code"):
            if kind == "ident" and PREFIX.match(source, end):
                raise ValueError(f"unsupported or unterminated literal at offset {pos}")
            pieces.append(token.group())
        else:
            if kind == "block":
                depth = 1
                for delimiter in BLOCK_DELIMITER.finditer(source, end):
                    depth += 1 if delimiter.group() == "/*" else -1
                    if depth == 0:
                        end = delimiter.end()
                        break
                else:
                    raise ValueError(f"unterminated block comment at offset {pos}")
            elif kind == "raw":
                close = '"' + token["hashes"]
                start = source.find(close, end)
                if start < 0:
                    raise ValueError(f"unterminated raw string at offset {pos}")
                end = start + len(close)
            pieces.append(re.sub(r"[^\n]", " ", source[pos:end]))
        pos = end
    return "".join(pieces)


ROOT = Path(__file__).resolve().parents[3]
SRC = Path("crates/arxd/src")
CUSTODY = "vm/linux_test_admission/owner_custody"
MODULE = CUSTODY + ".rs"
FIXTURES = CUSTODY + "/fixtures.rs"
NATIVE = CUSTODY + "/native.rs"
JOURNAL = "vm/linux_installed/journal.rs"
ROWS = {
    r"\battest\s*\(": {MODULE: 2, FIXTURES: 4, NATIVE: 1},
    r"\bInstalledOwnerScope\s*::\s*attest\s*\(": {FIXTURES: 4, NATIVE: 1},
    r"\bimpl\b[^{;]*\bInstalledOwnerScope\b[^{;]*\{": {MODULE: 1},
    r"\bInstalledOwnerScope\s*\(": {MODULE: 1},
    r"\bScopeWitness\s+for\b": {
        FIXTURES: 1, CUSTODY + "/native/scope.rs": 1, CUSTODY + "/service.rs": 1,
    },
    r"\battest_accepted\s*\(": {MODULE: 1, JOURNAL: 1},
}


def tracked_sources():
    files = subprocess.check_output(["git", "ls-files", "-z", "--", SRC], cwd=ROOT)
    checked = set()
    for raw in files.split(b"\0"):
        if not raw.endswith(b".rs"):
            continue
        path = Path(raw.decode("utf-8"))
        name = path.relative_to(SRC).as_posix()
        current = ROOT
        for part in path.parts:
            if part == "..":
                raise ValueError(f"unsafe tracked path {path}")
            current /= part
            if current not in checked:
                st = current.lstat()
                if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    raise ValueError(f"linked source {path}")
                checked.add(current)
        if not current.is_file():
            raise ValueError(f"non-file source {path}")
        yield name, current.read_text(encoding="utf-8")


def census(sources):
    hits = {pattern: [] for pattern in ROWS}
    for name, source in sources:
        try:
            # Raw and ordinary identifiers name the same item. Retain both offsets.
            code = re.sub(r"\br#(?=[^\W\d])", "  ", mask(source))
        except ValueError as error:
            raise ValueError(f"{name}: {error}") from error
        for pattern, found in hits.items():
            if pattern == r"\battest\s*\(" and not (name == MODULE or name.startswith(CUSTODY + "/")):
                continue
            for match in re.finditer(pattern, code):
                found.append((name, code.count("\n", 0, match.start()) + 1))
    return hits


def check_rows(hits):
    for pattern, expected in ROWS.items():
        actual = hits[pattern]
        if Counter(name for name, _ in actual) != expected:
            locations = ", ".join(f"{name}:{line}" for name, line in actual)
            raise AssertionError(f"{pattern}: expected {expected}, found {locations}")


class ServiceWitnessCensusTests(unittest.TestCase):
    def test_comments_and_literals_preserve_lines(self):
        for hidden in (
            "// attest(", "/// attest(", "//! attest(", "/** attest( */",
            '/* a /* b */ " */', 'let _ = cr"a\\";', '/* /* */ attest( */',
            '"attest("', 'b"attest("', 'c"attest("', 'cr"attest("',
            'br##"attest("#"##', 'r#"attest("#', '"\\"attest("', """b'"'""", """'"'""",
        ):
            with self.subTest(hidden=hidden):
                source = hidden + '\nattest(x);\nlet _ = "";'
                self.assertEqual(len(mask(source)), len(source))
                self.assertEqual(census([(MODULE, source)])[r"\battest\s*\("], [(MODULE, 2)])
        code = "fn f<'a>(x: &'a u8) { r#attest(x) }"
        self.assertEqual(mask(code), code)
        raw = census([("vm/fake.rs", "r#InstalledOwnerScope::r#attest(x);")])
        self.assertEqual(raw[r"\bInstalledOwnerScope\s*::\s*attest\s*\("], [("vm/fake.rs", 1)])

    def test_unknown_or_unclosed_fails_closed(self):
        for bad in ('/*', '/* /* */', '"', 'b"x', 'c"x', 'cr##"x"#', 'r"x', 'br#"x',
                    'rb"x"', 'x#"x"#', 'bad"x"', "'\\", "\0"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                census([(MODULE, bad)])

    def test_tracked_issuance_and_each_extra_issuance_mutant(self):
        actual = census(tracked_sources())
        check_rows(actual)
        extra = CUSTODY + "/unexpected.rs"
        for pattern, mutant in zip(ROWS, (
            "attest(x)", "InstalledOwnerScope::attest(x)", "impl InstalledOwnerScope {}",
            "InstalledOwnerScope(x)", "impl ScopeWitness for X {}", "attest_accepted(x)",
        ), strict=True):
            with self.subTest(pattern=pattern):
                added = census([(extra, "// attest(x)\n" + mutant)])[pattern]
                with self.assertRaisesRegex(AssertionError, r"unexpected\.rs:2"):
                    check_rows({**actual, pattern: actual[pattern] + added})
