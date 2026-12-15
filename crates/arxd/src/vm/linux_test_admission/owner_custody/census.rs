//! The B2 issuance census (ADR 0100 Decision 3): over every Rust source under `src/`, with
//! comments and literals masked, `attest` (in the custody subtree), its fabricated-scope
//! forms and the only new
//! witness implementation appear exactly where the decision places them, and
//! `attest_accepted` has exactly one production caller. The masker fails closed on an
//! unterminated comment or literal and on an unsupported literal prefix.
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Blanks comments and string, byte, C-string and char literals (newlines kept), leaving
/// code, lifetimes and raw identifiers. `None` for an unterminated comment or literal or an
/// unsupported literal prefix.
fn mask(source: &str) -> Option<String> {
    let s: Vec<char> = source.chars().collect();
    let mut out = s.clone();
    let blank = |out: &mut Vec<char>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != '\n' {
                *c = ' ';
            }
        }
    };
    let ident = |c: char| c == '_' || c.is_alphanumeric();
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let next = s.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            let end = s[i..]
                .iter()
                .position(|&c| c == '\n')
                .map_or(s.len(), |p| i + p);
            blank(&mut out, i, end);
            i = end;
        } else if c == '/' && next == Some('*') {
            let (mut depth, mut j) = (1, i + 2);
            while depth > 0 {
                match (s.get(j)?, s.get(j + 1)) {
                    ('/', Some('*')) => (depth, j) = (depth + 1, j + 2),
                    ('*', Some('/')) => (depth, j) = (depth - 1, j + 2),
                    _ => j += 1,
                }
            }
            blank(&mut out, i, j);
            i = j;
        } else if c == '"' {
            let end = quoted(&s, i)?;
            blank(&mut out, i, end);
            i = end;
        } else if c == '\'' {
            match char_literal(&s, i) {
                Some(end) => {
                    blank(&mut out, i, end);
                    i = end;
                }
                // A lifetime or label stays code.
                None => i += 1,
            }
        } else if ident(c) && (i == 0 || !ident(s[i - 1])) {
            let end = s[i..]
                .iter()
                .position(|&c| !ident(c))
                .map_or(s.len(), |p| i + p);
            let word: String = s[i..end].iter().collect();
            match (word.as_str(), s.get(end)) {
                ("r" | "br" | "cr", Some('#' | '"')) => {
                    let hashes = s[end..].iter().take_while(|&&c| c == '#').count();
                    let open = end + hashes;
                    if s.get(open) == Some(&'"') {
                        let close = raw_end(&s, open + 1, hashes)?;
                        blank(&mut out, i, close);
                        i = close;
                    } else if word == "r" && hashes == 1 {
                        // A raw identifier.
                        i = open;
                    } else {
                        return None;
                    }
                }
                ("b" | "c", Some('"')) => {
                    let close = quoted(&s, end)?;
                    blank(&mut out, i, close);
                    i = close;
                }
                ("b", Some('\'')) => {
                    let close = char_literal(&s, end)?;
                    blank(&mut out, i, close);
                    i = close;
                }
                (_, Some('"')) => return None,
                _ => i = end,
            }
        } else {
            i += 1;
        }
    }
    Some(out.into_iter().collect())
}

/// The end (exclusive) of the quoted literal whose opening quote is at `open`.
fn quoted(s: &[char], open: usize) -> Option<usize> {
    let mut j = open + 1;
    loop {
        match s.get(j)? {
            '\\' => j += 2,
            '"' => return Some(j + 1),
            _ => j += 1,
        }
    }
}

/// The end of a raw literal body starting at `from` closed by `"` and `hashes` `#`s.
fn raw_end(s: &[char], from: usize, hashes: usize) -> Option<usize> {
    (from..s.len()).find_map(|j| {
        let closes = s[j] == '"'
            && s.get(j + 1..j + 1 + hashes)
                .is_some_and(|h| h.iter().all(|&c| c == '#'));
        closes.then_some(j + 1 + hashes)
    })
}

/// The end of the char literal at `open`, or `None` when it is a lifetime or label.
fn char_literal(s: &[char], open: usize) -> Option<usize> {
    match (s.get(open + 1)?, s.get(open + 2)) {
        ('\\', _) => {
            let close = (open + 3..s.len().min(open + 14)).find(|&j| s[j] == '\'')?;
            Some(close + 1)
        }
        ('\n' | '\'', _) => None,
        (_, Some('\'')) => Some(open + 3),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Token<'a> {
    Ident(&'a str),
    Punct(char),
}

/// Identifiers and single punctuation characters with their 1-based lines.
fn tokens(masked: &str) -> Vec<(usize, Token<'_>)> {
    let mut out = Vec::new();
    for (n, line) in masked.lines().enumerate() {
        let mut rest = line.char_indices().peekable();
        while let Some((at, c)) = rest.next() {
            if c == '_' || c.is_alphabetic() {
                let mut end = at + c.len_utf8();
                while let Some(&(next, c)) = rest.peek() {
                    if !(c == '_' || c.is_alphanumeric()) {
                        break;
                    }
                    end = next + c.len_utf8();
                    rest.next();
                }
                out.push((n + 1, Token::Ident(&line[at..end])));
            } else if !c.is_whitespace() && !c.is_alphanumeric() {
                out.push((n + 1, Token::Punct(c)));
            }
        }
    }
    out
}

/// The census rows: each counts its pattern's hits per file.
#[derive(Clone, Copy, Debug)]
enum Row {
    /// `attest(`
    Attest,
    /// `InstalledOwnerScope::attest(`
    ScopeAttest,
    /// `impl … InstalledOwnerScope … {`
    ScopeImpl,
    /// `InstalledOwnerScope(`
    ScopeCtor,
    /// `ScopeWitness for`
    WitnessImpl,
    /// `attest_accepted(`
    AttestAccepted,
}

fn hits(row: Row, t: &[(usize, Token<'_>)]) -> Vec<usize> {
    use Token::{Ident, Punct};
    let at = |i: usize| t.get(i).map(|(_, token)| *token);
    (0..t.len())
        .filter(|&i| match row {
            Row::Attest => at(i) == Some(Ident("attest")) && at(i + 1) == Some(Punct('(')),
            Row::ScopeAttest => {
                at(i) == Some(Ident("InstalledOwnerScope"))
                    && at(i + 1) == Some(Punct(':'))
                    && at(i + 2) == Some(Punct(':'))
                    && at(i + 3) == Some(Ident("attest"))
                    && at(i + 4) == Some(Punct('('))
            }
            Row::ScopeImpl => {
                at(i) == Some(Ident("impl"))
                    && t[i + 1..]
                        .iter()
                        .map(|(_, token)| *token)
                        .take_while(|&token| token != Punct('{') && token != Punct(';'))
                        .any(|token| token == Ident("InstalledOwnerScope"))
                    && t[i + 1..]
                        .iter()
                        .map(|(_, token)| *token)
                        .find(|&token| token == Punct('{') || token == Punct(';'))
                        == Some(Punct('{'))
            }
            Row::ScopeCtor => {
                at(i) == Some(Ident("InstalledOwnerScope")) && at(i + 1) == Some(Punct('('))
            }
            Row::WitnessImpl => {
                at(i) == Some(Ident("ScopeWitness")) && at(i + 1) == Some(Ident("for"))
            }
            Row::AttestAccepted => {
                at(i) == Some(Ident("attest_accepted")) && at(i + 1) == Some(Punct('('))
            }
        })
        .map(|i| t[i].0)
        .collect()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    entries.sort_by_key(std::fs::DirEntry::path);
    for entry in entries {
        let kind = entry.file_type().unwrap();
        assert!(
            !kind.is_symlink(),
            "linked source {}",
            entry.path().display()
        );
        if kind.is_dir() {
            rust_files(&entry.path(), out);
        } else if entry.path().extension().is_some_and(|e| e == "rs") {
            out.push(entry.path());
        }
    }
}

/// Every row's hits as `relative path -> count` over the crate's sources.
fn census() -> Vec<BTreeMap<String, usize>> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let rows = [
        Row::Attest,
        Row::ScopeAttest,
        Row::ScopeImpl,
        Row::ScopeCtor,
        Row::WitnessImpl,
        Row::AttestAccepted,
    ];
    let mut counts = vec![BTreeMap::new(); rows.len()];
    for file in files {
        let source = std::fs::read_to_string(&file).unwrap();
        let masked =
            mask(&source).unwrap_or_else(|| panic!("unmaskable source {}", file.display()));
        let toks = tokens(&masked);
        let name = file
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        for (row, count) in rows.iter().zip(&mut counts) {
            let n = hits(*row, &toks).len();
            if n > 0 {
                count.insert(name.clone(), n);
            }
        }
    }
    counts
}

fn expect(rows: &[(&str, usize)]) -> BTreeMap<String, usize> {
    rows.iter().map(|(f, n)| ((*f).to_owned(), *n)).collect()
}

const CUSTODY: &str = "vm/linux_test_admission/owner_custody";

#[test]
fn the_masker_hides_comments_and_literals_and_fails_closed() {
    let one = |source: &str| {
        let masked = mask(source).unwrap();
        hits(Row::Attest, &tokens(&masked))
    };
    assert_eq!(one("/* a /* b */ \" */\nattest(x);\nlet _ = \"\";"), [2]);
    assert_eq!(one("let _ = cr\"a\\\";\nattest(x);\nlet _ = \"\";"), [2]);
    assert_eq!(one("let _ = r#\"attest(\"#;\nattest(x);"), [2]);
    assert_eq!(one("let _ = b\"attest(\";\n// attest(\nattest(x);"), [3]);
    assert_eq!(one("let c = '\"';\nattest(x);\nlet _ = \"\";"), [2]);
    assert_eq!(one("fn f<'a>(x: &'a u8) { attest(x) }"), [1]);
    // A raw identifier is the same identifier: its call counts.
    assert_eq!(one("let r#attest = 1;\nr#attest(x);"), [2]);
    assert_eq!(one("let _ = '\\u{1F600}';\nattest(x);"), [2]);
    for broken in [
        "/* open",
        "/* a /* b */",
        "\"open",
        "r#\"open\"",
        "b\"open",
        "x\"prefix\"",
        "rb\"swapped\"",
    ] {
        assert!(mask(broken).is_none(), "{broken:?} must fail closed");
    }
}

#[test]
fn b2_issuance_appears_only_where_adr_0100_decision_3_places_it() {
    let [
        attest,
        scope_attest,
        scope_impl,
        scope_ctor,
        witness_impl,
        accepted,
    ] = <[_; 6]>::try_from(census()).unwrap();
    let path = |file: &str| format!("{CUSTODY}{file}");
    // Row 1 covers the custody subtree; unrelated `attest` methods elsewhere are not B2.
    let attest: BTreeMap<_, _> = attest
        .into_iter()
        .filter(|(file, _)| file.starts_with(CUSTODY))
        .collect();
    assert_eq!(
        attest,
        expect(&[
            (&path(".rs"), 2),
            (&path("/fixtures.rs"), 4),
            (&path("/native.rs"), 1),
        ]),
        "attest: its definition, attest_accepted's one call, the frozen issuer and fixtures"
    );
    assert_eq!(
        scope_attest,
        expect(&[(&path("/fixtures.rs"), 4), (&path("/native.rs"), 1)])
    );
    assert_eq!(scope_impl, expect(&[(&path(".rs"), 1)]));
    assert_eq!(scope_ctor, expect(&[(&path(".rs"), 1)]));
    assert_eq!(
        witness_impl,
        expect(&[
            (&path("/fixtures.rs"), 1),
            (&path("/native/scope.rs"), 1),
            (&path("/service.rs"), 1),
        ]),
        "the B2 probe is the only new ScopeWitness"
    );
    assert_eq!(
        accepted,
        expect(&[(&path(".rs"), 1), ("vm/linux_installed/journal.rs", 1)]),
        "attest_accepted: its definition and the attested ledger alone"
    );
}
