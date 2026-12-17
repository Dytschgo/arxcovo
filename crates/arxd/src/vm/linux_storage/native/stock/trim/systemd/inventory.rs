//! Strict, bounded decoding of systemd's three inventory array types.
#![forbid(unsafe_code)]

use super::{
    Manager, OUTPUT_LIMIT, Query, Result, UNIT_LIMIT, UNKNOWN,
    inspection::{Request, template_parts, valid_unit},
    unit_object_path,
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fmt::Write,
    path::{Path, PathBuf},
};

pub(super) struct Inventory<'a> {
    manager: &'a Manager,
    templates: RefCell<BTreeMap<String, String>>,
}

impl<'a> Inventory<'a> {
    pub(super) fn new(manager: &'a Manager) -> Self {
        Self {
            manager,
            templates: RefCell::default(),
        }
    }

    pub(super) fn read(&self, request: Request<'_>) -> Result<String> {
        let query = match request {
            Request::Enabled => Query::Enabled,
            Request::Timers => Query::Units {
                states: &["active", "activating"],
                pattern: "*.timer",
            },
            Request::Jobs => Query::Jobs,
            Request::Instances(pattern) => Query::Units {
                states: &[],
                pattern,
            },
            Request::Template(name) => {
                let path = self.templates.borrow_mut().remove(name).ok_or(UNKNOWN)?;
                return self.template(name, &path);
            }
        };
        let bytes = self.manager.query(query)?;
        let mut rows = Rows::new(&bytes)?;
        let mut output = String::new();
        while rows.next()? {
            match request {
                Request::Enabled => {
                    let path = Path::new(rows.text()?);
                    let name = path.file_name().and_then(|s| s.to_str()).ok_or(UNKNOWN)?;
                    if !path.is_absolute() || !token(name) {
                        return Err(UNKNOWN);
                    }
                    if template_parts(name).is_some() {
                        self.templates
                            .borrow_mut()
                            .insert(name.to_owned(), path.to_str().ok_or(UNKNOWN)?.to_owned());
                    }
                    writeln!(output, "{name} {}", rows.token()?).map_err(|_| UNKNOWN)?;
                }
                Request::Timers | Request::Instances(_) => rows.unit(&mut output)?,
                Request::Jobs => rows.job(&mut output)?,
                Request::Template(_) => return Err(UNKNOWN),
            }
            if output.len() > OUTPUT_LIMIT {
                return Err(UNKNOWN);
            }
        }
        Ok(output)
    }

    // A template has no D-Bus object. Resolve its [Install] section from
    // the listed fragment and the manager's search path, not an instance:
    // instance-specific drop-ins can hide or override the template's files.
    fn template(&self, name: &str, path: &str) -> Result<String> {
        use arxcovo_b1::manager::{MANAGER, MANAGER_OBJECT, Value, variant};
        let body = self.manager.query(Query::Property {
            path: MANAGER_OBJECT,
            interface: MANAGER,
            name: "UnitPath",
        })?;
        let Some(Value::Strs(roots)) = variant(&body) else {
            return Err(UNKNOWN);
        };
        let fragment = Path::new(path);
        if !roots
            .iter()
            .any(|root| fragment.parent() == Some(Path::new(root)))
        {
            return Err(UNKNOWN);
        }
        let mut raw = String::new();
        append_file(&mut raw, fragment, name)?;
        let mut files = BTreeMap::new();
        for dir in drop_in_dirs(name, &roots)? {
            self.manager.check_time()?;
            collect_drop_ins(&dir, &mut files)?;
        }
        for (leaf, file) in files {
            self.manager.check_time()?;
            append_file(&mut raw, &file, &leaf)?;
        }
        Ok(raw)
    }
}

// Search the template and its dash prefixes in lookup order, then the
// type-wide directories. The first occurrence wins for equal basenames.
pub(super) fn drop_in_dirs(name: &str, roots: &[String]) -> Result<Vec<PathBuf>> {
    let (prefix, suffix) = template_parts(name).ok_or(UNKNOWN)?;
    let mut names = vec![format!("{name}.d")];
    for (at, _) in prefix.rmatch_indices('-') {
        names.push(format!("{}.{suffix}.d", &prefix[..=at]));
    }
    if roots.is_empty()
        || roots.len() > UNIT_LIMIT
        || roots.iter().any(|root| {
            !Path::new(root).is_absolute() || root.split('/').any(|part| matches!(part, "." | ".."))
        })
    {
        return Err(UNKNOWN);
    }
    let mut dirs = Vec::new();
    let mut remaining = OUTPUT_LIMIT;
    for root in roots {
        for name in &names {
            remaining = remaining
                .checked_sub(root.len() + 1 + name.len())
                .ok_or(UNKNOWN)?;
            dirs.push(Path::new(root).join(name));
        }
    }
    for root in roots {
        remaining = remaining
            .checked_sub(root.len() + 3 + suffix.len())
            .ok_or(UNKNOWN)?;
        dirs.push(Path::new(root).join(format!("{suffix}.d")));
    }
    Ok(dirs)
}

fn collect_drop_ins(dir: &Path, files: &mut BTreeMap<String, PathBuf>) -> Result<()> {
    use rustix::fs::{self, Mode, OFlags, ResolveFlags};
    let fd = match fs::openat2(
        fs::CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(_) => return Err(UNKNOWN),
    };
    let stat = fs::fstat(&fd).map_err(|_| UNKNOWN)?;
    if stat.st_uid != 0 || stat.st_mode & 0o022 != 0 {
        return Err(UNKNOWN);
    }
    for (i, entry) in fs::Dir::new(fd).map_err(|_| UNKNOWN)?.enumerate() {
        if i >= UNIT_LIMIT + 2 {
            return Err(UNKNOWN);
        }
        let entry = entry.map_err(|_| UNKNOWN)?;
        let leaf = entry.file_name().to_str().map_err(|_| UNKNOWN)?;
        if !leaf.starts_with('.') && leaf.ends_with(".conf") {
            files
                .entry(leaf.to_owned())
                .or_insert_with(|| dir.join(leaf));
            if files.len() > UNIT_LIMIT {
                return Err(UNKNOWN);
            }
        }
    }
    Ok(())
}

fn append_file(raw: &mut String, path: &Path, name: &str) -> Result<()> {
    let label = path.to_str().ok_or(UNKNOWN)?;
    if label.contains(['\r', '\n']) {
        return Err(UNKNOWN);
    }
    writeln!(raw, "# {label}").map_err(|_| UNKNOWN)?;
    let left = OUTPUT_LIMIT.checked_sub(raw.len() + 1).ok_or(UNKNOWN)?;
    let bytes =
        super::super::read_unit_file(path, name, u64::try_from(left).map_err(|_| UNKNOWN)?)?;
    if bytes.contains(&0) {
        return Err(UNKNOWN);
    }
    raw.push_str(std::str::from_utf8(&bytes).map_err(|_| UNKNOWN)?);
    raw.push('\n');
    Ok(())
}

fn token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())
}

struct Rows<'a> {
    data: &'a [u8],
    at: usize,
    count: usize,
}

impl<'a> Rows<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        let mut rows = Self {
            data,
            at: 0,
            count: 0,
        };
        let len = usize::try_from(rows.number()?).map_err(|_| UNKNOWN)?;
        rows.align(8)?;
        if len != data.len() - rows.at {
            return Err(UNKNOWN);
        }
        Ok(rows)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(UNKNOWN)?;
        let out = self.data.get(self.at..end).ok_or(UNKNOWN)?;
        self.at = end;
        Ok(out)
    }

    fn align(&mut self, n: usize) -> Result<()> {
        let pad = self.at.next_multiple_of(n) - self.at;
        self.take(pad)?
            .iter()
            .all(|b| *b == 0)
            .then_some(())
            .ok_or(UNKNOWN)
    }

    fn next(&mut self) -> Result<bool> {
        if self.at == self.data.len() {
            return Ok(false);
        }
        self.count += 1;
        if self.count > UNIT_LIMIT {
            return Err(UNKNOWN);
        }
        self.align(8)?;
        Ok(true)
    }

    fn number(&mut self) -> Result<u32> {
        self.align(4)?;
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| UNKNOWN)?,
        ))
    }

    fn text(&mut self) -> Result<&'a str> {
        let len = usize::try_from(self.number()?).map_err(|_| UNKNOWN)?;
        let bytes = self.take(len)?;
        if bytes.contains(&0) || self.take(1)? != [0] {
            return Err(UNKNOWN);
        }
        std::str::from_utf8(bytes).map_err(|_| UNKNOWN)
    }

    fn token(&mut self) -> Result<&'a str> {
        let value = self.text()?;
        token(value).then_some(value).ok_or(UNKNOWN)
    }

    fn unit(&mut self, output: &mut String) -> Result<()> {
        let name = self.token()?;
        self.text()?; // description
        let load = self.token()?;
        let active = self.token()?;
        let sub = self.token()?;
        self.text()?; // following
        let path = self.text()?;
        if !valid_unit(name) || path != unit_object_path(name) {
            return Err(UNKNOWN);
        }
        let job = self.number()?;
        let kind = self.text()?;
        let job_path = self.text()?;
        if job == 0 {
            if !kind.is_empty() || (job_path != "/" && job_path != path) {
                return Err(UNKNOWN);
            }
        } else if !token(kind) || job_path != format!("/org/freedesktop/systemd1/job/{job}") {
            return Err(UNKNOWN);
        }
        writeln!(output, "{name} {load} {active} {sub}").map_err(|_| UNKNOWN)
    }

    fn job(&mut self, output: &mut String) -> Result<()> {
        let id = self.number()?;
        let name = self.token()?;
        let kind = self.token()?;
        let state = self.token()?;
        if !valid_unit(name)
            || self.text()? != format!("/org/freedesktop/systemd1/job/{id}")
            || self.text()? != unit_object_path(name)
        {
            return Err(UNKNOWN);
        }
        writeln!(output, "{id} {name} {kind} {state}").map_err(|_| UNKNOWN)
    }
}
