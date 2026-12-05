//! Custody primitives for the Calm Life assembler (ADR 0087 PR 4b).
//!
//! They expose the private relative-open helpers of `vm::windows` for the
//! assembler's held directories. Every open is relative to a held parent
//! handle and never follows a reparse point.

use super::super::{Node, file_identity, open_relative};
use std::{fs::File, io};

/// Creates one new directory under a held parent with a single create-only
/// open (`FILE_CREATE`). An existing name is refused, including one created
/// concurrently by anyone else, and the returned handle holds the new
/// directory from its creation. It shares read and write, so its own
/// children can be created and published, and never shares delete.
pub(in crate::vm) fn create_new_directory(parent: &File, name: &str) -> io::Result<File> {
    open_relative(parent, name, Node::Directory, true, true)
}

/// A held regular file is that file's only name: exactly one link, and not
/// a reparse point, sparse or compressed. A hard link would let a held name
/// alias a file outside the held tree.
pub(in crate::vm) fn sole_name(file: &File) -> io::Result<()> {
    file_identity(file, false).map(drop)
}
