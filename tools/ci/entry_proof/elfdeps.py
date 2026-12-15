"""Dynamic dependency closure of the GNU guest programs over the sealed tree.

`role_build._elf` checks only a GNU image's own loader and direct `NEEDED`
names against the base lock. This module closes the rest from the exact root
the guest boots, after `rootfs.verify_tree` proved the sealed image holds
these bytes and nothing else:

- the loader each GNU program requests (`PT_INTERP`) is a regular ELF file
  in the tree;
- every `DT_NEEDED` name of every program and library resolves, transitively,
  to exactly one file in the tree, through that object's absolute
  `DT_RPATH` or `DT_RUNPATH` (systemd's private libraries) and then the multiarch system
  directories glibc searches without `ld.so.cache` (the guest has none);
- late loads are roots too: `libnss_systemd.so.2`, which glibc `dlopen`s for
  the guest's `passwd: systemd` (`group: files` is built into glibc), and
  `libgcc_s.so.1`, which glibc `dlopen`s for unwinding.

The parser is plain ELF64 little-endian x86-64, bounded, and refuses any
`$ORIGIN` or relative search path, any search path on a program, any missing or ambiguous
dependency and any malformed header. It never runs or maps the code.
"""

from collections.abc import Mapping
import struct
from typing import NamedTuple

LOADER = "/lib64/ld-linux-x86-64.so.2"
SYSTEM_DIRS = ("lib/x86_64-linux-gnu", "usr/lib/x86_64-linux-gnu", "lib64", "usr/lib64")
LATE = ("usr/lib/x86_64-linux-gnu/libnss_systemd.so.2", "usr/lib/x86_64-linux-gnu/libgcc_s.so.1")
_PT_LOAD, _PT_DYNAMIC, _PT_INTERP = 1, 2, 3
_DT_NULL, _DT_NEEDED, _DT_STRTAB, _DT_STRSZ, _DT_SONAME, _DT_RPATH, _DT_RUNPATH = 0, 1, 5, 10, 14, 15, 29
_MAX_OBJECTS = 128
_MAX_DYNAMIC = 4096


class ElfError(ValueError):
    pass


def _require(ok):
    if not ok:
        raise ElfError("guest dependency closure refused")


class Dynamic(NamedTuple):
    interp: str | None
    needed: tuple
    soname: str | None
    runpath: tuple
    rpath: tuple


def _string(data, start, end):
    _require(0 <= start < end <= len(data))
    stop = data.find(b"\0", start, end)
    _require(stop > start)
    raw = data[start:stop]
    _require(all(0x21 <= b <= 0x7e for b in raw))
    return raw.decode("ascii")


def parse(data):
    """The dynamic shape of one ELF64 x86-64 image."""
    _require(type(data) is bytes and len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    _require(e_type in (2, 3) and e_machine == 62)
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    _require(phentsize == 56 and 0 < phnum <= 64 and phoff + phnum * 56 <= len(data))
    loads, dynamic, interp = [], None, None
    for i in range(phnum):
        p_type, _flags, offset, vaddr, _paddr, filesz, _memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * 56)
        _require(offset + filesz <= len(data))
        if p_type == _PT_LOAD:
            loads.append((vaddr, offset, filesz))
        elif p_type == _PT_DYNAMIC:
            _require(dynamic is None)
            dynamic = (offset, filesz)
        elif p_type == _PT_INTERP:
            _require(interp is None and filesz > 1)
            interp = _string(data, offset, offset + filesz)
    if dynamic is None:
        return Dynamic(interp, (), None, (), ())
    offset, size = dynamic
    _require(size % 16 == 0 and size // 16 <= _MAX_DYNAMIC)
    entries = []
    for at in range(offset, offset + size, 16):
        tag, value = struct.unpack_from("<qQ", data, at)
        if tag == _DT_NULL:
            break
        entries.append((tag, value))
    else:
        _require(False)
    tables = [v for t, v in entries if t == _DT_STRTAB]
    sizes = [v for t, v in entries if t == _DT_STRSZ]
    _require(len(tables) == 1 and len(sizes) == 1)

    def file_offset(address):
        for vaddr, off, filesz in loads:
            if vaddr <= address < vaddr + filesz:
                return off + address - vaddr
        raise ElfError("guest dependency closure refused")

    strtab = file_offset(tables[0])
    _require(strtab + sizes[0] <= len(data))

    def name(value):
        _require(value < sizes[0])
        return _string(data, strtab + value, strtab + sizes[0])

    needed = tuple(name(v) for t, v in entries if t == _DT_NEEDED)
    _require(len(set(needed)) == len(needed))
    sonames = [name(v) for t, v in entries if t == _DT_SONAME]
    _require(len(sonames) <= 1)

    def search(tag):
        paths = [name(v) for t, v in entries if t == tag]
        _require(len(paths) <= 1)
        found = tuple(paths[0].split(":")) if paths else ()
        for directory in found:
            _require(directory.startswith("/") and "$" not in directory and ".." not in directory.split("/"))
        return found

    return Dynamic(interp, needed, sonames[0] if sonames else None, search(_DT_RUNPATH), search(_DT_RPATH))


def _resolve(tree, name, runpath):
    _require("/" not in name and name)
    dirs = {*(d.strip("/") for d in runpath), *SYSTEM_DIRS}
    paths = [f"{d}/{name}" for d in dirs if f"{d}/{name}" in tree]
    _require(len(paths) == 1)
    return paths[0]


def closure(tree, programs):
    """Return {path: Dynamic} for every object `programs` can load.

    `tree` maps root-relative regular file paths to their bytes. Each program
    must request exactly the pinned loader and carry no search path.
    """
    _require(isinstance(tree, Mapping) and programs)
    seen = {}
    pending = []
    for program in programs:
        _require(program in tree)
        info = parse(tree[program])
        _require(info.interp == LOADER and "libc.so.6" in info.needed and not info.runpath and not info.rpath)
        pending.append(program)
    loader = LOADER.lstrip("/")
    _require(loader in tree and parse(tree[loader]).interp is None)
    pending += [loader, *LATE]
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        _require(path in tree and len(seen) < _MAX_OBJECTS)
        info = parse(tree[path])
        seen[path] = info
        for name in info.needed:
            pending.append(_resolve(tree, name, info.rpath + info.runpath))
    return seen
