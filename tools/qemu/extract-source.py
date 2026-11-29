"""Extract a pinned source archive into a new directory, deterministically.

Usage: python -I -B extract-source.py <archive> <destination> <strip-prefix>

Only regular files and directories are written. Symbolic and hard links are
skipped and listed on stdout, because the Windows build needs none of the
archive's links (they sit in unused firmware and CI trees). Absolute member
names, `..` components and members outside the strip prefix are refused.
The destination must not exist. File modes and mtimes are not applied, so
the tree depends only on the archive bytes.
"""

import pathlib
import sys
import tarfile


def main() -> int:
    archive, destination, prefix = sys.argv[1:]
    root = pathlib.Path(destination)
    root.mkdir(parents=True, exist_ok=False)
    prefix = prefix.rstrip("/") + "/"
    files = skipped = 0
    with tarfile.open(archive) as tar:
        for member in tar:
            name = member.name
            if member.isdir() and name.rstrip("/") + "/" == prefix:
                continue
            if not name.startswith(prefix):
                raise SystemExit(f"member outside prefix: {name!r}")
            relative = pathlib.PurePosixPath(name[len(prefix):])
            if relative.is_absolute() or ".." in relative.parts or not relative.parts:
                raise SystemExit(f"unsafe member: {name!r}")
            target = root.joinpath(*relative.parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = tar.extractfile(member)
                with open(target, "xb") as out:
                    out.write(source.read())
                files += 1
            elif member.issym() or member.islnk():
                print(f"skipped link {relative}")
                skipped += 1
            else:
                raise SystemExit(f"unsupported member type: {name!r}")
    print(f"extracted {files} files, skipped {skipped} links")
    return 0


if __name__ == "__main__":
    sys.exit(main())
