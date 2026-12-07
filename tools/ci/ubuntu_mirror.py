"""Prepare URI-only APT source edits for disposable GitHub Ubuntu runners."""
from contextlib import contextmanager
from enum import Enum
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from urllib.parse import urlsplit

MIRROR = "https://mirrors.edge.kernel.org/ubuntu"
HOSTS = {"azure.archive.ubuntu.com", "archive.ubuntu.com", "security.ubuntu.com"}
KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
MIRROR_LIST = "mirror+file:/etc/apt/apt-mirrors.txt"
MAX_BYTES = 65536
MAX_FILES = 32
MAX_MIRROR_LIST = 4096


class Reason(str, Enum):
    RUNNER_CONTEXT_MISMATCH = "runner.context_mismatch"

    FILESYSTEM_DIRECTORY_STAT = "filesystem.directory_stat"
    FILESYSTEM_IO_ERROR = "filesystem.io_error"
    FILESYSTEM_LEGACY_SOURCE_PROBE = "filesystem.legacy_source_probe"
    FILESYSTEM_NO_SOURCES = "filesystem.no_sources"
    FILESYSTEM_SOURCE_CHANGED = "filesystem.source_changed"
    FILESYSTEM_SOURCE_DIRECTORY_LIST = "filesystem.source_directory_list"
    FILESYSTEM_SOURCE_IDENTITY_CHANGED = "filesystem.source_identity_changed"
    FILESYSTEM_TOO_MANY_SOURCES = "filesystem.too_many_sources"
    FILESYSTEM_UNSAFE_APT_DIRECTORY = "filesystem.unsafe_apt_directory"

    FILE_READ_LIMIT_EXCEEDED = "file.read_limit_exceeded"
    FILE_OPEN_ERROR = "file.open_error"
    FILE_READ_ERROR = "file.read_error"
    FILE_STAT_ERROR = "file.stat_error"
    FILE_STREAM_ERROR = "file.stream_error"
    FILE_TOO_LARGE = "file.too_large"
    FILE_UNSAFE_METADATA = "file.unsafe_metadata"

    INPUT_INVALID_UTF8 = "input.invalid_utf8"
    INPUT_INVALID_VALUE = "input.invalid_value"
    INPUT_NUL_BYTE = "input.nul_byte"
    INPUT_TOO_LARGE = "input.too_large"
    INPUT_UNSUPPORTED_SOURCE_FORMAT = "input.unsupported_source_format"

    URI_INDIRECT_NOT_ALLOWED = "uri.indirect_not_allowed"
    URI_NOT_ALLOWLISTED = "uri.not_allowlisted"
    URI_UNRECOGNIZED_UBUNTU_HOST = "uri.unrecognized_ubuntu_host"

    SOURCE_DEB822_MALFORMED_FIELD = "source.deb822_malformed_field"
    SOURCE_DEB822_MIXED_OR_DUPLICATE_URI = "source.deb822_mixed_or_duplicate_uri"
    SOURCE_DEB822_REQUIRED_FIELD_MISSING = "source.deb822_required_field_missing"
    SOURCE_LIST_MALFORMED = "source.list_malformed"
    SOURCE_LIST_MISSING_COMPONENTS = "source.list_missing_components"

    TRUST_DEB822_VALID_UNTIL_DISABLED = "trust.deb822_valid_until_disabled"
    TRUST_FOREIGN_DEB822_KEYRING = "trust.foreign_deb822_keyring"
    TRUST_FOREIGN_KEYRING = "trust.foreign_keyring"
    TRUST_INSECURE_DEB822_OPTION = "trust.insecure_deb822_option"
    TRUST_INSECURE_OPTION = "trust.insecure_option"
    TRUST_VALID_UNTIL_DISABLED = "trust.valid_until_disabled"

    OUTPUT_TOO_LARGE = "output.too_large"

    MIRROR_LIST_ENTRY_NOT_ALLOWLISTED = "mirror_list.entry_not_allowlisted"
    MIRROR_LIST_INVALID_ENTRY_SYNTAX = "mirror_list.invalid_entry_syntax"
    MIRROR_LIST_INVALID_SEPARATOR = "mirror_list.invalid_separator"
    MIRROR_LIST_INVALID_URI = "mirror_list.invalid_uri"
    MIRROR_LIST_INVALID_UTF8 = "mirror_list.invalid_utf8"
    MIRROR_LIST_NO_ENTRIES = "mirror_list.no_entries"
    MIRROR_LIST_NO_SUPPORTED_ENTRIES = "mirror_list.no_supported_entries"
    MIRROR_LIST_NUL_BYTE = "mirror_list.nul_byte"
    MIRROR_LIST_OUTPUT_TOO_LARGE = "mirror_list.output_too_large"
    MIRROR_LIST_TOO_LARGE = "mirror_list.too_large"
    MIRROR_LIST_TOO_MANY_ENTRIES = "mirror_list.too_many_entries"

    PLAN_NO_CHANGES = "plan.no_changes"

    PUBLISH_REPLACE = "publish.replace"
    PUBLISH_STAGE_CLEANUP = "publish.stage_cleanup"
    PUBLISH_STAGE_CREATE = "publish.stage_create"
    PUBLISH_STAGE_WRITE = "publish.stage_write"

    INVALID_INPUT = "invalid_input"


class Phase(Enum):
    APT_ROOT = "apt_root"
    SOURCE_DIRECTORY = "source_directory"
    SOURCE_READ = "source_read"
    MIRROR_LIST_READ = "mirror_list_read"
    MIRROR_LIST = "mirror_list"
    RECHECK = "recheck"


class Refusal(Exception):
    def __init__(self, reason=Reason.INVALID_INPUT, *, phase=None):
        self.reason = reason if isinstance(reason, Reason) else Reason.INVALID_INPUT
        self.phase = phase
        super().__init__(self.reason.value)


# An exception class name can itself contain private data. Only report names
# from these fixed built-in classes, even when a subclass has a valid spelling.
SAFE_DETAILS = {
    cls: cls.__name__ for cls in (
        Refusal, OSError, BlockingIOError, FileExistsError, FileNotFoundError,
        InterruptedError, IsADirectoryError, NotADirectoryError, PermissionError,
        TimeoutError,
    )
}


@contextmanager
def _refusal_context(io_reason, *, phase=None):
    try:
        yield
    except OSError as error:
        raise Refusal(io_reason, phase=phase) from error
    except Refusal as error:
        if phase is not None:
            error.phase = phase
        raise


def replacement(uri, indirect=False):
    if uri == MIRROR_LIST:
        if not indirect:
            raise Refusal(Reason.URI_INDIRECT_NOT_ALLOWED)
        # Keep the indirect URI; the validated list gains the Kernel entry and
        # APT's mirror method falls back to the original Ubuntu entries.
        return MIRROR_LIST
    if uri.rstrip("/") == MIRROR:
        return MIRROR
    parts = urlsplit(uri)
    if parts.hostname not in HOSTS:
        if parts.hostname and parts.hostname.endswith(".ubuntu.com"):
            raise Refusal(Reason.URI_UNRECOGNIZED_UBUNTU_HOST)
        return None
    if (parts.scheme not in ("http", "https") or parts.netloc != parts.hostname
            or parts.path not in ("/ubuntu", "/ubuntu/") or parts.query or parts.fragment):
        raise Refusal(Reason.URI_NOT_ALLOWLISTED)
    return MIRROR


def trust(options):
    for key, value in re.findall(r"([a-z-]+)\s*=\s*([^\s\]]+)", options, re.I):
        if key.lower() in ("trusted", "allow-insecure", "allow-weak", "allow-downgrade-to-insecure"):
            if value.lower() not in ("no", "false", "0"):
                raise Refusal(Reason.TRUST_INSECURE_OPTION)
        if key.lower() == "check-valid-until" and value.lower() not in ("yes", "true", "1"):
            raise Refusal(Reason.TRUST_VALID_UNTIL_DISABLED)
    keys = re.findall(r"signed-by\s*=\s*([^\s\]]+)", options, re.I)
    if keys and keys != [KEYRING]:
        raise Refusal(Reason.TRUST_FOREIGN_KEYRING)


def rewrite_list(text, indirect=False):
    lines = []
    for line in text.splitlines(keepends=True):
        if not line.strip() or line.lstrip().startswith("#"):
            lines.append(line)
            continue
        match = re.match(r"[ \t]*deb(?:-src)?[ \t]+(?:\[[^\]\r\n]*\][ \t]+)?(?P<uri>[^ \t\r\n]+)", line)
        if not match:
            raise Refusal(Reason.SOURCE_LIST_MALFORMED)
        new = replacement(match["uri"], indirect)
        if new is not None:
            trust(line[:match.start("uri")])
            if len(line[match.end("uri"):].split("#", 1)[0].split()) < 2:
                raise Refusal(Reason.SOURCE_LIST_MISSING_COMPONENTS)
            line = line[:match.start("uri")] + new + line[match.end("uri"):]
        lines.append(line)
    return "".join(lines)


def rewrite_sources(text, indirect=False):
    blocks = re.split(r"(\n[ \t]*\n)", text)
    for index in range(0, len(blocks), 2):
        block = blocks[index]
        matches = list(re.finditer(r"(?mi)^URIs:[ \t]*(?P<uris>[^\r\n]*)", block))
        if not matches:
            continue
        uris = matches[0]["uris"].split()
        replacements = [replacement(uri, indirect) for uri in uris]
        if not any(value is not None for value in replacements):
            continue
        if len(matches) != 1 or not uris or any(value is None for value in replacements):
            raise Refusal(Reason.SOURCE_DEB822_MIXED_OR_DUPLICATE_URI)
        fields = {}
        for line in block.splitlines():
            if not line or line.startswith("#"):
                continue
            field = re.fullmatch(r"([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)", line)
            if not field or field[1].lower() in fields:
                raise Refusal(Reason.SOURCE_DEB822_MALFORMED_FIELD)
            fields[field[1].lower()] = field[2]
        if not fields.get("types") or not fields.get("suites") or not fields.get("components"):
            raise Refusal(Reason.SOURCE_DEB822_REQUIRED_FIELD_MISSING)
        if fields.get("signed-by", KEYRING) != KEYRING:
            raise Refusal(Reason.TRUST_FOREIGN_DEB822_KEYRING)
        for key in ("trusted", "allow-insecure", "allow-weak", "allow-downgrade-to-insecure"):
            if fields.get(key, "no").lower() != "no":
                raise Refusal(Reason.TRUST_INSECURE_DEB822_OPTION)
        if fields.get("check-valid-until", "yes").lower() != "yes":
            raise Refusal(Reason.TRUST_DEB822_VALID_UNTIL_DISABLED)
        match = matches[0]
        blocks[index] = block[:match.start("uris")] + " ".join(replacements) + block[match.end("uris"):]
    return "".join(blocks)


def rewrite(data, suffix, indirect=False):
    if len(data) > MAX_BYTES:
        raise Refusal(Reason.INPUT_TOO_LARGE)
    if b"\x00" in data:
        raise Refusal(Reason.INPUT_NUL_BYTE)
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        raise Refusal(Reason.INPUT_INVALID_UTF8) from None
    try:
        if suffix == ".list":
            result = rewrite_list(text, indirect)
        elif suffix == ".sources":
            result = rewrite_sources(text, indirect)
        else:
            raise Refusal(Reason.INPUT_UNSUPPORTED_SOURCE_FORMAT)
    except ValueError:
        raise Refusal(Reason.INPUT_INVALID_VALUE) from None
    encoded = result.encode("utf-8")
    if len(encoded) > MAX_BYTES:
        raise Refusal(Reason.OUTPUT_TOO_LARGE)
    return encoded


def read_source(path):
    with _refusal_context(Reason.FILE_OPEN_ERROR):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with _refusal_context(Reason.FILE_STREAM_ERROR), os.fdopen(fd, "rb") as stream:
        with _refusal_context(Reason.FILE_STAT_ERROR):
            info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o022):
            raise Refusal(Reason.FILE_UNSAFE_METADATA)
        if info.st_size > MAX_BYTES:
            raise Refusal(Reason.FILE_TOO_LARGE)
        with _refusal_context(Reason.FILE_READ_ERROR):
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise Refusal(Reason.FILE_READ_LIMIT_EXCEEDED)
    return data, info


def runner_context():
    return (sys.platform == "linux" and os.geteuid() == 0
            and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_OS") == "Linux"
            and os.environ.get("CI") == "true"
            and os.environ.get("GITHUB_REPOSITORY") == "Dytschgo/arxcovo")


def _rewrite_mirror_list_counted(data):
    # Prefer the Kernel mirror (lowest priority is tried first) and keep every
    # validated Ubuntu entry, shifted by one, as an automatic APT fallback.
    if len(data) > MAX_MIRROR_LIST:
        raise Refusal(Reason.MIRROR_LIST_TOO_LARGE)
    if b"\x00" in data:
        raise Refusal(Reason.MIRROR_LIST_NUL_BYTE)
    try:
        # Only ASCII line/token separators: Unicode splitlines/split would
        # silently remove control or non-ASCII prefixes before the raw fence.
        lines = data.decode("utf-8").split("\n")
        if lines[-1] == "":
            lines.pop()
    except UnicodeError:
        raise Refusal(Reason.MIRROR_LIST_INVALID_UTF8) from None
    result = [f"{MIRROR}/\tpriority:1"]
    count = 0
    omitted = 0
    hostname_pattern = r"(?:(?!xn--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+ubuntu\.com"
    raw_pattern = rf"https?://(?=.{{1,253}}/){hostname_pattern}/ubuntu/?"
    for line in lines:
        line = line.removesuffix("\r")
        if re.search(r"[\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]", line):
            raise Refusal(Reason.MIRROR_LIST_INVALID_SEPARATOR)
        if not line.strip() or line.lstrip().startswith("#"):
            result.append(line)
            continue
        tokens = re.split(r"[ \t]+", line.strip(" \t"))
        if (len(tokens) not in (1, 2)
                or (len(tokens) == 2 and not re.fullmatch(r"priority:[0-9]{1,6}", tokens[1]))):
            raise Refusal(Reason.MIRROR_LIST_INVALID_ENTRY_SYNTAX)
        try:
            # Match the entire raw token before urlsplit can normalize it.
            raw_omittable = re.fullmatch(raw_pattern, tokens[0]) is not None
            parts = urlsplit(tokens[0])
            host = parts.hostname
            if (raw_omittable and parts.scheme in ("http", "https")
                    and host is not None and parts.netloc == host and len(host) <= 253
                    and re.fullmatch(hostname_pattern, host)
                    and not any(label.startswith("xn--") for label in host.split("."))
                    and host not in HOSTS and host != "mirrors.edge.kernel.org"
                    and parts.path in ("/ubuntu", "/ubuntu/")
                    and not parts.query and not parts.fragment):
                omitted += 1
                continue
            if host not in HOSTS or replacement(tokens[0]) != MIRROR:
                raise Refusal(Reason.MIRROR_LIST_ENTRY_NOT_ALLOWLISTED)
        except ValueError:
            raise Refusal(Reason.MIRROR_LIST_INVALID_URI) from None
        except Refusal as error:
            error.phase = Phase.MIRROR_LIST
            raise
        if len(tokens) == 2:
            line = f"{tokens[0]}\tpriority:{int(tokens[1][9:]) + 1}"
        result.append(line)
        count += 1
    if count + omitted == 0:
        raise Refusal(Reason.MIRROR_LIST_NO_ENTRIES)
    if count + omitted > 16:
        raise Refusal(Reason.MIRROR_LIST_TOO_MANY_ENTRIES)
    if count == 0:
        raise Refusal(Reason.MIRROR_LIST_NO_SUPPORTED_ENTRIES)
    encoded = ("\n".join(result) + "\n").encode("utf-8")
    if len(encoded) > MAX_MIRROR_LIST:
        raise Refusal(Reason.MIRROR_LIST_OUTPUT_TOO_LARGE)
    return encoded, omitted


def rewrite_mirror_list(data):
    return _rewrite_mirror_list_counted(data)[0]


def _apply(apt_root, read=read_source, inspect_dir=Path.lstat):
    # Private injection seam for owned-temp tests, never a CLI/config selector.
    source_dir = apt_root / "sources.list.d"
    for root, phase in ((apt_root, Phase.APT_ROOT), (source_dir, Phase.SOURCE_DIRECTORY)):
        with _refusal_context(Reason.FILESYSTEM_DIRECTORY_STAT, phase=phase):
            info = inspect_dir(root)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise Refusal(Reason.FILESYSTEM_UNSAFE_APT_DIRECTORY)
    with _refusal_context(Reason.FILESYSTEM_SOURCE_DIRECTORY_LIST, phase=Phase.SOURCE_DIRECTORY):
        paths = sorted(p for p in source_dir.iterdir() if p.suffix in (".list", ".sources"))
    legacy = apt_root / "sources.list"
    with _refusal_context(Reason.FILESYSTEM_LEGACY_SOURCE_PROBE):
        if legacy.exists() or legacy.is_symlink():
            paths.append(legacy)
    if not paths:
        raise Refusal(Reason.FILESYSTEM_NO_SOURCES)
    if len(paths) > MAX_FILES:
        raise Refusal(Reason.FILESYSTEM_TOO_MANY_SOURCES)
    with _refusal_context(Reason.FILESYSTEM_IO_ERROR, phase=Phase.SOURCE_READ):
        records = [(path, *read(path)) for path in paths]
    indirect = any(MIRROR_LIST.encode() in data for _, data, _ in records)
    plan = []
    omitted = 0
    for path, before, info in records:
        after = rewrite(before, path.suffix, indirect)
        if before != after:
            plan.append((path, before, after, info))
    if indirect:
        listing = apt_root / "apt-mirrors.txt"
        with _refusal_context(Reason.FILESYSTEM_IO_ERROR, phase=Phase.MIRROR_LIST_READ):
            before, info = read(listing)
        after, omitted = _rewrite_mirror_list_counted(before)
        plan.append((listing, before, after, info))
    if not plan:
        raise Refusal(Reason.PLAN_NO_CHANGES)
    # Validate the complete plan before the first change. Only root can modify
    # these parents; noncooperating root writers remain outside this CI helper.
    for path, before, after, old in plan:
        with _refusal_context(Reason.FILESYSTEM_IO_ERROR, phase=Phase.RECHECK):
            current, info = read(path)
            if current != before:
                raise Refusal(Reason.FILESYSTEM_SOURCE_CHANGED)
            if (info.st_dev, info.st_ino) != (old.st_dev, old.st_ino):
                raise Refusal(Reason.FILESYSTEM_SOURCE_IDENTITY_CHANGED)
        with _refusal_context(Reason.PUBLISH_STAGE_CREATE):
            fd, staged = tempfile.mkstemp(prefix=".arxcovo-mirror-", dir=path.parent)
        try:
            with _refusal_context(Reason.PUBLISH_STAGE_WRITE), os.fdopen(fd, "wb") as stream:
                stream.write(after)
                os.fchmod(stream.fileno(), stat.S_IMODE(old.st_mode))
                stream.flush()
                os.fsync(stream.fileno())
            with _refusal_context(Reason.PUBLISH_REPLACE):
                os.replace(staged, path)
        finally:
            with _refusal_context(Reason.PUBLISH_STAGE_CLEANUP):
                if os.path.exists(staged):
                    os.unlink(staged)
    return len(plan), omitted


def apply():
    # Intent guard only, not provenance proof. Never run this on an owner host.
    if not runner_context():
        raise Refusal(Reason.RUNNER_CONTEXT_MISMATCH)
    return _apply(Path("/etc/apt"))


def main():
    if len(sys.argv) != 1:
        print("ubuntu-mirror-arguments", file=sys.stderr)
        return 2
    try:
        count, omitted = apply()
    except (OSError, Refusal) as error:
        if isinstance(error, Refusal):
            reason = error.reason.value
            phase = reason.rpartition(".")[0] or "internal"
            if isinstance(error.phase, Phase):
                phase = error.phase.value
            cause = error.__cause__ if error.__cause__ is not None else error
        else:
            reason = Reason.FILESYSTEM_IO_ERROR.value
            phase = "internal"
            cause = error
        detail = SAFE_DETAILS.get(type(cause), "Error")
        print(f"ubuntu-mirror-refused phase={phase} reason={reason} detail={detail}", file=sys.stderr)
        return 1
    print(f"ubuntu-mirror-updated:{count}")
    print(f"ubuntu-mirror-omitted:{omitted}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
