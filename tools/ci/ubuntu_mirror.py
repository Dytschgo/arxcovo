"""Prepare URI-only APT source edits for disposable GitHub Ubuntu runners."""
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


class Refusal(Exception):
    def __init__(self, reason="invalid_input"):
        self.reason = reason
        super().__init__(reason)


def replacement(uri, indirect=False):
    if uri == MIRROR_LIST:
        if not indirect:
            raise Refusal("uri.indirect_not_allowed")
        # Keep the indirect URI; the validated list gains the Kernel entry and
        # APT's mirror method falls back to the original Ubuntu entries.
        return MIRROR_LIST
    if uri.rstrip("/") == MIRROR:
        return MIRROR
    parts = urlsplit(uri)
    if parts.hostname not in HOSTS:
        if parts.hostname and parts.hostname.endswith(".ubuntu.com"):
            raise Refusal("uri.unrecognized_ubuntu_host")
        return None
    if (parts.scheme not in ("http", "https") or parts.netloc != parts.hostname
            or parts.path not in ("/ubuntu", "/ubuntu/") or parts.query or parts.fragment):
        raise Refusal("uri.not_allowlisted")
    return MIRROR


def trust(options):
    for key, value in re.findall(r"([a-z-]+)\s*=\s*([^\s\]]+)", options, re.I):
        if key.lower() in ("trusted", "allow-insecure", "allow-weak", "allow-downgrade-to-insecure"):
            if value.lower() not in ("no", "false", "0"):
                raise Refusal("trust.insecure_option")
        if key.lower() == "check-valid-until" and value.lower() not in ("yes", "true", "1"):
            raise Refusal("trust.valid_until_disabled")
    keys = re.findall(r"signed-by\s*=\s*([^\s\]]+)", options, re.I)
    if keys and keys != [KEYRING]:
        raise Refusal("trust.foreign_keyring")


def rewrite_list(text, indirect=False):
    lines = []
    for line in text.splitlines(keepends=True):
        if not line.strip() or line.lstrip().startswith("#"):
            lines.append(line)
            continue
        match = re.match(r"[ \t]*deb(?:-src)?[ \t]+(?:\[[^\]\r\n]*\][ \t]+)?(?P<uri>[^ \t\r\n]+)", line)
        if not match:
            raise Refusal("source.list_malformed")
        new = replacement(match["uri"], indirect)
        if new is not None:
            trust(line[:match.start("uri")])
            if len(line[match.end("uri"):].split("#", 1)[0].split()) < 2:
                raise Refusal("source.list_missing_components")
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
            raise Refusal("source.deb822_mixed_or_duplicate_uri")
        fields = {}
        for line in block.splitlines():
            if not line or line.startswith("#"):
                continue
            field = re.fullmatch(r"([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)", line)
            if not field or field[1].lower() in fields:
                raise Refusal("source.deb822_malformed_field")
            fields[field[1].lower()] = field[2]
        if not fields.get("types") or not fields.get("suites") or not fields.get("components"):
            raise Refusal("source.deb822_required_field_missing")
        if fields.get("signed-by", KEYRING) != KEYRING:
            raise Refusal("trust.foreign_deb822_keyring")
        for key in ("trusted", "allow-insecure", "allow-weak", "allow-downgrade-to-insecure"):
            if fields.get(key, "no").lower() != "no":
                raise Refusal("trust.insecure_deb822_option")
        if fields.get("check-valid-until", "yes").lower() != "yes":
            raise Refusal("trust.deb822_valid_until_disabled")
        match = matches[0]
        blocks[index] = block[:match.start("uris")] + " ".join(replacements) + block[match.end("uris"):]
    return "".join(blocks)


def rewrite(data, suffix, indirect=False):
    if len(data) > MAX_BYTES:
        raise Refusal("input.too_large")
    if b"\x00" in data:
        raise Refusal("input.nul_byte")
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        raise Refusal("input.invalid_utf8") from None
    try:
        if suffix == ".list":
            result = rewrite_list(text, indirect)
        elif suffix == ".sources":
            result = rewrite_sources(text, indirect)
        else:
            raise Refusal("input.unsupported_source_format")
    except ValueError:
        raise Refusal("input.invalid_value") from None
    encoded = result.encode("utf-8")
    if len(encoded) > MAX_BYTES:
        raise Refusal("output.too_large")
    return encoded


def read_source(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o022):
            raise Refusal("file.unsafe_metadata")
        if info.st_size > MAX_BYTES:
            raise Refusal("file.too_large")
        data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise Refusal("file.too_large")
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
        raise Refusal("mirror_list.too_large")
    if b"\x00" in data:
        raise Refusal("mirror_list.nul_byte")
    try:
        # Only ASCII line/token separators: Unicode splitlines/split would
        # silently remove control or non-ASCII prefixes before the raw fence.
        lines = data.decode("utf-8").split("\n")
        if lines[-1] == "":
            lines.pop()
    except UnicodeError:
        raise Refusal("mirror_list.invalid_utf8") from None
    result = [f"{MIRROR}/\tpriority:1"]
    count = 0
    omitted = 0
    hostname_pattern = r"(?:(?!xn--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+ubuntu\.com"
    raw_pattern = rf"https?://(?=.{{1,253}}/){hostname_pattern}/ubuntu/?"
    for line in lines:
        line = line.removesuffix("\r")
        if re.search(r"[\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]", line):
            raise Refusal("mirror_list.invalid_separator")
        if not line.strip() or line.lstrip().startswith("#"):
            result.append(line)
            continue
        tokens = re.split(r"[ \t]+", line.strip(" \t"))
        if (len(tokens) not in (1, 2)
                or (len(tokens) == 2 and not re.fullmatch(r"priority:[0-9]{1,6}", tokens[1]))):
            raise Refusal("mirror_list.invalid_entry_syntax")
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
                raise Refusal("mirror_list.entry_not_allowlisted")
        except ValueError:
            raise Refusal("mirror_list.invalid_uri") from None
        if len(tokens) == 2:
            line = f"{tokens[0]}\tpriority:{int(tokens[1][9:]) + 1}"
        result.append(line)
        count += 1
    if count + omitted == 0:
        raise Refusal("mirror_list.no_entries")
    if count + omitted > 16:
        raise Refusal("mirror_list.too_many_entries")
    if count == 0:
        raise Refusal("mirror_list.no_supported_entries")
    encoded = ("\n".join(result) + "\n").encode("utf-8")
    if len(encoded) > MAX_MIRROR_LIST:
        raise Refusal("mirror_list.output_too_large")
    return encoded, omitted


def rewrite_mirror_list(data):
    return _rewrite_mirror_list_counted(data)[0]


def _apply(apt_root, read=read_source, inspect_dir=Path.lstat):
    # Private injection seam for owned-temp tests, never a CLI/config selector.
    roots = (apt_root, apt_root / "sources.list.d")
    for root in roots:
        info = inspect_dir(root)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Refusal("filesystem.unsafe_apt_directory")
    paths = sorted(p for p in roots[1].iterdir() if p.suffix in (".list", ".sources"))
    legacy = roots[0] / "sources.list"
    if legacy.exists() or legacy.is_symlink():
        paths.append(legacy)
    if not paths:
        raise Refusal("filesystem.no_sources")
    if len(paths) > MAX_FILES:
        raise Refusal("filesystem.too_many_sources")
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
        before, info = read(listing)
        after, omitted = _rewrite_mirror_list_counted(before)
        plan.append((listing, before, after, info))
    if not plan:
        raise Refusal("plan.no_changes")
    # Validate the complete plan before the first change. Only root can modify
    # these parents; noncooperating root writers remain outside this CI helper.
    for path, before, after, old in plan:
        current, info = read(path)
        if current != before or (info.st_dev, info.st_ino) != (old.st_dev, old.st_ino):
            raise Refusal("filesystem.source_changed")
        try:
            fd, staged = tempfile.mkstemp(prefix=".arxcovo-mirror-", dir=path.parent)
        except OSError as error:
            raise Refusal("publish.stage_create") from error
        try:
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(after)
                    os.fchmod(stream.fileno(), stat.S_IMODE(old.st_mode))
                    stream.flush()
                    os.fsync(stream.fileno())
            except OSError as error:
                raise Refusal("publish.stage_write") from error
            try:
                os.replace(staged, path)
            except OSError as error:
                raise Refusal("publish.replace") from error
        finally:
            if os.path.exists(staged):
                os.unlink(staged)
    return len(plan), omitted


def apply():
    # Intent guard only, not provenance proof. Never run this on an owner host.
    if not runner_context():
        raise Refusal("runner.context_mismatch")
    return _apply(Path("/etc/apt"))


def main():
    if len(sys.argv) != 1:
        print("ubuntu-mirror-arguments", file=sys.stderr)
        return 2
    try:
        count, omitted = apply()
    except (OSError, Refusal) as error:
        reason = error.reason if isinstance(error, Refusal) else "filesystem.io_error"
        detail = (type(error.__cause__).__name__
                  if isinstance(error, Refusal) and error.__cause__ else type(error).__name__)
        if len(reason) > 64 or not re.fullmatch(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*", reason):
            reason = "invalid_input"
        if len(detail) > 40 or not re.fullmatch(r"(?:Refusal|[A-Za-z]+Error)", detail):
            detail = "Error"
        print(f"ubuntu-mirror-refused reason={reason} detail={detail}", file=sys.stderr)
        return 1
    print(f"ubuntu-mirror-updated:{count}")
    print(f"ubuntu-mirror-omitted:{omitted}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
