#!/usr/bin/env python3
"""Render /run/arxcovo/writer-manager.v1.json offline from reviewed inputs.

Use --stage-pins linux-test-host.json (the complete v4 HostRecord, after
installer fields are filled), --candidate linux-test-candidate.json, and
--objects FILE. Use absolute local filenames. S6-05 describes measurements
but has no JSON wire type. This renderer defines its strict descriptor as
{version: 1, workspace: {path, directory}, vm: {claim, anchor, runtime},
probe: {claim, anchor, runtime}}. Each directory uses stage/profile.rs
Directory {mount, device_major, device_minor, inode}. Each claim repeats
the measured ClaimScope in stage hex notation. Each anchor is a child name.
Each runtime is null or {name, directory, incarnation}, with Hex<16>
incarnation. Use measurements from the same boot as the stage.

custody/helper/responder.rs Manifest and EnrolledScope mapping:
* version = 1. owner = [identities.owner_uid, identities.owner_gid], also
  checked against candidate owner and client. workspace = candidate.test_root.
  workspace_pin = storage_profile.workspace as [mount,[major,minor],inode].
  Both workspace fields must match objects.workspace.
* scopes in order = storage_profile.scope (vm), custody.designated_probe.scope
  (probe). Each must equal objects.<role>.claim in full. manager.rs ScopeRecord
  copies gid, baseline_objects and baseline_bytes. id and anchor are decoded
  to 16-element byte arrays. unit = arxcovo-linux-test-writer-<id hex>.service.
* EnrolledScope.anchor = objects.<role>.anchor. worker.rs RuntimePin is null
  or copies runtime.name, maps runtime.directory to identity as above and
  decodes runtime.incarnation to 16 bytes. VM anchor and optional runtime
  names must match storage_profile.roles, as required by provision.rs.

Output is compact sorted UTF-8 JSON without a newline. --print-sha256 alone
prints only its digest. File output stages bytes privately (0600 on POSIX)
in a trusted directory. It does not authenticate a release or install files.
The owner must separately install root:root 0400, single link, in protected
/run/arxcovo after each boot. Only the live helpers can check held descriptors.
"""

import argparse
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import sys

LIMIT = 16 * 1024


class Refusal(Exception):
    """Only fixed diagnostics may leave the renderer."""


def require(ok, message):
    if not ok:
        raise Refusal(message)


def uint(bits, minimum=0):
    return lambda n: type(n) is int and minimum <= n < 1 << bits


def hex_pin(size):
    return lambda s: (isinstance(s, str) and len(s) == 2 * size
                      and re.fullmatch("[0-9a-f]+", s) and int(s, 16) != 0)


def component(s):
    return (isinstance(s, str) and 0 < len(s.encode()) <= 255
            and s not in (".", "..") and not re.search(r"[/\\\x00]", s))


def absolute(s):
    return (isinstance(s, str) and s.startswith("/") and len(s.encode()) <= 4096
            and all(component(part) for part in s[1:].split("/")))


def validate(value, schema):
    """Exact object keys, including nested records. Never coerce booleans to ints."""
    if isinstance(schema, dict):
        require(isinstance(value, dict) and value.keys() == schema.keys(), "invalid object fields")
        for key, rule in schema.items():
            validate(value[key], rule)
    elif isinstance(schema, list):
        require(isinstance(value, list), "expected list")
        for item in value:
            validate(item, schema[0])
    elif callable(schema):
        require(schema(value), "invalid field value")
    else:
        require(type(value) is type(schema) and value == schema, "unexpected constant")


U32, U64, POSITIVE = uint(32), uint(64), uint(64, 1)
ID, SHA = hex_pin(16), hex_pin(32)
DIRECTORY = dict(mount=POSITIVE, device_major=U32, device_minor=U32, inode=POSITIVE)
PINNED = dict(path=absolute, directory=DIRECTORY)
CLAIM = dict(id=ID, gid=uint(32, 1), anchor=ID, baseline_objects=U64, baseline_bytes=U64)
PROFILE = dict(
    binding=SHA, journal=SHA, issuer=ID, workspace=DIRECTORY, outer=DIRECTORY,
    outer_fsid=ID, metadata_profile=POSITIVE, ext4_uuid=ID, workspace_incarnation=ID,
    scope=CLAIM, obligated_bytes=U64, metadata_floor=POSITIVE,
    roles=dict(outer=absolute, anchor=component, runtime=lambda s: s is None or component(s)),
)
BACKING = dict(leaf=component, inode=POSITIVE, generation=hex_pin(4), incarnation=ID)


def mount_path(s):
    return s == "/" or absolute(s)


def flags(s):
    return isinstance(s, str) and re.fullmatch("[!-~]{1,256}", s)


CUSTODY = dict(
    authority_revision=ID, hard_bound=dict(revision=ID, filesystem="ext4", bytes=POSITIVE),
    filesystem_scope=dict(filesystem_bytes=POSITIVE, workspace_inode_floor=POSITIVE),
    outer=dict(tree=uint(64, 256), uuid=ID, incarnation=ID, mount_root=mount_path,
               mountpoint=mount_path, mount_flags=flags, super_flags=flags, pending_metadata=U64),
    golden_dir=PINNED, state_dir=PINNED, quota_view=PINNED,
    backing=dict(workspace=BACKING, golden=BACKING),
    loop_device=dict(path=absolute, rdev_major=7, rdev_minor=U32),
    designated_probe=dict(scope=CLAIM, claim_bytes=U64, charge_bytes=U64, over_budget_bytes=U64),
    metadata_margin_bytes=uint(64, 64 << 20), trim=dict(mount_unit=component, unit_sha256=SHA),
)


def string(s):
    return isinstance(s, str)


def agent(s):
    return (string(s) and len(s) <= 128 and re.fullmatch(r"[\w.@-]*\.(service|scope)", s, re.ASCII)
            and not (s.startswith("session-") and s.endswith(".scope")))


PUBLISHER = dict(
    binary=SHA, service=SHA, socket=SHA, kernel=SHA, initramfs=SHA, resolver=SHA,
    agents=[agent], cpus=lambda s: string(s) and 0 < len(s.encode()) <= 256,
    tasks=POSITIVE, inodes=POSITIVE, external_overhead=U64, management=string, lan=string, lan6=string,
)
GUEST = dict(
    publisher=PUBLISHER, asset_anchor=PINNED,
    leaves=dict(qemu=component, seabios=component, ovmf_code=component, bootstrap=component),
    launcher_argv=[lambda s: string(s) and re.fullmatch("[ -~]{1,256}", s)],
    network_namespace=dict(path=lambda s: absolute(s) and s.startswith("/run/netns/")
                           and component(s[11:]), inode=POSITIVE, device_major=U32, device_minor=U32),
)
ASSET = dict(length=POSITIVE, sha256=SHA, verity_sha256=SHA)
HOST = dict(
    version=4, deployment=ID, host=ID, enrollment_generation=POSITIVE,
    distribution=dict(length=POSITIVE, sha256=SHA),
    identities=dict(owner_uid=uint(32, 1), owner_gid=uint(32, 1), service_unit="arxd.service",
                    actor_leaf="actor/process", roles=[string]),
    assets=dict(qemu=ASSET, seabios=ASSET, ovmf_code=ASSET, bootstrap=ASSET, b1_attestor=ASSET,
                qualifier_closure=SHA, guest_closure=SHA, launch_closure=SHA, publisher=PUBLISHER,
                p0_manager=dict(sha256=SHA, capability_bounding_set=0x80005),
                writer_manager=dict(sha256=SHA, capability_bounding_set=0x80004)),
    golden=dict(recipe=SHA, template=ID, generation=ID, media_generation=POSITIVE,
                disk_length=POSITIVE, vars_length=POSITIVE, disk_sha256=SHA, vars_sha256=SHA),
    storage=dict(quota_bytes=POSITIVE, quota_objects=POSITIVE, probe_bytes=POSITIVE,
                 probe_objects=POSITIVE),
    storage_profile=PROFILE, custody=CUSTODY, guest=GUEST,
    workload=dict(vcpus=uint(32, 1), guest_ram_mib=U64, overhead_ram_mib=POSITIVE,
                  image_bytes=POSITIVE, metadata_bytes=U64, staging_bytes=U64),
    policy=dict(workload=SHA, network=SHA, hierarchy=SHA),
    # ADR 0100 X05 addendum: the paused qualifier's staged budget (stage/guest.rs Qualifier).
    qualifier=dict(charge_bytes=POSITIVE, limits=dict(pids=POSITIVE, memory=POSITIVE, swap=0)),
)


def enrollment_path(s):
    return absolute(s) and len(s.encode()) < 4096 and not re.search(r"[\x00-\x1f\x7f-\x9f]", s)


CANDIDATE = dict(
    enabled=True, owner_uid=U32, owner_primary_gid=U32, client_uid=U32, client_primary_gid=U32,
    principal=lambda s: string(s) and s != "arxd" and re.fullmatch(r"[\w-]{1,64}", s, re.ASCII),
    test_root=enrollment_path, golden_path=enrollment_path, allow_publishing=False,
)
ROLE = dict(claim=CLAIM, anchor=component, runtime=lambda v: v is None or isinstance(v, dict))
OBJECTS = dict(version=1, workspace=PINNED, vm=ROLE, probe=ROLE)
RUNTIME = dict(name=component, directory=DIRECTORY, incarnation=ID)


def identity(directory):
    return [directory["mount"], [directory["device_major"], directory["device_minor"]],
            directory["inode"]]


def launch_closure(assets):
    # service/launch/closure.rs, using the two image pins available in HostRecord.
    digest = hashlib.sha256(b"arxcovo/launch-closure/v3\0")
    for token, image, argv in (
        (3, "b1_attestor", (b"arxcovo-b1", b"--unit-abi=d2-2")),
        (4, "writer_manager", (b"arxd", b"b1-actor", b"--unit-abi=d2-2")),
    ):
        digest.update(bytes([token]) + bytes.fromhex(assets[image]["sha256"]) + bytes([len(argv)]))
        for arg in argv:
            digest.update(len(arg).to_bytes(2, "big") + arg)
        digest.update(b"\0")
    return digest.hexdigest()


def check_host(host, workspace):
    ids, assets, guest = host["identities"], host["assets"], host["guest"]
    require(sorted(ids["roles"]) == ["guest", "observer", "qualifier", "storage", "watchdog"],
            "wrong service roles")
    require(assets["p0_manager"]["sha256"] == assets["writer_manager"]["sha256"]
            and assets["launch_closure"] == launch_closure(assets),
            "manager image mismatch")
    require(assets["qualifier_closure"] == assets["qemu"]["sha256"],
            "qualifier_closure mismatch")
    pub = assets["publisher"]
    require(pub == guest["publisher"] and len(pub["agents"]) <= 32
            and len(guest["launcher_argv"]) <= 16, "invalid guest pins")
    for ip in (ipaddress.IPv4Address(pub["management"]), ipaddress.IPv4Address(pub["lan"])):
        require(not (ip.is_unspecified or ip.is_loopback or ip.is_multicast
                     or int(ip) == 0xffffffff or ip.packed[:3] == b"\x0a\x00\x02"),
                "invalid publisher address")
    ip6 = ipaddress.IPv6Address(pub["lan6"])
    require(pub["lan"] != pub["management"] and "%" not in pub["lan6"]
            and not (ip6.is_unspecified or ip6.is_loopback or ip6.is_multicast or ip6.ipv4_mapped),
            "invalid publisher address")

    profile, custody, golden = host["storage_profile"], host["custody"], host["golden"]
    bound = custody["hard_bound"]["bytes"]
    require(max(golden["disk_length"], golden["vars_length"],
                custody["filesystem_scope"]["filesystem_bytes"]) <= bound
            and golden["disk_sha256"] != golden["vars_sha256"], "invalid storage bound or media")
    outer = profile["roles"]["outer"]
    # owner_authority/contract.rs Assignment also needs distinct mounts and devices.
    outer_mount, outer_device, _ = identity(profile["outer"])
    mount, device, inode = identity(profile["workspace"])
    require(outer_mount != mount and outer_device != device and profile["obligated_bytes"] <= 1 << 52
            and outer != workspace
            and PurePosixPath(outer).is_relative_to(custody["outer"]["mountpoint"]),
            "invalid outer pins")
    backing = custody["backing"]
    require(all(backing["workspace"][key] != backing["golden"][key]
                for key in ("leaf", "inode", "incarnation")), "duplicate backing")
    view = identity(custody["quota_view"]["directory"])
    media = identity(custody["golden_dir"]["directory"])
    loop = custody["loop_device"]
    require(view[0] != mount and view[1:] == [device, inode]
            and media[0] != mount and media[1] != device
            and device == [7, loop["rdev_minor"]] and loop["path"] == f"/dev/loop{device[1]}",
            "incoherent workspace device or view")
    storage, workload = host["storage"], host["workload"]
    quota, count = storage["quota_bytes"], storage["quota_objects"]
    require(workload["vcpus"] <= 64 and 256 <= workload["guest_ram_mib"] <= 1 << 20
            and workload["overhead_ram_mib"] <= 1 << 16
            and sum(workload[k] for k in ("image_bytes", "metadata_bytes", "staging_bytes")) < quota,
            "invalid workload")
    vm, probe = profile["scope"], custody["designated_probe"]
    other = probe["scope"]
    charge, free = probe["charge_bytes"], quota - other["baseline_bytes"]
    require(storage["probe_objects"] < count and storage["probe_bytes"] < quota <= 96 << 30
            and 0 < vm["baseline_objects"] < count and vm["baseline_bytes"] + charge <= quota
            and 0 < other["baseline_objects"] < count and charge == storage["probe_bytes"]
            and 4096 <= charge <= 1 << 20 and charge % 4096 == 0
            and charge <= probe["claim_bytes"] <= free < probe["over_budget_bytes"] <= 96 << 30,
            "incoherent scope quotas")
    require(other["gid"] != 0xffffffff and ids["owner_gid"] not in (vm["gid"], other["gid"])
            and all(vm[k] != other[k] for k in ("id", "gid", "anchor")), "invalid scope set")
    qualifier = host["qualifier"]
    limits = qualifier["limits"]
    require(qualifier["charge_bytes"] == limits["memory"] + limits["swap"] < 1 << 63,
            "incoherent qualifier budget")


def enrolled(claim, measured, workspace):
    require(measured["claim"] == claim, "scope measurement mismatch")
    runtime = measured["runtime"]
    if runtime is not None:
        validate(runtime, RUNTIME)
        pin = identity(runtime["directory"])
        require(pin[:2] == workspace[:2] and pin[2] != workspace[2],
                "invalid runtime pin")
        runtime = dict(name=runtime["name"], identity=pin,
                       incarnation=list(bytes.fromhex(runtime["incarnation"])))
    record = dict(claim, id=list(bytes.fromhex(claim["id"])),
                  anchor=list(bytes.fromhex(claim["anchor"])))
    return dict(claim=record, unit=f"arxcovo-linux-test-writer-{claim['id']}.service",
                anchor=measured["anchor"], runtime=runtime)


def render(host, candidate, objects):
    # Only these two fields have usable serde defaults in an enabled stage.
    if isinstance(candidate, dict):
        candidate = {"allow_publishing": False, **candidate}
    if isinstance(host, dict) and isinstance(host.get("storage_profile"), dict):
        profile = host["storage_profile"]
        if isinstance(profile.get("roles"), dict):
            profile = dict(profile, roles={"runtime": None, **profile["roles"]})
            host = dict(host, storage_profile=profile)
    validate(host, HOST)
    validate(candidate, CANDIDATE)
    validate(objects, OBJECTS)
    workspace = candidate["test_root"]
    check_host(host, workspace)
    ids, profile = host["identities"], host["storage_profile"]
    owner = [ids["owner_uid"], ids["owner_gid"]]
    require(owner == [candidate["owner_uid"], candidate["owner_primary_gid"]]
            == [candidate["client_uid"], candidate["client_primary_gid"]], "owner mismatch")
    require(objects["workspace"] == dict(path=workspace, directory=profile["workspace"]),
            "workspace measurement mismatch")
    pin = identity(profile["workspace"])
    vm = enrolled(profile["scope"], objects["vm"], pin)
    probe = enrolled(host["custody"]["designated_probe"]["scope"], objects["probe"], pin)
    roles = profile["roles"]
    require(vm["anchor"] == roles["anchor"]
            and (vm["runtime"] and vm["runtime"]["name"]) == roles["runtime"],
            "VM role mismatch")
    anchors = {vm["anchor"], probe["anchor"]}
    incarnations = {profile["scope"]["anchor"], objects["probe"]["claim"]["anchor"],
                    profile["workspace_incarnation"]}
    require(len(anchors) == 2 and len(incarnations) == 3, "conflicting anchors")
    for role in (objects["vm"], objects["probe"]):
        runtime = role["runtime"]
        if runtime:
            require(runtime["name"] not in anchors and runtime["incarnation"] not in incarnations,
                    "runtime aliases a protected directory")
    if vm["runtime"] and probe["runtime"] and vm["runtime"] != probe["runtime"]:
        require(all(vm["runtime"][k] != probe["runtime"][k] for k in vm["runtime"]),
                "conflicting runtime measurements")
    manifest = dict(version=1, owner=owner, workspace=workspace, workspace_pin=pin, scopes=[vm, probe])
    data = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    require(len(data) <= LIMIT, "manifest too large")
    return data


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def unsigned(token):
    require(token.isdecimal() and len(token) <= 20, "expected unsigned integer")
    return int(token)


def plain(info):
    require(not stat.S_ISLNK(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
            "link or reparse point refused")


@contextmanager
def parent(path):
    require(path.is_absolute() and ".." not in path.parts and path.name, "unsafe local path")
    if os.name == "nt":
        reserved = getattr(os.path, "isreserved", lambda part: Path(part).is_reserved())
        require(re.fullmatch("[a-zA-Z]:", path.drive)
                and all(not p.endswith((" ", ".")) and ":" not in p and not reserved(p)
                        for p in path.parts[1:]), "unsafe Windows path")
        for directory in reversed(path.parents):
            plain(directory.lstat())
        yield None, path
        return
    # Hold the parent throughout the operation. Never follow an intermediate link.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd, path.name
    finally:
        os.close(fd)


def regular(name, directory):
    info = os.lstat(name, dir_fd=directory)
    plain(info)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "expected single regular file")
    return info


def load(path):
    with parent(path) as (directory, name):
        info = regular(name, directory)
        require(0 < info.st_size <= LIMIT, "invalid input size")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if os.name == "posix":
            flags |= os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as stream:
            require(os.path.samestat(info, os.fstat(stream.fileno())), "input changed")
            data = stream.read(LIMIT + 1)
        require(len(data) == info.st_size, "input changed")
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_int=unsigned,
                          parse_float=unsigned, parse_constant=unsigned)


def write(path, data, inputs):
    with parent(path) as (directory, name):
        def check_target():
            try:
                info = regular(name, directory)
            except FileNotFoundError:
                return
            require(not any(os.path.samestat(info, p.lstat()) for p in inputs),
                    "cannot overwrite an input")

        check_target()
        leaf = ".writer-" + secrets.token_hex(16)
        temp = leaf if directory is not None else path.with_name(leaf)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(temp, flags, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                if os.name == "posix":
                    os.fchmod(fd, 0o600)
                stream.write(data)
            check_target()
            os.replace(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            os.unlink(temp, dir_fd=directory)
            raise


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid arguments (see --help)\n")


def main(argv=None):
    parser = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                    allow_abbrev=False)
    parser.add_argument("--stage-pins", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--objects", type=Path, required=True)
    parser.add_argument("--output", help="absolute staging path or - for stdout (default)")
    parser.add_argument("--print-sha256", action="store_true", help="print digest on stdout")
    args = parser.parse_args(argv)
    if args.output == "-" and args.print_sha256:
        parser.error("conflicting stdout formats")
    inputs = (args.stage_pins, args.candidate, args.objects)
    try:
        data = render(*(load(path) for path in inputs))
        if args.output not in (None, "-"):
            write(Path(args.output), data, inputs)
        if args.print_sha256:
            print(hashlib.sha256(data).hexdigest())
        elif args.output in (None, "-"):
            sys.stdout.buffer.write(data)
    except Refusal as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print("invalid JSON or file operation refused", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
