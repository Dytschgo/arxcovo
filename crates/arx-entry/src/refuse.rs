//! Why an entry refused.
//!
//! On the Linux entry every refusal has the same single effect,
//! `exit_group(3)` followed by `ud2`. The reason exists for the offline vector
//! tests, so each vector refuses for the reason it was written to exercise.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refuse {
    // argv classification
    /// A reserved `service run`, `service stop-cleanup` or `b1-actor` vector
    /// that is not the exact Role 1, 2 or 4 vector.
    ReservedNearMiss,
    /// A TEST word mixed with a Role 1, 2 or 4 word.
    TestMixed,
    /// `arxcovo-b1` started with anything but the exact Role 3 vector.
    B1Vector,
    /// Role 3 or Role 4 with any environment entry.
    EnvironmentNotEmpty,

    // environment allowlist (Roles 1 and 2)
    TooManyEntries,
    EmptyEntry,
    MalformedEntry,
    /// Decision A1: `MAINPID` or `MAINPIDFDID` is present.
    MainPid,
    /// A key outside the role's closed allowlist, forbidden keys included.
    KeyNotAllowed,
    DuplicateKey,
    MissingKey,
    /// Only one key of `MEMORY_PRESSURE_*` or `EXIT_CODE`/`EXIT_STATUS`.
    PairIncomplete,

    // per-key canonical values
    InvocationId,
    NotifySocketValue,
    UserValue,
    RuntimeDirectoryValue,
    ExecPidValue,
    /// `PATH` is not the selected profile's value.
    PathValue,
    /// `LANG` is not the selected profile's value.
    LangValue,
    JournalStreamValue,
    MemoryPressureWatchValue,
    MemoryPressureWriteValue,
    ServiceResultValue,
    ExitCodeValue,
    ExitStatusValue,

    // kernel grounding
    Clock,
    Timeout,
    NotRoot,
    Pid,
    FdInventory,
    NotifySocketFile,
    RuntimeDirectoryFile,
    Cgroup,
    CgroupLeaf,
    JournalStream,
    MemoryPressureFile,
    MemoryPressurePresence,

    // private bus transport
    BusSocket,
    BusConnect,
    BusPeer,
    BusPeerPidfd,
    BusAuth,
    BusIo,
    BusEof,
    BusAncillary,
    BusMessage,
    BusErrorReply,
    BusReplySerial,
    BusSignature,
    BusSkipLimit,
    BusOverflow,
    VariantType,
    PropertyShape,

    // D-Bus grounding
    UnitByPidfd,
    InvocationMismatch,
    /// Manager `Version` names no row of the two-profile `systemd` table.
    ManagerVersion,
    /// Manager `Environment` is not exactly the selected profile's.
    ManagerEnvironment,
    UnitEnvironment,
    DbusUser,
    DbusRuntimeDirectory,
    NotifyAccess,
    FdStore,
    ControlGroup,
    MemoryPressureConfig,
    MainPidMismatch,
    ControlPidMismatch,
    SubState,
    ExecMainRecord,
    RestartMode,
    ExecStopPost,
    ResultMismatch,
    Freshness,
    ExitRecord,
    NoMainRecord,
}
