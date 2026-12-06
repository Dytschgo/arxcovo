//! Dormant activity contract for authenticated, standalone Linux owner execution.

use super::{
    Activity, IdentityMode, Metadata, ObservationPoint, ObservedKind, Outcome, Reason, Rights,
    StopReason, Tool, TreeBoundary,
};
use crate::config::AuthenticatedAgent;
use anyhow::{Result, ensure};

// The original Windows constraints still apply to both current-user modes.
// IS comparisons below also reject missing fields where positive proof is required.
// SQLite's GLOB and numeric cast can stop at an embedded NUL. Check for it
// separately so the Unix UID grammar applies to the entire stored text.
pub(super) const IDENTITY_MODE_DDL: &str = "ALTER TABLE activity ADD COLUMN identity_mode TEXT
    CHECK(identity_mode IS NULL OR (typeof(identity_mode)='text' AND identity_mode IN
        ('dedicated_account','development_current_user','current_user','installed_linux_owner')))
    CHECK(identity_mode NOT IN ('development_current_user','current_user') OR
        (observed_kind IS NULL AND observed_id IS NULL AND observed_gid IS NULL AND rights IS NULL
        AND (elevation IS NULL OR elevation=0) AND (integrity_rid IS NULL OR integrity_rid=8192)
        AND (observation_point IS NULL OR observation_point='pre_exec')
        AND (tree_boundary IS NULL OR tree_boundary='windows_job')))
    CHECK(identity_mode IS NOT 'installed_linux_owner' OR (
        actor_kind='agent' AND tool IN ('run_command','discover_tools')
        AND class=CASE WHEN outcome='rejected' THEN 'read' ELSE 'action' END
        AND started_at_ms IS NOT NULL AND (outcome='started')=(finished_at_ms IS NULL)
        AND program IS NULL AND argc IS NULL AND integrity_rid IS NULL AND elevation IS NULL
        AND (rights IS NULL OR rights IS 'standard')
        AND (observed_id IS NULL OR (instr(observed_id,char(0))=0
             AND CAST(observed_id AS INTEGER) BETWEEN 1000 AND 4294967294))
        AND (observed_gid IS NULL OR observed_gid BETWEEN 1 AND 4294967294)
        AND ((observed_kind IS NULL AND observation_point IS NULL AND identity_matches_pin IS NULL
              AND observed_id IS NULL AND observed_gid IS NULL)
             OR (observed_kind IS 'unix_uid' AND observation_point IS 'pre_exec'
                 AND ((identity_matches_pin IS 1 AND observed_id IS NOT NULL AND observed_gid IS NOT NULL)
                      OR (identity_matches_pin IS 0 AND observed_id IS NULL AND observed_gid IS NULL))))
        AND (outcome IN ('succeeded','failed') OR (rights IS NULL AND observed_kind IS NULL
             AND stop_reason IS NULL AND exit_code IS NULL AND tree_boundary IS NULL AND cleanup_confirmed IS NULL))
        AND (outcome NOT IN ('started','interrupted','succeeded') OR reason IS NULL)
        AND (outcome NOT IN ('refused','rejected') OR reason IS NOT NULL)
        AND (outcome NOT IN ('succeeded','failed') OR reason IS NOT NULL OR (
             rights IS 'standard' AND identity_matches_pin IS 1
             AND tree_boundary IS 'linux_cgroup' AND cleanup_confirmed IS 1
             AND ((outcome='succeeded' AND stop_reason IS 'exited' AND exit_code IS 0)
                  OR (outcome='failed' AND ((stop_reason IS 'exited' AND exit_code IS NOT NULL AND exit_code<>0)
                       OR (coalesce(stop_reason,'') IN ('timeout','cancelled','output_limit','shutdown')
                           AND exit_code IS NULL))))))
    ));";

/// The UID and primary GID from the installed owner's verified credential.
/// The pin is held in memory for this activity and is never stored as evidence.
#[derive(Clone, Copy)]
pub(crate) struct LinuxOwnerPin {
    uid: u32,
    gid: u32,
}

impl LinuxOwnerPin {
    pub(crate) fn new(uid: u32, gid: u32) -> Result<Self> {
        ensure!(valid_uid(uid) && valid_gid(gid), "invalid Linux owner pin");
        Ok(Self { uid, gid })
    }
}

fn valid_uid(uid: u32) -> bool {
    (1000..u32::MAX).contains(&uid)
}

fn valid_gid(gid: u32) -> bool {
    (1..u32::MAX).contains(&gid)
}

/// Bounded observations from the mechanism's terminal assessment. Only a
/// trusted pre-exec observation may populate `pre_exec`; no captures enter here.
#[derive(Default)]
pub(crate) struct LinuxOwnerEvidence {
    pub(crate) pre_exec: Option<(u32, u32)>,
    pub(crate) standard_rights: bool,
    pub(crate) stop: Option<StopReason>,
    pub(crate) exit_code: Option<i32>,
    pub(crate) boundary: Option<TreeBoundary>,
    pub(crate) cleanup_confirmed: Option<bool>,
}

pub(crate) struct StartedLinuxOwnerActivity<'a> {
    activity: &'a Activity,
    id: i64,
    tool: Tool,
    pin: Option<LinuxOwnerPin>,
}

impl Activity {
    /// A missing owner credential permits an authenticated refusal, with no
    /// child evidence. Peer authentication and profile eligibility are checked
    /// by the installed route before calling this API.
    pub(crate) fn start_linux_owner(
        &self,
        agent: &AuthenticatedAgent,
        tool: Tool,
        pin: Option<LinuxOwnerPin>,
    ) -> Result<StartedLinuxOwnerActivity<'_>> {
        ensure!(execution_tool(tool), "invalid Linux owner tool");
        let id = self.start_typed(
            agent.principal(),
            tool,
            false,
            Some(IdentityMode::InstalledLinuxOwner),
        )?;
        Ok(StartedLinuxOwnerActivity {
            activity: self,
            id,
            tool,
            pin,
        })
    }
}

impl StartedLinuxOwnerActivity<'_> {
    /// Returns the activity ID only after the terminal transaction commits.
    pub(crate) fn finish(
        self,
        outcome: Outcome,
        reason: Option<Reason>,
        evidence: Option<LinuxOwnerEvidence>,
    ) -> Result<i64> {
        ensure!(
            matches!(
                outcome,
                Outcome::Succeeded | Outcome::Failed | Outcome::Refused | Outcome::Rejected
            ),
            "invalid Linux owner completion"
        );
        let mut metadata = Metadata {
            identity_mode: Some(IdentityMode::InstalledLinuxOwner),
            reason,
            ..Metadata::default()
        };
        if let Some(evidence) = evidence {
            let pin = self
                .pin
                .ok_or_else(|| anyhow::anyhow!("missing Linux owner pin"))?;
            metadata.rights = evidence.standard_rights.then_some(Rights::Standard);
            metadata.stop_reason = evidence.stop;
            metadata.exit_code = evidence.exit_code;
            metadata.tree_boundary = evidence.boundary;
            metadata.cleanup_confirmed = evidence.cleanup_confirmed;
            if let Some((uid, gid)) = evidence.pre_exec {
                let matches = (uid, gid) == (pin.uid, pin.gid);
                metadata.observed_kind = Some(ObservedKind::UnixUid);
                metadata.observation_point = Some(ObservationPoint::PreExec);
                metadata.identity_matches_pin = Some(matches);
                metadata.observed_id = matches.then(|| uid.to_string());
                metadata.observed_gid = matches.then_some(gid);
            }
        }
        validate(self.tool, outcome, &metadata)?;
        self.activity.finish_matching(
            self.id,
            outcome,
            &metadata,
            "outcome='started' AND identity_mode='installed_linux_owner' AND actor_kind='agent'",
        )?;
        Ok(self.id)
    }
}

fn execution_tool(tool: Tool) -> bool {
    matches!(tool, Tool::RunCommand | Tool::DiscoverTools)
}

/// Validate the bounded read projection as well as the typed writer. This is
/// also applied when a database has bypassed its SQL constraints.
pub(super) fn validate(tool: Tool, outcome: Outcome, m: &Metadata) -> Result<()> {
    ensure!(
        execution_tool(tool)
            && m.program.is_none()
            && m.argc.is_none()
            && m.integrity_rid.is_none()
            && m.elevation.is_none()
            && m.rights != Some(Rights::Admin),
        "invalid Linux owner activity metadata"
    );
    let valid_identity = match (
        m.observed_kind,
        m.observation_point,
        m.identity_matches_pin,
        m.observed_id.as_deref(),
        m.observed_gid,
    ) {
        (None, None, None, None, None)
        | (Some(ObservedKind::UnixUid), Some(ObservationPoint::PreExec), Some(false), None, None) => {
            true
        }
        (
            Some(ObservedKind::UnixUid),
            Some(ObservationPoint::PreExec),
            Some(true),
            Some(id),
            Some(gid),
        ) => id.parse().is_ok_and(valid_uid) && valid_gid(gid),
        _ => false,
    };
    ensure!(valid_identity, "invalid Linux owner identity observation");

    let has_evidence = m.observed_kind.is_some()
        || m.rights.is_some()
        || m.stop_reason.is_some()
        || m.exit_code.is_some()
        || m.tree_boundary.is_some()
        || m.cleanup_confirmed.is_some();
    let verified = m.rights == Some(Rights::Standard)
        && m.identity_matches_pin == Some(true)
        && m.tree_boundary == Some(TreeBoundary::LinuxCgroup)
        && m.cleanup_confirmed == Some(true);
    let valid = match outcome {
        Outcome::Started | Outcome::Interrupted => !has_evidence && m.reason.is_none(),
        Outcome::Refused | Outcome::Rejected => !has_evidence && m.reason.is_some(),
        Outcome::Succeeded => {
            m.reason.is_none()
                && verified
                && m.stop_reason == Some(StopReason::Exited)
                && m.exit_code == Some(0)
        }
        Outcome::Failed => {
            m.reason.is_some()
                || (verified
                    && match m.stop_reason {
                        Some(StopReason::Exited) => m.exit_code.is_some_and(|code| code != 0),
                        Some(
                            StopReason::Timeout
                            | StopReason::Cancelled
                            | StopReason::OutputLimit
                            | StopReason::Shutdown,
                        ) => m.exit_code.is_none(),
                        Some(StopReason::Failed) | None => false,
                    })
        }
    };
    ensure!(valid, "invalid Linux owner activity outcome");
    Ok(())
}

#[cfg(test)]
mod tests;
