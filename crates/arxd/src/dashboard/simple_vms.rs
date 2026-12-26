//! `GET /api/v1/simple-vms`: the VMs of a foreground `arxd` in simple mode,
//! which is another process. Each request asks it anew and nothing is kept, so an
//! answer is never older than the request. No failure there is one here.
use super::{ApiError, Dashboard, json_response};
use crate::local::vm_status::{self, Vm};
use axum::response::Response;
use serde::Serialize;
use std::sync::Arc;

/// At a time. A peer that hangs must leave room for the dashboard's other
/// requests, whose number is limited as well.
const LOOKUPS: usize = 4;

#[derive(Clone)]
pub(super) struct SimpleVms {
    address: Option<Arc<str>>,
    lookups: Arc<tokio::sync::Semaphore>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    /// None is configured.
    Disabled,
    /// No valid answer in time, or too many lookups already wait for one.
    Unavailable,
    Connected,
}

#[derive(Serialize)]
struct Reply {
    status: Status,
    vms: Vec<Vm>,
}

impl SimpleVms {
    pub(super) fn new(address: Option<&str>) -> Self {
        Self {
            address: address.map(Arc::from),
            lookups: Arc::new(tokio::sync::Semaphore::new(LOOKUPS)),
        }
    }

    async fn reply(&self) -> Reply {
        let without = |status| Reply {
            status,
            vms: Vec::new(),
        };
        let Some(address) = &self.address else {
            return without(Status::Disabled);
        };
        let Ok(_permit) = self.lookups.try_acquire() else {
            return without(Status::Unavailable);
        };
        vm_status::fetch(address).await.map_or_else(
            || without(Status::Unavailable),
            |vms| Reply {
                status: Status::Connected,
                vms,
            },
        )
    }
}

pub(super) async fn route(state: &Dashboard) -> Result<Response, ApiError> {
    json_response(state.simple_vms.reply().await)
}
