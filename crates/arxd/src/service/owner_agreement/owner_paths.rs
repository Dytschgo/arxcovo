//! Candidate side of the paired proof only. One boot ledger across all config
//! calls. The harness must independently enroll the synthetic login, manager,
//! backing, live qualification and externally enforced per-call deadlines.
#![forbid(unsafe_code)]

use super::{
    native_transport::{Monotonic, NativeKernel, Pidfd},
    *,
};
use crate::service::{
    config::{Account, AccountKind, Resolver as ConfigResolver},
    native::NativeResolver,
};
use std::cell::RefCell;

type Exchange<'a> = dyn FnMut(Site<'_>) -> Checked<Agreement> + 'a;

pub struct OwnerResolver<'a> {
    exchange: RefCell<Box<Exchange<'a>>>,
    // Account-free evidence, in call order. In particular Bind and the
    // subsequent Revalidate have separate outcomes even within one request.
    decisions: RefCell<Vec<(Operation, Checked<()>)>>,
}

impl<'a> OwnerResolver<'a> {
    pub fn candidate<Q: Qualification>(
        enrolled_login: &'a str,
        pins: Pins<'a>,
        backing: Backing,
        manager: impl Manager<Pidfd> + 'a,
        evidence: impl Evidence<Pidfd> + 'a,
        mut deadline: impl FnMut() -> Observation<Ns> + 'a,
        mut qualify: impl FnMut(Operation, &str, Ns) -> Observation<Q> + 'a,
    ) -> Checked<Self> {
        Request::Bind {
            login: enrolled_login,
        }
        .login()
        .map_err(Stop::Local)?;
        let mut boot = Resolver::fresh_boot(
            Role::Candidate,
            pins,
            backing,
            NativeKernel::candidate()?,
            manager,
            evidence,
            Monotonic,
        )?;
        Ok(Self::new(move |site| {
            if site.login() != enrolled_login {
                return Err(Stop::Enrollment);
            }
            let until = deadline()?;
            boot.client(site, until, |limit| {
                qualify(site.parts().0, site.login(), limit)
            })
        }))
    }

    #[cfg(test)]
    pub(super) fn for_fixture(exchange: impl FnMut(Site<'_>) -> Checked<Agreement> + 'a) -> Self {
        Self::new(exchange)
    }

    fn new(exchange: impl FnMut(Site<'_>) -> Checked<Agreement> + 'a) -> Self {
        Self {
            exchange: RefCell::new(Box::new(exchange)),
            decisions: RefCell::default(),
        }
    }

    pub fn take_decisions(&self) -> Vec<(Operation, Checked<()>)> {
        self.decisions.take()
    }
}

impl ConfigResolver for OwnerResolver<'_> {
    // The proof uses one synthetic owner as its client. No UID-only, unrelated
    // client, dedicated, or login-only call may fall through to ambient NSS.
    fn account(&self, _: &str) -> Result<Account, Error> {
        Err(Error::Identity)
    }

    fn workspace_safe(&self, path: &str) -> Result<bool, Error> {
        NativeResolver.workspace_safe(path)
    }

    fn resolve_linux_owner(&self, site: Site<'_>) -> Result<Account, Error> {
        let mut exchange = self
            .exchange
            .try_borrow_mut()
            .map_err(|_| Error::Identity)?;
        let mut decisions = self
            .decisions
            .try_borrow_mut()
            .map_err(|_| Error::Identity)?;
        if decisions.len() >= CAP {
            return Err(Error::Identity);
        }
        let operation = site.parts().0;
        match exchange(site) {
            Ok(agreed) => {
                decisions.push((operation, Ok(())));
                Ok(Account {
                    identity: agreed.uid.to_string(),
                    gid: Some(agreed.primary_gid),
                    kind: AccountKind::User,
                    administrative: agreed.administrative,
                })
            }
            Err(stop) => {
                decisions.push((operation, Err(stop)));
                Err(Error::Identity)
            }
        }
    }
}
