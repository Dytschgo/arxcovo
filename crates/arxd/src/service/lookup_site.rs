/// The call site supplies the operation and, for bound checks, the exact
/// stored login, decimal UID and primary GID. Never infer these from call order.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub enum LinuxOwnerLookup<'a> {
    Bind(&'a str),
    Revalidate(&'a str, &'a str, u32),
    Preflight(&'a str, &'a str, u32),
}

#[cfg(feature = "full")]
impl<'a> LinuxOwnerLookup<'a> {
    #[must_use]
    pub fn login(self) -> &'a str {
        match self {
            Self::Bind(login) | Self::Revalidate(login, ..) | Self::Preflight(login, ..) => login,
        }
    }
}
