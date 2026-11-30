/// A capability token proving the caller lives inside the security boundary.
///
/// Other crates can name this type, but cannot construct one: `issue` is
/// `pub(crate)`. That makes `PlainSecret::expose` uncallable from
/// `secall-backends`, `secall-mcp` or `secall-cli` at compile time.
pub struct BrokerCap(());

impl BrokerCap {
    pub(crate) fn issue() -> Self {
        Self(())
    }
}
