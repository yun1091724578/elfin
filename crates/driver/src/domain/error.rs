#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Conflict,
    Illegal,
    Exhausted,
    Overflow,
    Unverified,
}
