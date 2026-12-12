//! Keys for resources shared by tool handlers. Logical IDs cannot contain NUL.
pub(crate) fn key(id: &str, instance: Option<u64>) -> String {
    match instance {
        Some(instance) => format!("{instance:016x}\0{id}"),
        None => id.to_owned(),
    }
}

pub(crate) fn belongs_to(owner: &str, session: &str) -> bool {
    owner.split_once('\0').map_or(owner, |(_, id)| id) == session
}
