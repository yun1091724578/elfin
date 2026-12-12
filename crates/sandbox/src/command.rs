//! Host operations independent of argument syntax.
use std::path::PathBuf;
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Diff(Option<String>),
    Apply(String, String),
    Rollback(String, String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct SandboxCommand {
    pub root: PathBuf,
    pub operation: Operation,
}
#[derive(Debug, Clone, PartialEq)]
pub enum Group {
    Plan(Vec<String>),
    Apply(String),
    Rollback(String),
    Accept(String),
}
#[derive(Debug, Clone, PartialEq)]
pub enum Operation {
    Create(PathBuf, Vec<String>),
    Status,
    Group(Group),
    Import(PathBuf, Vec<String>),
    Review(Action),
    Fetch(String, String, String),
}
