use super::error::Error;
/// Sorted stable identifiers, never raw logs or paths.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Failure(Vec<(String, String)>);

impl Failure {
    pub fn new(mut cases: Vec<(String, String)>) -> Result<Self, Error> {
        if cases.is_empty()
            || cases.len() > 64
            || cases.iter().any(|(id, kind)| {
                id.trim().is_empty() || kind.trim().is_empty() || id.len() > 256 || kind.len() > 64
            })
        {
            return Err(Error::Invalid);
        }
        cases.sort_unstable();
        if cases.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::Invalid);
        }
        Ok(Self(cases))
    }
}
