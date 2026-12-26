use serde::{Deserialize, Deserializer, Serializer};

pub fn serialize<S: Serializer>(id: &u128, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(id)
}
pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
    let text = String::deserialize(d)?;
    let id = text.parse::<u128>().map_err(serde::de::Error::custom)?;
    if id.to_string() != text {
        return Err(serde::de::Error::custom("non-canonical goal id"));
    }
    Ok(id)
}
