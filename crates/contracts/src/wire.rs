/// Identify malformed wire frames so callers can distinguish them from transport failures.
pub fn wire_decode_error(error: &corin::core::Error) -> Option<&str> {
    error
        .downcast_ref::<corin::core::ErrorPayload>()
        .filter(|payload| payload.code == "host.stream_deserialization_failed")
        .map(|payload| payload.error.as_str())
}
