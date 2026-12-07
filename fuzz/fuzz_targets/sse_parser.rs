#![no_main]

use elfin_provider::sse::SseParser;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let split = usize::from(data[0]) % (data.len() + 1);
    let mut parser = SseParser::new();
    let _ = parser.push(&data[..split]);
    let _ = parser.push(&data[split..]);
    let _ = parser.finish();
});
