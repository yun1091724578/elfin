#![no_main]

use elfin_tools::remote::wire::{read_bounded_line, HostToWorker, WorkerToHost};
use libfuzzer_sys::fuzz_target;
use std::io::BufReader;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let max_bytes = (usize::from(data[0]) % 256).max(8);
    let payload = &data[1..];

    let mut reader = BufReader::new(payload);
    let _ = read_bounded_line(&mut reader, max_bytes);

    let _ = serde_json::from_slice::<HostToWorker>(payload);
    let _ = serde_json::from_slice::<WorkerToHost>(payload);
});
