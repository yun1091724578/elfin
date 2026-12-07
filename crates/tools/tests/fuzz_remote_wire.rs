use elfin_tools::remote::wire::{
    read_bounded_line, BoundedLine, HostToWorker, WireErrorCodes, WireErrorPayload, WorkerToHost,
};
use serde_json::json;
use std::io::BufReader;

struct Rng(u64);

impl Rng {
    fn from_env() -> (Self, u64) {
        let seed = std::env::var("CORDIS_PROP_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0xCAFE_BABE_DEAD_BEEF);
        (Self(seed), seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

#[test]
fn prop_read_bounded_line_straddles_limit_and_encodings() {
    let (mut rng, seed) = Rng::from_env();
    const MAX_BYTES: usize = 64;

    for iter in 0..400 {
        let mut stream = Vec::new();
        let segments = 1 + rng.gen_range(4);
        for _ in 0..segments {
            let len = if (rng.next_u64() & 1) == 0 {
                rng.gen_range(MAX_BYTES + 12)
            } else {
                MAX_BYTES - 2 + rng.gen_range(8)
            };
            for _ in 0..len {
                let mut b = rng.next_u64() as u8;
                if b == b'\n' {
                    b = b'x';
                }
                stream.push(b);
            }
            match rng.gen_range(3) {
                0 => stream.push(b'\n'),
                1 => stream.extend_from_slice(b"\r\n"),
                _ => {}
            }
        }

        let mut reader = BufReader::with_capacity(7, stream.as_slice());
        for _ in 0..16 {
            match read_bounded_line(&mut reader, MAX_BYTES).expect("read_bounded_line io") {
                BoundedLine::Line(line) => {
                    assert!(line.len() <= MAX_BYTES, "seed={seed} iter={iter}");
                }
                BoundedLine::TruncatedEof(line) => {
                    assert!(line.len() <= MAX_BYTES, "seed={seed} iter={iter}");
                }
                BoundedLine::TooLong(n) => {
                    assert!(n > MAX_BYTES, "seed={seed} iter={iter}");
                    break;
                }
                BoundedLine::Eof => break,
            }
        }
    }
}

#[test]
fn prop_t3_wire_frame_serde_roundtrip_and_garbage_reject() {
    let (mut rng, seed) = Rng::from_env();
    let codes = WireErrorCodes::default();

    for iter in 0..200 {
        let host_frame = match rng.gen_range(6) {
            0 => HostToWorker::Configure {
                id: rng.next_u64(),
                config: json!({ "enable_shell": false, "n": iter }),
            },
            1 => HostToWorker::Req {
                id: rng.next_u64(),
                method: format!("m_{iter}"),
                args: json!({ "path": format!("f_{iter}.txt") }),
                deadline_ms: Some(1000 + iter as u64),
                correlation_id: Some(format!("corr-{iter}")),
                caller: None,
                call_id: Some(iter as u64 + 1),
                parent_call_id: None,
            },
            2 => HostToWorker::ReqStream {
                id: rng.next_u64(),
                method: "execute".to_string(),
                args: json!({ "name": "shell" }),
                initial_credits: 4,
                deadline_ms: Some(500),
                correlation_id: Some(format!("corr-stream-{iter}")),
                caller: None,
                call_id: Some(iter as u64 + 100),
                parent_call_id: Some(1),
            },
            3 => HostToWorker::StreamCredit {
                id: rng.next_u64(),
                credits: 8,
            },
            4 => HostToWorker::Cancel {
                id: rng.next_u64(),
                reason: format!("cancel-{iter}"),
            },
            _ => HostToWorker::Ping {
                seq: rng.next_u64(),
            },
        };
        let mut line = serde_json::to_vec(&host_frame).expect("encode host frame");
        line.push(b'\n');
        let mut reader = BufReader::new(line.as_slice());
        match read_bounded_line(&mut reader, 4096).expect("read host line") {
            BoundedLine::Line(bytes) => {
                let decoded: HostToWorker =
                    serde_json::from_slice(&bytes).expect("decode host frame");
                let _ = format!("{decoded:?}");
            }
            other => panic!("seed={seed} iter={iter}: unexpected {other:?}"),
        }

        let worker_frame = match rng.gen_range(5) {
            0 => WorkerToHost::Res {
                id: rng.next_u64(),
                ok: Some(json!({ "ok": iter })),
                err: None,
            },
            1 => WorkerToHost::Res {
                id: rng.next_u64(),
                ok: None,
                err: Some(WireErrorPayload::protocol_not_executed(
                    &codes,
                    format!("err-{iter}"),
                )),
            },
            2 => WorkerToHost::StreamChunk {
                id: rng.next_u64(),
                chunk: json!({ "kind": "delta", "delta": format!("chunk-{iter}") }),
            },
            3 => WorkerToHost::StreamEnd {
                id: rng.next_u64(),
                err: None,
            },
            _ => WorkerToHost::Pong {
                seq: rng.next_u64(),
            },
        };
        let mut wline = serde_json::to_vec(&worker_frame).expect("encode worker frame");
        wline.push(b'\n');
        let mut wreader = BufReader::new(wline.as_slice());
        match read_bounded_line(&mut wreader, 4096).expect("read worker line") {
            BoundedLine::Line(bytes) => {
                let decoded: WorkerToHost =
                    serde_json::from_slice(&bytes).expect("decode worker frame");
                let _ = format!("{decoded:?}");
            }
            other => panic!("seed={seed} iter={iter}: unexpected {other:?}"),
        }

        // Garbage JSON bytes must fail cleanly without panicking.
        let garbage: Vec<u8> = (0..(1 + rng.gen_range(64)))
            .map(|_| rng.next_u64() as u8)
            .collect();
        let _ = serde_json::from_slice::<HostToWorker>(&garbage);
        let _ = serde_json::from_slice::<WorkerToHost>(&garbage);
    }
}
