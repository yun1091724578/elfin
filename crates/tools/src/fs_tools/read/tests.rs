use super::*;
use crate::fs_tools::common::ReadLedger;

fn read(body: &str, offset: usize, limit: usize) -> String {
    let dir = tempfile::tempdir().unwrap();
    let sandbox = WorkspaceSandbox::new(dir.path()).unwrap();
    let path = sandbox.root().join("a.txt");
    std::fs::write(&path, body).unwrap();
    let ledger = ReadLedger::default();
    let scope = ledger.for_session(None);
    let args = json!({"path":"a.txt", "offset":offset, "limit":limit});
    let ToolExecOutcome::Completed(mut out) = exec_read_file(
        &sandbox,
        &ToolsPluginConfig::default(),
        scope,
        args,
        &CancelToken::new(),
    ) else {
        panic!("unexpected cancellation");
    };
    let receipts = out.take_file_read_receipts();
    if out.is_error {
        assert!(receipts.is_empty() && scope.get(&path).is_none());
    } else {
        let stamp = scope.get(&path).unwrap();
        assert!(stamp.matches_bytes(body.as_bytes()));
        assert_eq!(
            receipts,
            [elfin_ir::FileReadReceipt::Stamp(
                stamp.to_ir_fingerprint("a.txt".into())
            )]
        );
    }
    out.all_text_blocks().collect()
}

#[test]
fn bounded_crlf_and_clipping_are_exact() {
    let mut out = vec![];
    let mut reader = std::io::BufReader::with_capacity(1, &b"\xef\xbb\xbfab\rc\r\nz\r"[..]);
    let line = read_bounded_line_bytes(&mut reader, 6, &mut out, true)
        .unwrap()
        .unwrap();
    assert!(line.ended_with_crlf && line.ended_with_lf);
    assert_eq!((line.logical_bytes, out.as_slice()), (4, &b"ab\r"[..]));
    let last = read_bounded_line_bytes(&mut reader, 6, &mut out, false)
        .unwrap()
        .unwrap();
    assert_eq!((last.logical_bytes, out.as_slice()), (2, &b"z\r"[..]));
    let body = format!("\u{feff}{}中\r\n", "a".repeat(1999));
    let normal = read(&body, 1, 1);
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("a");
    std::fs::write(&p, &body).unwrap();
    let ToolExecOutcome::Completed(result) =
        read_file_streaming_window(&p, "a", body.len() as u64, 1, 1, &CancelToken::new())
    else {
        panic!()
    };
    for text in [normal, result.all_text_blocks().collect()] {
        assert!(
            text.contains("showed 1999 of 2002 bytes")
                && text.contains("[note: 1")
                && !text.contains("pass offset")
        );
    }
    assert_eq!(result.metadata.unwrap()["truncated"], true);
    assert!(!read(&format!("first\n{body}"), 1, 1).contains("[note:"));
}
#[test]
fn deep_offsets_crlf_bom_and_empty_files_preserve_receipts() {
    let body = format!("\u{feff}{}last\r\n", "中\r\n".repeat(10000));
    assert_eq!(read(&body, 10000, 1), "[file: a.txt | lines 10000-10000 of 10001 | CRLF | BOM]\n10000: 中\n[... 1 more line(s); pass offset=10001 to continue]");
    assert_eq!(
        read(&body, 10001, 5),
        "[file: a.txt | lines 10001-10001 of 10001 | CRLF | BOM]\n10001: last\n"
    );
    assert_eq!(
        read(&body, 10002, 1),
        "offset 10002 exceeds total line count (10001) of `a.txt`"
    );
    assert_eq!(read("", 1, 10), "[file: a.txt | empty (0 lines)]");
    assert_eq!(
        read("\u{feff}", 2, 10),
        "[file: a.txt | empty (0 lines) | BOM]"
    );
}

#[test]
fn byte_window_stops_at_first_overflow_even_when_short_lines_follow() {
    let line = "a".repeat(2000);
    let body = format!("{}tail", format!("{line}\n").repeat(13));
    let mut expected = String::from("[file: a.txt | lines 1-12 of 14]\n");
    for n in 1..=12 {
        expected.push_str(&format!("{n}: {line}\n"));
    }
    expected.push_str("[... 2 more line(s); pass offset=13 to continue]");
    assert_eq!(read(&body, 1, 100), expected);
}
