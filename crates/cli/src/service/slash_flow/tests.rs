mod tests {
    use super::super::*;

    #[test]
    fn ordered_handoff_preserves_multiline_text() {
        let queued = vec![vec![
            UserContent::text("  queued\ntext"),
            UserContent::text(" "),
        ]];
        assert_eq!(
            combine_unapplied_steers_and_draft(
                &queued,
                &["late".into()],
                Some("unfinished"),
                Some("prior")
            ),
            ("  queued\ntext\nlate\nunfinished\nprior".into(), 3, 0)
        );
    }
    #[test]
    fn image_relative_paths_cannot_escape_workspace() {
        let root = std::env::temp_dir().join(crate::session_ux::generate_fresh_session_id());
        let ws = root.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let outside = root.join("a.png");
        std::fs::write(&outside, []).unwrap();
        std::fs::write(ws.join("a.png"), []).unwrap();
        assert_eq!(
            resolve_image_path("a.png", ws.to_str()).unwrap(),
            ws.join("a.png").canonicalize().unwrap()
        );
        assert_eq!(
            resolve_image_path(outside.to_str().unwrap(), ws.to_str()).unwrap(),
            outside
        );
        for bad in [
            "../a.png",
            "C:foo.png",
            r"\foo.png",
            r"\\?\C:\foo",
            r"\\.\foo",
            "a\0.png",
            "missing.png",
        ] {
            assert!(resolve_image_path(bad, ws.to_str()).is_err(), "{bad}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, ws.join("link")).unwrap();
            assert!(resolve_image_path("link", ws.to_str()).is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn m3_local_shell_attachment_redacts_cmd_and_output_and_caps_utf8_size() {
        let cmd = "curl -H 'Authorization: Bearer tok_secret_1234567890' https://alice:pw@api.local/v1?key=xyz";
        let output = "API_KEY=sk-proj-1234567890abcdef123456\nsafe output line";
        let att = format_local_shell_attachment(cmd, output, MAX_LOCAL_SHELL_ATTACH_BYTES);
        assert!(att.secrets_redacted);
        assert!(!att.truncated);
        assert!(!att.text.contains("tok_secret_1234567890"));
        assert!(!att.text.contains("alice:pw"));
        assert!(!att.text.contains("sk-proj-1234567890abcdef123456"));
        assert!(att.text.contains("safe output line"));

        // Oversized multi-byte UTF-8 output is capped via head+tail truncation without panicking.
        let huge = format!("HEAD_MARKER_{}_TAIL_MARKER", "中".repeat(20_000));
        let capped = format_local_shell_attachment("echo big", &huge, MAX_LOCAL_SHELL_ATTACH_BYTES);
        assert!(!capped.secrets_redacted);
        assert!(capped.truncated);
        assert!(capped.text.contains("HEAD_MARKER_"));
        assert!(capped.text.contains("_TAIL_MARKER"));
        assert!(capped.text.contains("truncated"));
        let (_, attached_out) = capped.text.split_once('\n').expect("cmd + output newline");
        assert!(
            attached_out.len() <= MAX_LOCAL_SHELL_ATTACH_BYTES,
            "attached output {} exceeds cap {}",
            attached_out.len(),
            MAX_LOCAL_SHELL_ATTACH_BYTES
        );
    }
}
