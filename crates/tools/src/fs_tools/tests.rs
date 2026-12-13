use super::common::*;
use super::read::*;
use crate::gitignore::glob_segment_match;
#[test]
fn wildcard_matcher_handles_stars_and_questions() {
    assert!(glob_segment_match("*.rs", "main.rs"));
    assert!(glob_segment_match(
        "crates/*/src/*.rs",
        "crates/tools/src/lib.rs"
    ));
    assert!(glob_segment_match("a?c.txt", "abc.txt"));
    assert!(!glob_segment_match("*.rs", "README.md"));
    assert!(!glob_segment_match("a?c.txt", "ac.txt"));
}

#[test]
fn base64_and_image_magic_bytes_match_rfc4648_and_formats() {
    assert_eq!(encode_base64(b""), "");
    assert_eq!(encode_base64(b"f"), "Zg==");
    assert_eq!(encode_base64(b"fo"), "Zm8=");
    assert_eq!(encode_base64(b"foo"), "Zm9v");
    assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
    assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
    assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");

    assert_eq!(detect_image_mime(b"\x89PNG\r\n\x1a\n"), Some("image/png"));
    assert_eq!(
        detect_image_mime(&[0xFF, 0xD8, 0xFF, 0xE0]),
        Some("image/jpeg")
    );
    assert_eq!(detect_image_mime(b"GIF87a..."), Some("image/gif"));
    assert_eq!(detect_image_mime(b"GIF89a..."), Some("image/gif"));
    assert_eq!(
        detect_image_mime(b"RIFF\x00\x00\x00\x00WEBP"),
        Some("image/webp")
    );
    assert_eq!(detect_image_mime(b"plain text"), None);
    assert_eq!(detect_image_mime(b"RIFF1234"), None);
}

#[test]
fn mixed_eol_splice_preserves_untouched_lf_and_crlf_lines() {
    let mut orig = "line1_crlf\r\nline2_lf\nline3_crlf\r\n".to_string();
    assert!(matches!(detect_file_eol(&orig), FileEol::Mixed { .. }));
    splice_mixed_eol(&mut orig, "line2_lf", "line2_edited", false, true);
    assert_eq!(orig, "line1_crlf\r\nline2_edited\nline3_crlf\r\n");
}

#[test]
fn create_new_file_atomically_never_overwrites_existing_target() {
    let dir =
        std::env::temp_dir().join(format!("elfin_create_new_{}_{}", std::process::id(), 8842));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("exclusive.txt");

    create_new_file_atomically(&target, b"first-winner").expect("initial create");
    assert_eq!(std::fs::read(&target).unwrap(), b"first-winner");

    let err = create_new_file_atomically(&target, b"second-loser")
        .expect_err("must reject existing target");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&target).unwrap(), b"first-winner");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn required_literal_soundness_and_regex_features_work_accurately() {
    use super::regex_engine::{NfaScratch, Prefilter, RegexExecState, SimpleRegex};

    let alt = SimpleRegex::compile("alpha|beta", true).expect("compile");
    assert!(matches!(alt.prefilter, Prefilter::None));

    let star = SimpleRegex::compile("(NEEDLE)*", true).expect("compile");
    assert!(matches!(star.prefilter, Prefilter::None));

    let plus = SimpleRegex::compile("(alpha|beta).*NEEDLE_TOKEN_[0-9]+", true).expect("compile");
    assert!(matches!(plus.prefilter, Prefilter::Bytes(_)));
    assert!(!plus.prefilter.may_match(b"alpha beta gamma"));
    assert!(plus.prefilter.may_match(b"xx NEEDLE_TOKEN_99"));

    let re_cap = SimpleRegex::compile("([a-z0-9_]+|alpha|beta)+_[0-9]+", true).expect("compile");
    let mut tiny_exec = RegexExecState::new(re_cap.num_states(), 2);
    for s in ["alpha_beta_gamma_123", "no_match_here", "xyz_999", "___0"] {
        let expected = re_cap.is_match_nfa(s, &mut NfaScratch::new(re_cap.num_states()));
        assert_eq!(re_cap.is_match(s, &mut tiny_exec), expected);
    }

    let re_rare = SimpleRegex::compile(
        r"([a-z0-9_]+|alpha|beta|gamma|delta)+_[0-9]+@[a-z]+\.(rs|toml|md)",
        true,
    )
    .expect("compile");
    assert!(matches!(re_rare.prefilter, Prefilter::SingleByte(b'@')));

    // Word boundaries, counted quantifiers, non-capturing groups, inline (?i), lazy *?, and fail-closed \x.
    let wb = SimpleRegex::compile(r"\bfn\b", true).expect("word boundary");
    let mut wb_exec = wb.new_exec_state();
    assert!(wb.is_match("pub fn main()", &mut wb_exec));
    assert!(!wb.is_match("pub my_fn_2()", &mut wb_exec));
    assert!(!wb.is_match("bfnb", &mut wb_exec));

    let rep = SimpleRegex::compile(r"(?:foo|bar){2,3}", true).expect("counted rep");
    let mut rep_exec = rep.new_exec_state();
    assert!(rep.is_match("foobar", &mut rep_exec));
    assert!(!rep.is_match("foo", &mut rep_exec));

    let ci = SimpleRegex::compile(r"(?i)hello", true).expect("inline ci");
    let mut ci_exec = ci.new_exec_state();
    assert!(ci.is_match("HeLLo world", &mut ci_exec));

    let lazy = SimpleRegex::compile(r"a+?b", true).expect("lazy");
    let mut lazy_exec = lazy.new_exec_state();
    assert!(lazy.is_match("aaab", &mut lazy_exec));

    assert!(SimpleRegex::compile(r"\x41", true).is_err());
}
