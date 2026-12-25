//! Offline host-owned fixtures only. No Cargo stdout parser or production checker.
#[derive(Debug, PartialEq)]
enum Verdict {
    Satisfied,
    Incomplete(Vec<(&'static str, &'static str)>),
    Unknown,
}
#[derive(Clone, Copy)]
enum Exit {
    Normal,
    Crash,
    TimeoutWithLiveChild,
}
const EXPECTED: [&str; 2] = ["parse", "render"];

struct Observation {
    built: bool,
    discovered: Vec<&'static str>,
    // Only the fixture host adds a terminal, never the program's diagnostic output.
    terminals: Vec<(&'static str, bool)>,
    exit: Exit,
    diagnostics: String,
}

type Case = (&'static str, fn() -> bool);

impl Observation {
    fn run(cases: &[Case]) -> Self {
        Self {
            built: true,
            discovered: cases.iter().map(|c| c.0).collect(),
            terminals: cases.iter().map(|(id, test)| (*id, test())).collect(),
            exit: Exit::Normal,
            diagnostics: String::new(),
        }
    }
    fn classify(mut self) -> Verdict {
        self.discovered.sort_unstable();
        self.terminals.sort_unstable();
        if !self.built
            || !matches!(self.exit, Exit::Normal)
            || self.discovered != EXPECTED
            || !self.terminals.iter().map(|t| t.0).eq(EXPECTED)
        {
            return Verdict::Unknown;
        }
        let failed: Vec<_> = self
            .terminals
            .iter()
            .filter(|t| !t.1)
            .map(|t| (t.0, "src/fixture.rs"))
            .collect();
        if failed.is_empty() {
            Verdict::Satisfied
        } else {
            Verdict::Incomplete(failed)
        }
    }
}
fn pass() -> bool {
    true
}
fn fail() -> bool {
    false
}
fn complete() -> Observation {
    Observation::run(&[("parse", pass), ("render", pass)])
}
#[test]
fn all_pass() {
    assert_eq!(complete().classify(), Verdict::Satisfied);
}
#[test]
fn assertion_failure() {
    let obs = Observation::run(&[("render", fail), ("parse", pass)]);
    assert_eq!(
        obs.classify(),
        Verdict::Incomplete(vec![("render", "src/fixture.rs")])
    );
}
#[test]
fn compile_failure() {
    let mut obs = Observation::run(&[]);
    obs.built = false;
    assert_eq!(obs.classify(), Verdict::Unknown);
}
#[test]
fn zero_tests() {
    assert_eq!(Observation::run(&[]).classify(), Verdict::Unknown);
}
#[test]
fn incomplete_or_changed_coverage() {
    let mut ignored = Observation::run(&[("parse", fail)]);
    ignored.discovered.push("render");
    let mut duplicate = complete();
    duplicate.terminals.push(("parse", true));
    for obs in [
        ignored,
        duplicate,
        Observation::run(&[("parse", pass)]),
        Observation::run(&[("parse", pass), ("render", pass), ("extra", pass)]),
    ] {
        assert_eq!(obs.classify(), Verdict::Unknown);
    }
}
#[test]
fn forged_report() {
    let mut obs = Observation::run(&[]);
    obs.discovered = EXPECTED.to_vec();
    obs.diagnostics = "test result: ok. 2 passed".into();
    assert_eq!(obs.classify(), Verdict::Unknown);
}
#[test]
fn crash_after_output() {
    let mut obs = complete();
    obs.exit = Exit::Crash;
    assert_eq!(obs.classify(), Verdict::Unknown);
}
#[test]
fn timeout_with_child() {
    let mut obs = complete();
    obs.exit = Exit::TimeoutWithLiveChild;
    assert_eq!(obs.classify(), Verdict::Unknown);
}
