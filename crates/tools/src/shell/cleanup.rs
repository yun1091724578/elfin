use super::{
    platform::{read_bounded_file, TempOutputFiles},
    timing::{stamp, Trace},
};
use corin_process::ManagedChild;

pub(super) fn collect(
    guard: Option<ManagedChild>,
    temp_files: TempOutputFiles,
    max_output_bytes: usize,
    tail_only: bool,
    trace: Option<&Trace>,
) -> (String, String, bool) {
    stamp(trace, "cleanup_worker");
    if let Some(mut g) = guard {
        g.terminate_and_reap();
        stamp(trace, "terminate_returned");
    }
    let (stdout, out_cut) = read_bounded_file(&temp_files.stdout_path, max_output_bytes, tail_only);
    let (stderr, err_cut) = read_bounded_file(&temp_files.stderr_path, max_output_bytes, tail_only);
    stamp(trace, "outputs_read");
    drop(temp_files);
    stamp(trace, "files_released");
    (stdout, stderr, out_cut || err_cut)
}
