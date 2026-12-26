use std::path::{Path, PathBuf};
pub(crate) const MAX_HISTORY_ENTRIES: usize = 500;
pub fn default_history_path() -> Option<PathBuf> {
    elfin_fs::user_home_dir()
        .filter(|p| p.is_absolute())
        .map(|home| home.join(".elfin").join("history"))
}

pub fn load_history_sync(path: &Path) -> Vec<String> {
    use std::collections::VecDeque;
    use std::io::{BufRead, BufReader, Read};

    const LINE_BUF_SHRINK_CAP: usize = 64 * 1024;
    const MAX_HISTORY_LINE_BYTES: usize = 256 * 1024;

    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut items: VecDeque<String> = VecDeque::with_capacity(MAX_HISTORY_ENTRIES.min(64));
    let mut raw_line = Vec::with_capacity(1024);

    loop {
        raw_line.clear();
        if raw_line.capacity() > LINE_BUF_SHRINK_CAP {
            raw_line.shrink_to(LINE_BUF_SHRINK_CAP);
        }
        let Ok(n) = reader
            .by_ref()
            .take((MAX_HISTORY_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut raw_line)
        else {
            break;
        };
        if n == 0 {
            break;
        }
        if raw_line.len() > MAX_HISTORY_LINE_BYTES && !raw_line.ends_with(b"\n") {
            // Drain the rest of the oversized line in bounded chunks without growing `raw_line`.
            loop {
                match reader.fill_buf() {
                    Ok([]) | Err(_) => break,
                    Ok(buf) => {
                        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                            reader.consume(nl + 1);
                            break;
                        }
                        let len = buf.len();
                        reader.consume(len);
                    }
                }
            }
            continue;
        }
        if raw_line.len() > MAX_HISTORY_LINE_BYTES {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&raw_line) else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry = if trimmed.starts_with('"') {
            match serde_json::from_str::<String>(trimmed) {
                Ok(parsed) => parsed,
                Err(_) => continue,
            }
        } else {
            trimmed.to_string()
        };
        if items.len() == MAX_HISTORY_ENTRIES {
            items.pop_front();
        }
        items.push_back(entry);
    }
    items.into_iter().collect()
}
