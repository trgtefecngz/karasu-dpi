//! The report code: a short random name for this PC, so that reports from the same PC are not
//! counted as different people. It is made up once and kept in a file; nothing about the PC, the
//! network or the user goes into it, and the app never sends it anywhere by itself.

use std::io::{ErrorKind, Read};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

/// What a report says when there is no code.
pub const NONE: &str = "none";
/// Without the signs people mix up: 0 and O, 1, I and L.
const SIGNS: &[u8; 31] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";
const HALF: usize = 4;
/// A code has nine characters; anything much longer is not our file.
const MAX_FILE: u64 = 64;

/// The code of this PC from `path`, made now when there is none yet. `None` when the file can
/// be neither read nor written: a code that is not kept would look like a new PC every time.
pub fn load_or_create(path: &Path) -> Option<String> {
    // The panel and the worker may both ask for the first time.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    match std::fs::File::open(path) {
        Ok(f) => {
            let mut text = Vec::new();
            if let Err(e) = f.take(MAX_FILE).read_to_end(&mut text) {
                tracing::warn!("cannot read the report code: {e}");
                return None;
            }
            let text = String::from_utf8_lossy(&text);
            if is_code(text.trim()) {
                return Some(text.trim().to_owned());
            }
            tracing::warn!("the report code file is damaged; making a new code");
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!("cannot open the report code: {e}");
            return None;
        }
    }
    let code = random()?;
    match crate::platform::secure::write_file(path, format!("{code}\n").as_bytes()) {
        Ok(()) => Some(code),
        Err(e) => {
            tracing::warn!("cannot keep the report code: {e:#}");
            None
        }
    }
}

/// `K7F3-Q2MD`
fn is_code(text: &str) -> bool {
    text.split_once('-').is_some_and(|(a, b)| {
        [a, b].iter().all(|half| half.len() == HALF && half.bytes().all(|c| SIGNS.contains(&c)))
    })
}

fn random() -> Option<String> {
    #[allow(deprecated)] // only lacks post-quantum key exchange, which is not used here
    let provider = rustls::crypto::ring::default_provider();
    let mut code = String::new();
    while code.len() < 2 * HALF {
        let mut bytes = [0u8; 16];
        provider.secure_random.fill(&mut bytes).ok()?;
        // Five bits each; the value without a sign is left out, so all signs are equally likely.
        let signs = bytes.iter().filter_map(|b| SIGNS.get(usize::from(b & 31)));
        code.extend(signs.map(|s| char::from(*s)).take(2 * HALF - code.len()));
    }
    code.insert(HALF, '-');
    Some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_stays_the_same_until_the_file_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("report-code.txt");
        let first = load_or_create(&path).unwrap();
        assert!(is_code(&first), "{first}");
        assert_eq!(load_or_create(&path).as_ref(), Some(&first));
        assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        std::fs::remove_file(&path).unwrap();
        assert_ne!(load_or_create(&path).unwrap(), first);
    }

    #[test]
    fn a_damaged_file_is_replaced_and_an_impossible_one_gives_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report-code.txt");
        for bad in ["", "K7F3Q2MD", "K7F3-Q2M0", "C:\\Users\\name", &"A".repeat(500)] {
            std::fs::write(&path, bad).unwrap();
            let code = load_or_create(&path).unwrap();
            assert!(is_code(&code), "{bad}");
            assert_eq!(load_or_create(&path), Some(code));
        }
        // A folder in its place can be neither read nor replaced.
        assert_eq!(load_or_create(dir.path()), None);
        let file = dir.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(load_or_create(&file.join("report-code.txt")), None);
    }

    #[test]
    fn the_masking_leaves_a_code_alone() {
        for _ in 0..50 {
            let line = format!("Report code: {}", random().unwrap());
            assert_eq!(crate::diag::redact(&line), line);
        }
    }

    #[test]
    fn asking_at_the_same_time_gives_one_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report-code.txt");
        let codes: Vec<_> = std::thread::scope(|s| {
            let all: Vec<_> = (0..8).map(|_| s.spawn(|| load_or_create(&path))).collect();
            all.into_iter().map(|h| h.join().unwrap().unwrap()).collect()
        });
        assert!(codes.iter().all(|c| *c == codes[0]));
    }
}
