//! `packaging/karasu-dpi.toml` is what the installer puts on a PC and takes away again: it
//! removes only what is named there. These tests hold it against what the app writes.
//!
//! One thing cannot be named: the `<folder>.untrusted-<time>` that `platform::secure` makes when
//! it moves aside a folder somebody else had made. Its content is not ours and is left for the user.

use crate::platform::{autostart, driver, paths, secure};
use serde::Deserialize;
use std::io::Write as _;
use std::path::Path;

const TEXT: &str = include_str!("../packaging/karasu-dpi.toml");
/// The data folder as the definition calls it.
const ROOT: &str = "KarasuDPI";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Definition {
    id: String,
    name: String,
    publisher: String,
    version: String,
    exe: String,
    lock: String,
    open_when_done: bool,
    data: Vec<Folder>,
    old_program: Vec<Folder>,
    autostart: Autostart,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Folder {
    folder: String,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    settings: Vec<String>,
    #[serde(default)]
    loaded: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Autostart {
    task: String,
    arguments: String,
    old_exe: String,
}

fn definition() -> Definition {
    toml::from_str(TEXT).expect("packaging/karasu-dpi.toml")
}

/// The installer's rule: `#` is one digit, `{n}` one or more, upper and lower case are alike.
fn fits(pattern: &[u8], name: &[u8]) -> bool {
    if let Some(rest) = pattern.strip_prefix(b"{n}") {
        let digits = name.iter().take_while(|b| b.is_ascii_digit()).count();
        return (1..=digits).any(|d| fits(rest, &name[d..]));
    }
    match (pattern.first(), name.first()) {
        (None, None) => true,
        (Some(b'#'), Some(c)) => c.is_ascii_digit() && fits(&pattern[1..], &name[1..]),
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b) && fits(&pattern[1..], &name[1..]),
        _ => false,
    }
}

impl Definition {
    /// Is the file at `path`, below ProgramData, one the installer removes?
    fn covers(&self, path: &str) -> bool {
        let Some((folder, name)) = path.rsplit_once('/') else {
            return false;
        };
        self.data.iter().filter(|f| f.folder == folder).any(|f| {
            let mut all = f.files.iter().chain(&f.settings).chain(&f.loaded);
            all.any(|p| fits(p.as_bytes(), name.as_bytes()))
        })
    }

    fn has_folder(&self, path: &str) -> bool {
        self.data.iter().any(|f| f.folder == path)
    }
}

/// A file name or path as text with `/`, below `base`.
fn below(base: &Path, path: &Path) -> String {
    let parts = path.strip_prefix(base).unwrap().iter();
    let parts: Vec<&str> = parts.map(|p| p.to_str().unwrap()).collect();
    parts.join("/")
}

/// Every name `platform::paths` declares or can make, below ProgramData.
fn declared() -> Vec<String> {
    let mut all = Vec::new();
    for name in paths::ROOT_FILES {
        let path = Path::new(ROOT).join(name);
        let mut written = vec![path.clone()];
        if *name == paths::CONFIG {
            written.push(paths::unreadable_of(&path));
        }
        for path in written {
            all.push(paths::tmp_of(&path));
            all.push(path);
        }
    }
    let bin = Path::new(ROOT).join(paths::BIN);
    for name in paths::BIN_FILES {
        all.push(bin.join(name));
    }
    for name in [paths::DRIVER_DLL, paths::DRIVER_SYS] {
        all.push(bin.join(paths::driver_tmp(name, 4321)));
        all.push(bin.join(paths::driver_old(name, 4321)));
    }
    let instance = Path::new(ROOT).join(paths::INSTANCE);
    for name in paths::INSTANCE_FILES {
        all.push(instance.join(name));
    }
    all.push(instance.join(paths::show_name(7)));
    let reports = Path::new(ROOT).join(paths::REPORTS);
    for n in [1, 12] {
        all.push(reports.join(paths::report_name("20261224-235959", n)));
    }
    // The appender adds the day.
    let log = format!("{}.2026-12-24", paths::LOG_PREFIX);
    all.push(Path::new(ROOT).join(paths::LOGS).join(log));
    all.iter().map(|p| below(Path::new(""), p)).collect()
}

#[test]
fn every_name_the_app_declares_is_in_the_definition() {
    let d = definition();
    for path in declared() {
        assert!(d.covers(&path), "packaging/karasu-dpi.toml does not name {path}");
    }
    assert!(d.has_folder(ROOT));
    for folder in paths::FOLDERS {
        assert!(d.has_folder(&format!("{ROOT}/{folder}")), "{folder}");
    }
    assert!(!d.covers("KarasuDPI/config.toml.bak"));
    assert!(!d.covers("KarasuDPI/bin/config.toml"));
}

/// The real writers, into a ProgramData of their own: what they leave must all be named. This
/// also catches names that only a library makes, like those of the log.
#[test]
fn every_file_the_writers_leave_is_in_the_definition() {
    let program_data = tempfile::tempdir().unwrap();
    let root = program_data.path().join(ROOT);
    let config = root.join(paths::CONFIG);

    crate::config::Config::default().save(&config).unwrap();
    std::fs::write(&config, "not a settings file {{").unwrap();
    assert!(crate::config::Config::load(&config).1.is_some());
    let mut cache = crate::auto::cache::Cache::load(&root.join(paths::CACHE));
    cache.insert("0123456789abcdef", crate::engine::StrategyId::FakeTtl, None, 1);
    cache.save().unwrap();
    crate::report_code::load_or_create(&root.join(paths::REPORT_CODE)).unwrap();
    driver::ensure_extracted_to(&root.join(paths::BIN)).unwrap();
    let mut log = crate::logging::appender(&root.join(paths::LOGS)).unwrap();
    log.write_all(b"a line\n").unwrap();
    drop(log);
    let reports = root.join(paths::REPORTS);
    for _ in 0..2 {
        crate::diag::write_report(&reports, "20261224-235959", "a report").unwrap();
    }
    let instance = root.join(paths::INSTANCE);
    secure::create_dirs(&instance).unwrap();
    let session = secure::current_session_id().unwrap();
    let claimed = crate::app::win::Instance::claim(&instance, session).unwrap();
    assert!(claimed.is_some());

    let d = definition();
    let mut files = Vec::new();
    let mut folders = vec![root.clone()];
    while let Some(folder) = folders.pop() {
        let name = below(program_data.path(), &folder);
        assert!(d.has_folder(&name), "packaging/karasu-dpi.toml has no folder {name}");
        for entry in std::fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else {
                files.push(below(program_data.path(), &path));
            }
        }
    }
    for path in &files {
        assert!(d.covers(path), "packaging/karasu-dpi.toml does not name {path}");
    }
    // Each writer left its file: settings and their copy, cache, code, two driver files, log, two
    // reports, lock and signal.
    assert_eq!(files.len(), 11, "{files:?}");
}

#[test]
fn the_definition_agrees_with_the_app() {
    let d = definition();
    assert_eq!(d.version, env!("CARGO_PKG_VERSION"), "keep it in step with Cargo.toml");
    assert_eq!(d.id, "karasu-dpi");
    assert_eq!(d.publisher, paths::VENDOR);
    assert_eq!((d.name.as_str(), d.exe.as_str()), (paths::APP_NAME, paths::EXE_NAME));
    assert!(paths::installed_exe().ends_with(Path::new(paths::VENDOR).join(&d.name).join(&d.exe)));
    assert!(d.open_when_done);
    assert_eq!(d.lock, format!("{ROOT}/{}/{}", paths::INSTANCE, paths::TRAY_LOCK));
    assert_eq!(d.autostart.task, autostart::TASK);
    assert_eq!(d.autostart.arguments, autostart::ARG);
    // The installer finds the old task by the exe it starts.
    let old = paths::old_copy_exe();
    assert!(old.ends_with(&d.autostart.old_exe), "{old:?}");
    let [program] = &d.old_program[..] else {
        panic!("one folder of earlier versions");
    };
    assert_eq!(format!("{}/{}", program.folder, d.exe), d.autostart.old_exe);
    assert!(program.files.contains(&d.exe));
}
