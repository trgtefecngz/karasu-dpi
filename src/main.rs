//! Karasu DPI, the tray app. The command line tool is `karasu-dpi-cli`.
#![windows_subsystem = "windows"]

fn main() {
    std::process::exit(karasu_dpi::app::run());
}
