//! Karasu DPI, the tray app. The command line tool is `karasu-dpi-cli`.
#![windows_subsystem = "windows"]

fn main() {
    karasu_dpi::platform::harden();
    std::process::exit(karasu_dpi::app::run());
}
