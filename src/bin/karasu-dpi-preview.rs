//! The tray app over a fake engine: no administrator rights, no driver, no network. See
//! `karasu_dpi::app::fake::run_preview` for the arguments.
#![windows_subsystem = "windows"]

fn main() {
    karasu_dpi::platform::harden();
    std::process::exit(karasu_dpi::app::fake::run_preview());
}
