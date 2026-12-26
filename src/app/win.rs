//! The Windows calls behind the tray panel.

use crate::platform::paths;
use anyhow::{Context, Result};
use std::ffi::c_void;
use std::fs::{File, OpenOptions, TryLockError};
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::core::{w, BOOL};
use windows_sys::Win32::Foundation::{GlobalFree, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, CallWindowProcW, ChangeWindowMessageFilterEx, DefWindowProcW,
    EnumThreadWindows, GetClassNameW, GetCursorPos, GetWindowLongPtrW, MessageBoxW,
    SetForegroundWindow, SetWindowLongPtrW, SystemParametersInfoW, ASFW_ANY, GWLP_WNDPROC,
    MB_ICONERROR, MB_OK, MB_SETFOREGROUND, MSGFLT_ALLOW, SPI_GETCLIENTAREAANIMATION, WM_APP,
    WM_CONTEXTMENU, WM_RBUTTONUP, WNDPROC,
};

/// How the tray icon reports the mouse to its window (Slint's own message).
const WM_TRAYICON: u32 = WM_APP + 1;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// The first running copy of the app. The OS releases its file lock at process exit.
pub struct Instance {
    _lock: File,
    show: File,
    seen: [u8; 16],
}

fn open_instance_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(path)
        .with_context(|| format!("open {}", path.display()))
}

fn read_signal(file: &File) -> std::io::Result<[u8; 16]> {
    let mut bytes = [0; 16];
    file.seek_read(&mut bytes, 0)?;
    Ok(bytes)
}

impl Instance {
    /// Claim the machine-wide lock in a protected directory, or signal a running copy in this
    /// Windows session. Standard users cannot pre-create or deny sharing of these files.
    pub fn claim(dir: &Path, session: u32) -> Result<Option<Instance>> {
        let lock = open_instance_file(&dir.join(paths::TRAY_LOCK))?;
        let show = open_instance_file(&dir.join(paths::show_name(session)))?;
        // Capture any stale signal before claiming the lock, so a concurrent second launch
        // can signal during startup and it will still be seen when the UI is ready.
        let seen = read_signal(&show)?;
        match lock.try_lock() {
            Ok(()) => Ok(Some(Instance {
                _lock: lock,
                show,
                seen,
            })),
            Err(TryLockError::WouldBlock) => {
                // SAFETY: normal Win32 request to permit the receiving process to open its panel.
                unsafe { AllowSetForegroundWindow(ASFW_ANY) };
                let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
                let written = show.seek_write(&nonce.to_le_bytes(), 0)?;
                anyhow::ensure!(written == 16, "could not signal running Karasu DPI");
                Ok(None)
            }
            Err(TryLockError::Error(e)) => Err(e.into()),
        }
    }

    /// Call `f` each time another copy was started.
    pub fn on_second_start(self, f: impl Fn() + Send + 'static) -> Result<()> {
        std::thread::Builder::new()
            .name("karasu-instance".into())
            .spawn(move || {
                let mut me = self;
                let mut failed = false;
                loop {
                    match read_signal(&me.show) {
                        Ok(value) if value != me.seen => {
                            failed = false;
                            me.seen = value;
                            f();
                        }
                        Ok(_) => failed = false,
                        Err(e) if !failed => {
                            failed = true;
                            tracing::warn!("cannot read instance signal: {e}");
                        }
                        Err(_) => {}
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            })?;
        Ok(())
    }
}

pub fn error_box(text: &str) {
    let text = wide(text);
    // SAFETY: NUL-terminated strings that outlive the call.
    unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            w!("Karasu DPI"),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
        );
    }
}

/// Does Windows use dark mode for apps?
pub fn system_dark() -> bool {
    !light_theme(w!("AppsUseLightTheme"))
}

/// Is the taskbar dark? It has a setting of its own.
pub fn taskbar_dark() -> bool {
    !light_theme(w!("SystemUsesLightTheme"))
}

/// Are Windows' animation effects on?
pub fn animations() -> bool {
    let mut on: BOOL = 1;
    // SAFETY: a valid out-pointer of the documented type. On failure `on` stays 1.
    unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut on).cast(), 0) };
    on != 0
}

fn light_theme(value: windows_sys::core::PCWSTR) -> bool {
    let mut light = 1u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: valid strings and out-pointers. On failure `light` stays 1.
    unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            value,
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut light as *mut u32).cast(),
            &mut size,
        );
    }
    light != 0
}

/// Put `text` on the clipboard.
pub fn copy_text(hwnd: *mut c_void, text: &str) -> Result<()> {
    const CF_UNICODETEXT: u32 = 13;
    let text = wide(text);
    let bytes = std::mem::size_of_val(&text[..]);
    // SAFETY: the block is large enough for the text and unlocked before Windows takes it over;
    // it is freed here only when Windows did not. The clipboard is closed on every path.
    unsafe {
        let mut tries = 0;
        // Another app may hold it for a moment.
        while OpenClipboard(hwnd) == 0 {
            tries += 1;
            anyhow::ensure!(tries < 10, "another app is using the clipboard");
            std::thread::sleep(Duration::from_millis(10));
        }
        let done = (|| {
            anyhow::ensure!(EmptyClipboard() != 0, "cannot empty the clipboard");
            let block = GlobalAlloc(GMEM_MOVEABLE, bytes);
            anyhow::ensure!(!block.is_null(), "out of memory");
            let to = GlobalLock(block);
            if !to.is_null() {
                std::ptr::copy_nonoverlapping(text.as_ptr().cast::<u8>(), to.cast::<u8>(), bytes);
                GlobalUnlock(block);
            }
            if to.is_null() || SetClipboardData(CF_UNICODETEXT, block).is_null() {
                GlobalFree(block);
                anyhow::bail!("cannot fill the clipboard");
            }
            Ok(())
        })();
        CloseClipboard();
        done
    }
}

/// Let the tray's native menu follow dark mode. There is no public call for it: this is uxtheme
/// ordinal 135 (`SetPreferredAppMode`, Windows 10 1903 and later), which most desktop apps with a
/// dark menu use. Without it the menu is just light.
pub fn set_menu_theme(dark: bool) {
    const FORCE_DARK: i32 = 2;
    const FORCE_LIGHT: i32 = 3;
    let build = crate::platform::windows_build();
    if build < 18362 {
        return;
    }
    // SAFETY: both ordinals exist with these signatures from build 18362 on.
    unsafe {
        let lib = LoadLibraryExW(w!("uxtheme.dll"), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if lib.is_null() {
            return;
        }
        if let Some(f) = GetProcAddress(lib, 135 as *const u8) {
            let set: extern "system" fn(i32) -> i32 = std::mem::transmute(f);
            set(if dark { FORCE_DARK } else { FORCE_LIGHT });
        }
        if let Some(f) = GetProcAddress(lib, 136 as *const u8) {
            let flush: extern "system" fn() = std::mem::transmute(f);
            flush();
        }
    }
}

/// Explorer (not elevated) reports tray clicks to our elevated window with this message; make
/// sure Windows lets it through. Slint does the same for `TaskbarCreated` only.
/// Returns the tray icon's window, `None` when it does not exist (yet).
pub fn allow_tray_clicks() -> Option<*mut c_void> {
    unsafe extern "system" fn each(hwnd: HWND, found: LPARAM) -> BOOL {
        let mut name = [0u16; 64];
        // SAFETY: `hwnd` is live during the enumeration; the buffer is valid.
        unsafe {
            let n = GetClassNameW(hwnd, name.as_mut_ptr(), name.len() as i32);
            if String::from_utf16_lossy(&name[..n.max(0) as usize]) == "SlintSystemTrayWindow" {
                ChangeWindowMessageFilterEx(hwnd, WM_TRAYICON, MSGFLT_ALLOW, null_mut());
                *(found as *mut HWND) = hwnd;
            }
        }
        1
    }
    let mut found: HWND = null_mut();
    // SAFETY: the callback matches the expected signature; `found` outlives the enumeration.
    unsafe { EnumThreadWindows(GetCurrentThreadId(), Some(each), &raw mut found as LPARAM) };
    (!found.is_null()).then_some(found)
}

/// What a right click on the tray icon does, and the window procedure that handles the rest.
static MENU_ASKED: OnceLock<(fn(), isize)> = OnceLock::new();

/// Call `f` on a right click on the tray icon instead of showing Windows' own menu. When this
/// fails that menu is still there.
pub fn catch_tray_menu(tray: *mut c_void, f: fn()) -> bool {
    unsafe extern "system" fn proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        let Some((asked, before)) = MENU_ASKED.get() else {
            // SAFETY: the documented default for a message nobody handles.
            return unsafe { DefWindowProcW(hwnd, msg, w, l) };
        };
        if msg == WM_TRAYICON {
            match l as u32 & 0xFFFF {
                WM_RBUTTONUP => {
                    asked();
                    return 0;
                }
                WM_CONTEXTMENU => return 0,
                _ => {}
            }
        }
        // SAFETY: `before` is the procedure this window had, as Windows returned it.
        unsafe {
            let before: WNDPROC = std::mem::transmute::<isize, WNDPROC>(*before);
            CallWindowProcW(before, hwnd, msg, w, l)
        }
    }
    // SAFETY: a window of this thread. The old procedure is stored before any message can come,
    // because messages are delivered on this thread only.
    unsafe {
        let before = GetWindowLongPtrW(tray, GWLP_WNDPROC);
        before != 0
            && MENU_ASKED.set((f, before)).is_ok()
            && SetWindowLongPtrW(tray, GWLP_WNDPROC, proc as *const () as isize) != 0
    }
}

/// Top-left corner for a menu of `w` x `h` at the mouse, inside the monitor.
pub fn menu_corner(at: (i32, i32), monitor: &RECT, w: i32, h: i32) -> (i32, i32) {
    let x = if at.0 + w > monitor.right { at.0 - w } else { at.0 };
    let y = if at.1 - h >= monitor.top { at.1 - h } else { at.1 };
    (
        x.min(monitor.right - w).max(monitor.left),
        y.min(monitor.bottom - h).max(monitor.top),
    )
}

pub fn cursor() -> (i32, i32) {
    // SAFETY: a valid out-pointer.
    unsafe {
        let mut pt = std::mem::zeroed();
        GetCursorPos(&mut pt);
        (pt.x, pt.y)
    }
}

/// The usable area (without the taskbar) of the monitor the mouse is on, in pixels.
pub fn work_area() -> (RECT, RECT) {
    // SAFETY: plain calls with valid out-pointers.
    unsafe {
        let mut pt = std::mem::zeroed();
        GetCursorPos(&mut pt);
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        GetMonitorInfoW(MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST), &mut mi);
        (mi.rcWork, mi.rcMonitor)
    }
}

/// Top-left corner for a panel of `w` x `h` next to the notification area: bottom right, or top
/// right (top-left side for a left taskbar) when the taskbar is elsewhere.
pub fn corner(work: &RECT, monitor: &RECT, w: i32, h: i32, margin: i32) -> (i32, i32) {
    let x = if work.left > monitor.left {
        work.left + margin
    } else {
        work.right - w - margin
    };
    let y = if work.top > monitor.top {
        work.top + margin
    } else {
        work.bottom - h - margin
    };
    (x.max(work.left), y.max(work.top))
}

/// Rounded corners (Windows 11) with the system's shadow.
pub fn round_corners(hwnd: *mut c_void) {
    let v = DWMWCP_ROUND;
    // SAFETY: valid pointer and size. Windows 10 returns an error, which is fine.
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            (&v as *const i32).cast(),
            size_of::<i32>() as u32,
        );
    }
}

/// Without the foreground the panel would never notice that it lost the focus.
pub fn to_foreground(hwnd: *mut c_void) {
    // SAFETY: plain call on our own window.
    unsafe { SetForegroundWindow(hwnd) };
}

fn run_explorer(arg: &str) {
    if let Err(e) = std::process::Command::new(paths::windows_dir().join("explorer.exe"))
        .raw_arg(arg)
        .spawn()
    {
        tracing::warn!("cannot open Explorer: {e}");
    }
}

pub fn open_folder(dir: &Path) {
    run_explorer(&format!("\"{}\"", dir.display()));
}

/// Open a page in the user's browser. Explorer starts it, so it does not get our rights.
pub fn open_page(url: &'static str) {
    run_explorer(&format!("\"{url}\""));
}

/// Open a file with the program Windows has for it. Explorer starts that, so it does not get our rights.
pub fn open_file(file: &Path) {
    run_explorer(&format!("\"{}\"", file.display()));
}

/// Open the folder of `file` with the file selected.
pub fn reveal(file: &Path) {
    run_explorer(&format!("/select,\"{}\"", file.display()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
        RECT {
            left,
            top,
            right,
            bottom,
        }
    }

    #[test]
    fn instance_lock_is_machine_wide_and_signal_is_session_local() {
        let dir = tempfile::tempdir().unwrap();
        let one = Instance::claim(dir.path(), 111).unwrap().unwrap();
        assert!(Instance::claim(dir.path(), 222).unwrap().is_none());
        assert_eq!(read_signal(&one.show).unwrap(), one.seen);
        assert!(Instance::claim(dir.path(), 111).unwrap().is_none());
        assert_ne!(read_signal(&one.show).unwrap(), one.seen);
        drop(one);
        let next = Instance::claim(dir.path(), 111).unwrap().unwrap();
        // A leftover signal from the previous process must not reopen the panel.
        assert_eq!(read_signal(&next.show).unwrap(), next.seen);
    }

    #[test]
    fn corner_follows_the_taskbar() {
        let mon = rect(0, 0, 1920, 1080);
        let at = |w: RECT| corner(&w, &mon, 360, 400, 12);
        assert_eq!(at(rect(0, 0, 1920, 1032)), (1548, 620)); // bottom
        assert_eq!(at(rect(0, 48, 1920, 1080)), (1548, 60)); // top
        assert_eq!(at(rect(48, 0, 1920, 1080)), (60, 668)); // left
        assert_eq!(at(rect(0, 0, 1872, 1080)), (1500, 668)); // right
    }

    #[test]
    fn the_menu_stays_on_the_monitor() {
        let mon = rect(0, 0, 1920, 1080);
        assert_eq!(menu_corner((1000, 1060), &mon, 244, 214), (1000, 846));
        assert_eq!(menu_corner((1900, 1060), &mon, 244, 214), (1656, 846));
        assert_eq!(menu_corner((100, 10), &mon, 244, 214), (100, 10), "taskbar on top");
        let left = rect(-1920, 0, 0, 1080);
        assert_eq!(menu_corner((-1915, 1070), &left, 244, 214), (-1915, 856));
    }

    #[test]
    fn corner_stays_on_a_small_screen() {
        let r = rect(0, 0, 300, 200);
        assert_eq!(corner(&r, &r, 360, 400, 12), (0, 0));
    }
}
