//! The tray app: one tray icon and one small panel (no main window) over [`control::Controller`].
//!
//! Everything here runs on the UI thread and must not block; see [`control`] for the worker.

pub mod control;
#[cfg(feature = "sim")]
pub mod drive;
#[cfg(any(test, feature = "preview"))]
pub mod fake;
pub mod text;
pub(crate) mod win;

use crate::auto::cache::Cache;
use crate::auto::monitor::{self, State};
use crate::auto::select::{SiteResult, SiteState};
use crate::compare::{self, Comparison, Skip, Stage, StageResult, Verdict};
use crate::config::{
    Config, DnsChoice, IspChoice, Mode, StrategyChoice, ThemeChoice, DEFAULT_PROFILE,
};
use crate::method_scan::{Doing, End, MethodScan, Round, Size};
use crate::speed::{self, Side};
use crate::{diag, logging, platform, sites, update};
use anyhow::{Context, Result};
use control::{Backend, Cmd, Controller, Event, Note, Phase, View};
use sites::{Site, SiteId};
use slint::winit_030::{winit, EventResult, WinitWindowAccessor};
use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod ui {
    slint::include_modules!();
}
use ui::{
    Action, AddressRow, App, ScanRow, Cell as TestCell, Jump, Kf, Menu, MenuKind, Panel, SiteRow, SpeedRow, StageCard,
    TestRow, Tone, Tray, TrayMenu, WaitingFor,
};

/// Pairs of corners the background can be lit from (`light` in ui/panel.slint).
const LIGHTS: u32 = 6;
/// Space between the panel and the screen edges.
const MARGIN: f64 = 12.0;
/// A tray click this soon after the panel lost the focus is the click that closed it.
const REOPEN_GUARD: Duration = Duration::from_millis(400);
/// After the app was started, windows still change places (the administrator prompt closes, say).
/// A focus loss this soon must not close the panel that shows the user where the app lives.
const START_GRACE: Duration = Duration::from_millis(1500);
/// Exit waits this long for the engine to stop (its own limits add up to about 16 s). After it
/// the process ends anyway, and Windows closes the driver handles.
const EXIT_LIMIT: Duration = Duration::from_secs(20);

/// Rows on one page of the test, of the site list, and of a site's addresses without and with
/// suggestions above them. As many as fit without scrolling; the ui files have the same heights.
const TEST_ROWS: usize = 6;
/// While the two cards under the test have more to say and take a line each.
const TEST_ROWS_WIDE: usize = 4;
/// The longest text that fits a card of half the width.
const HALF_CARD: usize = 32;
const SITE_ROWS: usize = 6;
const ADDRESS_ROWS: usize = 14;
const ADDRESS_ROWS_REVIEW: usize = 8;
/// Suggestions shown at once.
const CANDIDATES: usize = 2;
/// The panel is never taller than this part of the usable screen.
const MAX_PART: f64 = 0.88;
const TOAST_TIME: Duration = Duration::from_millis(3500);
/// For a message that asks the user to do something.
const TOAST_TIME_LONG: Duration = Duration::from_secs(8);
/// How often it is looked whether a check for updates is due, and how old an answer may be.
const UPDATE_POLL: Duration = Duration::from_secs(30 * 60);
const UPDATE_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// The first look, after the connection had time to come up.
const UPDATE_FIRST: Duration = Duration::from_secs(20);
/// The pages of the large panel.
const TAB_SITES: i32 = 0;
const TAB_NETWORK: i32 = 1;
const TAB_TEST: i32 = 2;

/// The pages behind Test (`test-page-open` in ui/app.slint).
const SUB_NONE: i32 = 0;
const SUB_SEND: i32 = 1;

/// The form for a report. Fixed text: nothing about the PC, the line or the report may ever stand in
/// it, and [`win::open_page`] takes nothing else. The form is `.github/ISSUE_TEMPLATE/report.yml`.
const REPORT_FORM: &str = "https://github.com/trgtefecngz/karasu-dpi/issues/new?template=report.yml";

/// A report made since the app was started.
struct Made {
    path: PathBuf,
    at: Instant,
    /// When the Scan in it was made.
    scan: Option<u64>,
}

type CheckUpdate = dyn Fn() -> Result<Option<String>> + Send + Sync;

/// How the app differs between the real exe and the preview.
struct Setup {
    backend: Backend,
    logs_dir: PathBuf,
    /// Where the [report code](crate::report_code) is kept.
    code_file: PathBuf,
    /// Started with Windows: connect at once and stay in the tray.
    quiet: bool,
    /// Fixed dark (true) or light theme; `None` follows Windows.
    dark: Option<bool>,
    /// For the preview: stay open without the focus.
    stay: bool,
    check_update: Arc<CheckUpdate>,
    first_check: Duration,
    /// Runs once the panel is there.
    ready: Option<Box<dyn FnOnce()>>,
}

/// The release exe. Returns the process exit code.
pub fn run() -> i32 {
    if !platform::is_elevated() {
        win::error_box("Karasu DPI needs administrator rights to work with network traffic.");
        return 5;
    }
    let moved = match platform::secure::secure_data_dir() {
        Ok(moved) => moved,
        Err(e) => {
            win::error_box(&format!(
                "Karasu DPI could not prepare its data folder.\n\n{e:#}"
            ));
            return 7;
        }
    };
    let instance = match platform::secure::secure_instance_dir()
        .and_then(|dir| win::Instance::claim(&dir, platform::secure::current_session_id()?))
    {
        Ok(Some(instance)) => instance,
        Ok(None) => return 0,
        Err(e) => {
            win::error_box(&format!(
                "Karasu DPI could not claim its instance lock.\n\n{e:#}"
            ));
            return 7;
        }
    };
    let guard = logging::init();
    std::panic::set_hook(Box::new(|p| tracing::error!("panic: {p}")));
    tracing::info!("karasu-dpi {} starting (tray)", env!("CARGO_PKG_VERSION"));
    if moved {
        tracing::warn!(
            "an untrusted data folder was moved aside (kept as *.untrusted-* next to the new one)"
        );
    }
    let setup = Setup {
        backend: real_backend(),
        logs_dir: platform::paths::logs_dir(),
        code_file: platform::paths::report_code_path(),
        quiet: std::env::args().any(|a| a == platform::autostart::ARG),
        dark: None,
        stay: false,
        check_update: Arc::new(update::check),
        first_check: UPDATE_FIRST,
        ready: None,
    };
    let code = match run_ui(setup, instance) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!("the interface failed: {e:#}");
            win::error_box(&format!(
                "Karasu DPI could not open its interface.\n\n{e:#}"
            ));
            1
        }
    };
    tracing::info!("exit");
    drop(guard); // flush the log
    code
}

fn real_backend() -> Backend {
    Backend {
        start: Box::new(|cfg| {
            let cache = Cache::load(&platform::paths::cache_path());
            (
                monitor::Deps::real(cache, monitor::PROBE_TIMEOUT),
                sites::targets(cfg),
            )
        }),
        diag: Box::new(|cfg, before, cancel, progress| {
            let mut deps = diag::Deps::real(monitor::PROBE_TIMEOUT);
            deps.last_dns = before.dns;
            deps.last_scan = before.scan;
            deps.last_speed = before.speed;
            deps.cancel = cancel;
            diag::run(&deps, cfg, progress)
        }),
        compare: Box::new(|cfg, known, cancel, progress| {
            compare::run(compare::Deps::real(), cfg, known, cancel, progress)
        }),
        scan_methods: Box::new(|cfg, cancel, progress| {
            crate::method_scan::run(crate::method_scan::Deps::real(), cfg, cancel, progress)
        }),
        speed_offered: crate::speed::OFFERED,
        speed_servers: Box::new(|cancel| {
            crate::speed::allowed(Arc::new(crate::speed::SystemNet::default()), cancel)
        }),
        measure: Box::new(|cfg, known, servers, cancel, progress| {
            crate::speed::run(crate::speed::Deps::real(), cfg, known, servers, cancel, progress)
        }),
        scan: Arc::new(crate::scan::ask),
        network: Box::new(crate::net::netid::current_link),
        network_poll: control::NETWORK_POLL,
        config_path: platform::paths::config_path(),
        autostart: Box::new(platform::autostart::is_on),
        set_autostart: Box::new(platform::autostart::set),
    }
}

thread_local! {
    /// The UI objects, reachable from callbacks and from events of other threads.
    static UI: RefCell<Option<Rc<Ui>>> = const { RefCell::new(None) };
}

fn with_ui(f: impl FnOnce(&Ui)) {
    if let Some(ui) = UI.with(|u| u.borrow().clone()) {
        f(&ui);
    }
}

/// Run the tray icon and the panel until Exit.
fn run_ui(setup: Setup, instance: win::Instance) -> Result<()> {
    use winit::platform::windows::WindowAttributesExtWindows;
    slint::BackendSelector::new()
        .backend_name("winit".into())
        // Light on memory, and it never loads a graphics driver.
        .renderer_name("software".into())
        .with_winit_window_attributes_hook(|a| a.with_skip_taskbar(true))
        .select()
        .context("select the window backend")?;
    let ui = Rc::new(Ui {
        panel: Panel::new().context("create the panel")?,
        menu: TrayMenu::new().context("create the tray menu")?,
        tray: Tray::new().context("create the tray icon")?,
        ctl: RefCell::new(None),
        view: RefCell::new(None),
        sites: RefCell::new(Vec::new()),
        sites_changed: Cell::new(false),
        lists_sent: Cell::new(0),
        autostarts_sent: Cell::new(0),
        selected: RefCell::new(None),
        sites_page: Cell::new(0),
        address_page: Cell::new(0),
        test_page: Cell::new(0),
        made: RefCell::new(None),
        undo: RefCell::new(None),
        toast_timer: slint::Timer::default(),
        missed: RefCell::new(None),
        site_rows: Rc::new(VecModel::default()),
        address_rows: Rc::new(VecModel::default()),
        scan_rows: Rc::new(VecModel::default()),
        menu_hidden_at: Cell::new(None),
        update_timer: slint::Timer::default(),
        first_check: setup.first_check,
        check_update: setup.check_update,
        update_checked: Cell::new(None),
        update_asking: Cell::new(false),
        update_hidden: Cell::new(false),
        stay: setup.stay,
        hidden_at: Cell::new(None),
        started_at: Cell::new(None),
        quiet_start: Cell::new(false),
        dark: setup.dark,
        theme: Cell::new(ThemeChoice::System),
        logs_dir: setup.logs_dir,
        code_file: setup.code_file,
        exit_timer: slint::Timer::default(),
    });
    ui.app().set_speed_offered(setup.backend.speed_offered);
    ui.wire();
    UI.with(|u| *u.borrow_mut() = Some(ui));

    let ctl = Controller::start(setup.backend, |event| {
        let _ = slint::invoke_from_event_loop(move || with_ui(|ui| ui.on_event(event)));
    })
    .context("start the control thread")?;
    with_ui(|ui| *ui.ctl.borrow_mut() = Some(ctl));
    let quiet = setup.quiet;
    if quiet {
        with_ui(|ui| {
            ui.quiet_start.set(true);
            ui.send(Cmd::Connect);
        });
    }
    instance.on_second_start(|| {
        let _ = slint::invoke_from_event_loop(|| with_ui(Ui::open_on_start));
    })?;
    slint::spawn_local(async move {
        match win::allow_tray_clicks() {
            Some(tray) => {
                let asked = || {
                    let _ = slint::invoke_from_event_loop(|| with_ui(Ui::open_menu));
                };
                if !win::catch_tray_menu(tray, asked) {
                    tracing::warn!("the tray icon keeps Windows' own menu");
                }
            }
            None => tracing::warn!("the tray window was not found"),
        }
        if quiet {
            return;
        }
        // The user has just started the app: show where it lives. The window must exist first, or
        // it would show at a default place.
        let panel = UI.with(|u| u.borrow().as_ref().map(|ui| ui.panel.clone_strong()));
        if let Some(panel) = panel {
            let _ = panel.window().winit_window().await;
        }
        with_ui(Ui::open_on_start);
        if let Some(ready) = setup.ready {
            ready();
        }
    })
    .context("schedule the first opening")?;
    let result = slint::run_event_loop_until_quit().context("run the event loop");
    // Removes the tray icon.
    UI.with(|u| u.borrow_mut().take());
    result
}

struct Ui {
    panel: Panel,
    menu: TrayMenu,
    tray: Tray,
    ctl: RefCell<Option<Controller>>,
    /// The last state the worker told.
    view: RefCell<Option<View>>,
    /// The user's list as the panel shows it.
    sites: RefCell<Vec<Site>>,
    sites_changed: Cell<bool>,
    /// How many lists were sent; the worker says how many it has taken over.
    lists_sent: Cell<u32>,
    /// The same for the switch "Start with Windows".
    autostarts_sent: Cell<u32>,
    /// The site whose addresses are shown.
    selected: RefCell<Option<SiteId>>,
    sites_page: Cell<usize>,
    address_page: Cell<usize>,
    test_page: Cell<usize>,
    /// The last report, for "Send report".
    made: RefCell<Option<Made>>,
    /// The list before the last removal, while its message offers to undo it.
    undo: RefCell<Option<Vec<Site>>>,
    toast_timer: slint::Timer,
    /// What came while the panel was closed and must not be lost: an error, such as a list that
    /// could not be saved, or [`Note::Reopen`].
    missed: RefCell<Option<Note>>,
    site_rows: Rc<VecModel<SiteRow>>,
    address_rows: Rc<VecModel<AddressRow>>,
    scan_rows: Rc<VecModel<ScanRow>>,
    menu_hidden_at: Cell<Option<Instant>>,
    update_timer: slint::Timer,
    first_check: Duration,
    check_update: Arc<CheckUpdate>,
    /// When GitHub last answered.
    update_checked: Cell<Option<Instant>>,
    update_asking: Cell<bool>,
    /// The user chose "Later"; the strip stays away until the next start.
    update_hidden: Cell<bool>,
    stay: bool,
    /// When the panel last lost the focus.
    hidden_at: Cell<Option<Instant>>,
    /// Started with Windows, and nothing has come of the first connection yet.
    quiet_start: Cell<bool>,
    /// When the panel was opened by starting the app; see [`START_GRACE`].
    started_at: Cell<Option<Instant>>,
    dark: Option<bool>,
    theme: Cell<ThemeChoice>,
    logs_dir: PathBuf,
    code_file: PathBuf,
    /// Runs from the Exit command on.
    exit_timer: slint::Timer,
}

impl From<text::Tone> for Tone {
    fn from(t: text::Tone) -> Tone {
        match t {
            text::Tone::Off => Tone::Off,
            text::Tone::Busy => Tone::Busy,
            text::Tone::Good => Tone::Good,
            text::Tone::Warning => Tone::Warning,
            text::Tone::Error => Tone::Error,
        }
    }
}

impl From<text::Action> for Action {
    fn from(a: text::Action) -> Action {
        match a {
            text::Action::None => Action::None,
            text::Action::Connect => Action::Connect,
            text::Action::Disconnect => Action::Disconnect,
            text::Action::Retry => Action::Retry,
            text::Action::Cancel => Action::Cancel,
        }
    }
}

/// Bring a model to these rows. Rows that stay keep their place, so a click does not lose the
/// keyboard focus and a switch can glide.
fn sync<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    while model.row_count() > rows.len() {
        model.remove(model.row_count() - 1);
    }
    for (i, row) in rows.into_iter().enumerate() {
        match model.row_data(i) {
            Some(old) if old == row => {}
            Some(_) => model.set_row_data(i, row),
            None => model.push(row),
        }
    }
}

fn strings<S: Into<SharedString>>(rows: impl IntoIterator<Item = S>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from_iter(rows.into_iter().map(Into::into)))
}

/// Number of pages for `rows`, at least one.
fn pages(rows: usize, on_page: usize) -> usize {
    rows.div_ceil(on_page).max(1)
}

/// The letter and colour a site is recognised by.
fn face_of(site: &Site) -> (SharedString, i32) {
    let title = site.title();
    let letter = title.chars().find(|c| c.is_alphanumeric()).unwrap_or('?');
    let category = match site.name.as_str() {
        "Discord" => 8,
        "Roblox" => 7,
        "Wattpad" => 1,
        "Pastebin" => 5,
        "Bitly" => 11,
        "archive.today" => 2,
        name => (name.bytes().fold(7u32, |h, b| h.wrapping_mul(31).wrapping_add(b.into())) % 12) as i32,
    };
    (letter.to_uppercase().to_string().into(), category)
}

/// The Secure DNS choices in the order of the list. The custom address is filled in when picked.
const DNS_ROWS: [DnsChoice; 6] = [
    DnsChoice::Auto,
    DnsChoice::Cloudflare,
    DnsChoice::Google,
    DnsChoice::Quad9,
    DnsChoice::Custom(String::new()),
    DnsChoice::Off,
];

impl Ui {
    fn app(&self) -> App<'_> {
        self.panel.global::<App>()
    }

    fn wire(&self) {
        let a = self.app();
        a.set_version(env!("CARGO_PKG_VERSION").into());
        a.set_sites(self.site_rows.clone().into());
        a.set_addresses(self.address_rows.clone().into());
        a.set_scan_rows(self.scan_rows.clone().into());
        a.set_dnses(strings(DNS_ROWS.iter().map(text::dns_name)));
        a.set_methods(strings(
            std::iter::once("Auto".to_owned()).chain(text::METHODS.iter().map(|(id, ..)| text::method_row(*id))),
        ));

        a.on_act(|action| with_ui(|ui| ui.act(action)));
        a.on_follow(|_| with_ui(Ui::follow));
        a.on_show_tab(|tab| with_ui(|ui| ui.show_tab(tab)));
        a.on_show_compact(|| with_ui(Ui::show_compact));

        a.on_set_general(|on| {
            let mode = if on { Mode::General } else { Mode::Targeted };
            with_ui(|ui| ui.send(Cmd::SetMode(mode)));
        });
        a.on_set_quic(|on| with_ui(|ui| ui.send(Cmd::SetQuicBlock(on))));
        a.on_set_udp(|on| with_ui(|ui| ui.send(Cmd::SetUdpFake(on))));
        a.on_set_custom_dns(|url| {
            with_ui(|ui| ui.send(Cmd::SetDns(DnsChoice::Custom(url.trim().to_owned()))));
        });
        a.on_set_auto_profile(|on| with_ui(|ui| ui.send(Cmd::SetAutoProfile(on))));
        a.on_create_profile(|n| with_ui(|ui| ui.send(Cmd::CreateProfile(n.into()))));
        a.on_rename_profile(|n| with_ui(|ui| ui.send(Cmd::RenameProfile(n.into()))));
        a.on_save_profile(|| with_ui(|ui| ui.send(Cmd::SaveProfile)));
        a.on_delete_profile(|| with_ui(|ui| ui.send(Cmd::DeleteProfile)));

        a.on_search(|| {
            with_ui(|ui| {
                ui.sites_page.set(0);
                ui.show_sites();
            });
        });
        a.on_go_sites(|p| with_ui(|ui| ui.go_sites(p)));
        a.on_add_site(|title, host| {
            let mut added = false;
            with_ui(|ui| added = ui.add_site(&title, &host));
            added
        });
        a.on_remove_site(|i| with_ui(|ui| ui.remove_site(i as usize)));
        a.on_switch_site(|i, on| {
            with_ui(|ui| ui.edit(i as usize, |s| s.set_enabled(on)));
        });
        a.on_open_site(|i| {
            with_ui(|ui| {
                let id = ui.sites.borrow().get(i as usize).map(Site::id);
                ui.open_site(id, 1);
            });
        });
        a.on_back(|| with_ui(|ui| ui.open_site(None, -1)));
        a.on_go_addresses(|p| with_ui(|ui| ui.go_addresses(p)));
        a.on_add_address(|host| {
            let mut added = false;
            with_ui(|ui| {
                added = ui.try_edit(|s| s.add_manual_address(&host));
                if added {
                    ui.go_addresses(0);
                }
            });
            added
        });
        a.on_edit_address(|old, new| {
            let mut done = false;
            with_ui(|ui| {
                done = ui.try_edit(|s| s.edit_address(&old, &new));
                if done {
                    ui.app().set_editing("".into());
                }
            });
            done
        });
        a.on_remove_address(|host| {
            with_ui(|ui| {
                let before = ui.sites.borrow().clone();
                if ui.try_edit(|s| s.remove_address(&host)) {
                    ui.toast(&format!("Deleted {host}"), Tone::Error, Some(before));
                }
            });
        });
        a.on_restore_addresses(|| {
            with_ui(|ui| {
                ui.try_edit(|s| {
                    s.restore_removed();
                    Ok(())
                });
            });
        });
        a.on_switch_address(|host, on| {
            with_ui(|ui| {
                ui.try_edit(|s| {
                    s.switch(&host, on);
                    Ok(())
                });
            });
        });
        a.on_discover(|| {
            with_ui(|ui| {
                // The worker must know a site that was added just now.
                ui.send_sites();
                let id = ui.selected.borrow().clone();
                if let Some(id) = id {
                    ui.send(Cmd::Discover(id));
                }
            });
        });
        a.on_approve(|host| {
            with_ui(|ui| {
                ui.try_edit(|s| s.approve_discovery(&host));
            });
        });
        a.on_approve_all(|| {
            with_ui(|ui| {
                let mut left = Ok(());
                ui.try_edit(|s| {
                    // What was approved counts, also when not everything fitted.
                    left = s.approve_all();
                    Ok(())
                });
                if let Err(why) = left {
                    ui.toast(why, Tone::Warning, None);
                }
            });
        });
        a.on_dismiss(|host| {
            with_ui(|ui| {
                let before = ui.sites.borrow().clone();
                ui.try_edit(|s| {
                    s.dismiss_discovery(&host);
                    Ok(())
                });
                ui.toast(&format!("Dismissed {host}"), Tone::Off, Some(before));
            });
        });

        a.on_apply(|| with_ui(|ui| ui.send(Cmd::Apply)));
        a.on_discard(|| {
            with_ui(|ui| {
                // The list from before a removal would bring the changes back.
                if ui.undo.borrow().is_some() {
                    ui.clear_toast();
                }
                ui.send(Cmd::Discard);
            });
        });
        a.on_run_test(|| with_ui(Ui::run_test));
        a.on_open_scan(|open| {
            with_ui(|ui| {
                ui.app().set_scan_open(open);
                ui.slide(if open { 1 } else { -1 });
            });
        });
        a.on_run_scan(|| with_ui(Ui::run_scan));
        a.on_run_measure(|| {
            with_ui(|ui| {
                if ui.app().get_can_change() {
                    ui.send(Cmd::Measure);
                }
            });
        });
        a.on_use_method(|i| {
            if let Some((method, ..)) = usize::try_from(i).ok().and_then(|i| text::METHODS.get(i)) {
                with_ui(|ui| ui.send(Cmd::SetMethod(StrategyChoice::Manual(*method))));
            }
        });
        a.on_copy_report(|| with_ui(Ui::copy_report));
        a.on_go_test(|p| with_ui(|ui| ui.go_test(p)));

        a.on_set_autostart(|on| {
            with_ui(|ui| {
                // Windows takes a moment. The switch follows the hand; it goes back if that fails.
                ui.app().set_autostart(on);
                ui.autostarts_sent.set(ui.autostarts_sent.get().wrapping_add(1));
                ui.send(Cmd::SetAutostart(on));
            });
        });
        a.on_set_dark(|dark| {
            let theme = if dark { ThemeChoice::Obsidian } else { ThemeChoice::Paper };
            with_ui(|ui| ui.send(Cmd::SetTheme(theme)));
        });
        a.on_set_check_updates(|on| {
            with_ui(|ui| {
                ui.send(Cmd::SetCheckUpdates(on));
                if !on {
                    ui.app().set_update("".into());
                    // Forgotten with it, or "Up to date" would be said of a newer version.
                    ui.update_checked.set(None);
                    ui.show_update();
                }
            });
        });
        a.on_open_update(|| win::open_page(update::PAGE));
        a.on_later(|| {
            with_ui(|ui| {
                ui.update_hidden.set(true);
                ui.show_update();
            });
        });
        a.on_open_logs(|| with_ui(|ui| win::open_folder(&ui.logs_dir)));
        a.on_full_report(|| {
            with_ui(|ui| {
                ui.send_sites();
                ui.send(Cmd::Diagnose);
            });
        });
        a.on_open_test_page(|page| {
            with_ui(|ui| {
                ui.show_report_state();
                ui.app().set_test_page_open(page);
                ui.slide(if page == SUB_NONE { -1 } else { 1 });
            });
        });
        a.on_read_report(|| with_ui(|ui| ui.with_report(win::open_file)));
        a.on_open_form(|| {
            with_ui(|ui| {
                ui.with_report(|file| {
                    win::reveal(file);
                    win::open_page(REPORT_FORM);
                });
            });
        });
        a.on_undo(|| with_ui(Ui::undo));

        let m = self.panel.global::<Menu>();
        m.on_picked(|kind, i| with_ui(|ui| ui.picked(kind, i as usize)));
        m.on_more(|| with_ui(|ui| ui.show_tab(TAB_NETWORK)));

        let p = &self.panel;
        p.on_dismiss(|| with_ui(Ui::close));
        p.window().on_close_requested(|| {
            with_ui(Ui::close);
            CloseRequestResponse::KeepWindowShown
        });
        p.window().on_winit_window_event(|_, e| {
            if matches!(e, winit::event::WindowEvent::Focused(false)) {
                with_ui(Ui::focus_lost);
            }
            EventResult::Propagate
        });

        let m = &self.menu;
        m.on_chosen(|i| with_ui(|ui| ui.menu_chosen(i)));
        m.on_dismiss(|| with_ui(Ui::close_menu));
        m.window().on_close_requested(|| {
            with_ui(Ui::close_menu);
            CloseRequestResponse::KeepWindowShown
        });
        m.window().on_winit_window_event(|_, e| {
            if matches!(e, winit::event::WindowEvent::Focused(false)) {
                with_ui(Ui::close_menu);
            }
            EventResult::Propagate
        });

        let t = &self.tray;
        t.on_open_panel(|| with_ui(Ui::tray_click));
        t.on_chosen(|i| with_ui(|ui| ui.menu_chosen(i)));
    }

    // ---- windows ----

    fn tray_click(&self) {
        let closed_now = self
            .hidden_at
            .take()
            .is_some_and(|t| t.elapsed() < REOPEN_GUARD);
        if self.app().get_open() {
            self.close();
        } else if !closed_now {
            self.open();
        }
    }

    fn focus_lost(&self) {
        if !self.app().get_open() || self.stay {
            return;
        }
        if self
            .started_at
            .take()
            .is_some_and(|t| t.elapsed() < START_GRACE)
        {
            // Ask once more; from then on it behaves as usual.
            with_hwnd(self.panel.window(), win::to_foreground);
            return;
        }
        self.hidden_at.set(Some(Instant::now()));
        self.close();
    }

    fn open_on_start(&self) {
        self.started_at.set(Some(Instant::now()));
        self.open();
    }

    /// Opens with the small panel.
    fn open(&self) {
        if self.exit_timer.running() {
            return;
        }
        self.apply_theme();
        let a = self.app();
        if !a.get_open() {
            a.set_advanced(false);
            self.move_lights();
        }
        self.panel.invoke_reset();
        a.set_open(true);
        // Before it shows, so it does not jump; and after, because the first `show` sets the size.
        self.place();
        if let Err(e) = self.panel.show() {
            tracing::error!("cannot show the panel: {e}");
            a.set_open(false);
            return;
        }
        self.place();
        with_hwnd(self.panel.window(), |h| {
            win::round_corners(h);
            win::to_foreground(h);
        });
        // The hint is for a connection with a method at work; until there is one again it waits.
        let working = self.view.borrow().as_ref().is_some_and(|v| v.phase == Phase::On(State::Active));
        let missed = self.missed.borrow_mut().take_if(|n| working || *n != Note::Reopen);
        if let Some(note) = missed {
            self.toast_note(&note);
        }
    }

    fn close(&self) {
        self.leave_sites();
        self.clear_toast();
        self.app().set_open(false);
        let _ = self.panel.hide();
    }

    fn apply_theme(&self) {
        let dark = self.dark.unwrap_or_else(|| match self.theme.get() {
            ThemeChoice::System => win::system_dark(),
            ThemeChoice::Obsidian => true,
            ThemeChoice::Paper => false,
        });
        let motion = win::animations();
        for kf in [self.panel.global::<Kf>(), self.menu.global::<Kf>()] {
            kf.set_dark(dark);
            kf.set_motion(motion);
        }
        self.tray.set_dark(win::taskbar_dark());
        win::set_menu_theme(dark);
    }

    /// The two lights of the background go to another pair of corners. No animation: moving them
    /// draws the whole panel anew for every picture, while the page is changing already.
    fn move_lights(&self) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        self.panel.set_light(other_light(self.panel.get_light(), nanos / 100));
    }

    /// Fit the panel to the screen and put it into its corner.
    fn place(&self) {
        self.panel.window().with_winit_window(|w| {
            let (work, monitor) = win::work_area();
            let scale = w.scale_factor();
            let limit = f64::from(work.bottom - work.top) / scale * MAX_PART;
            self.panel.set_limit(limit as f32);
            let px = |v: f32| (f64::from(v) * scale).round() as i32;
            let (x, y) = win::corner(
                &work,
                &monitor,
                px(self.panel.get_fit_width()),
                px(self.panel.get_fit_height()),
                (MARGIN * scale).round() as i32,
            );
            w.set_outer_position(winit::dpi::PhysicalPosition::new(x, y));
        });
    }

    fn open_menu(&self) {
        if self.exit_timer.running() {
            return;
        }
        // The click that closed it may also be the one that asks for it.
        if self.menu_hidden_at.take().is_some_and(|t| t.elapsed() < Duration::from_millis(200)) {
            return;
        }
        self.apply_theme();
        self.menu.invoke_reset();
        let at = win::cursor();
        let place = || {
            self.menu.window().with_winit_window(|w| {
                let (_, monitor) = win::work_area();
                let size = w.outer_size();
                let (x, y) = win::menu_corner(at, &monitor, size.width as i32, size.height as i32);
                w.set_outer_position(winit::dpi::PhysicalPosition::new(x, y));
            });
        };
        place();
        if let Err(e) = self.menu.show() {
            tracing::error!("cannot show the tray menu: {e}");
            return;
        }
        place();
        with_hwnd(self.menu.window(), |h| {
            win::round_corners(h);
            win::to_foreground(h);
        });
    }

    fn close_menu(&self) {
        if self.menu.window().is_visible() {
            self.menu_hidden_at.set(Some(Instant::now()));
            let _ = self.menu.hide();
        }
    }

    fn menu_chosen(&self, i: i32) {
        self.close_menu();
        match i {
            0 => {
                let action = self.app().get_action();
                self.act(action);
            }
            1 => self.open(),
            2 => {
                self.open();
                self.show_tab(TAB_TEST);
                self.run_test();
            }
            _ => self.exit(),
        }
    }

    // ---- pages ----

    fn slide(&self, direction: i32) {
        let a = self.app();
        a.set_pane_direction(direction);
        a.set_pane_serial(a.get_pane_serial().wrapping_add(1));
    }

    fn show_tab(&self, tab: i32) {
        let a = self.app();
        let from = a.get_tab();
        if a.get_advanced() {
            if from == tab {
                if tab == TAB_SITES && a.get_detail() {
                    self.open_site(None, -1);
                }
                if tab == TAB_NETWORK && a.get_scan_open() {
                    a.set_scan_open(false);
                    self.slide(-1);
                }
                if tab == TAB_TEST && a.get_test_page_open() != SUB_NONE {
                    a.set_test_page_open(SUB_NONE);
                    self.slide(-1);
                }
                return;
            }
            if from == TAB_SITES {
                self.leave_sites();
            }
            self.slide((tab - from).signum());
        } else {
            self.slide(0);
        }
        if !a.get_toast_undo() {
            // It would lie over the head of the new page.
            self.clear_toast();
        }
        a.set_tab(tab);
        a.set_scan_open(false);
        a.set_test_page_open(SUB_NONE);
        if !a.get_advanced() {
            a.set_advanced(true);
            self.move_lights();
            self.place();
        }
    }

    fn show_compact(&self) {
        self.leave_sites();
        if self.app().get_advanced() {
            self.app().set_advanced(false);
            self.move_lights();
        }
        self.place();
    }

    fn follow(&self) {
        let jump = self.view.borrow().as_ref().map(|v| text::face(v).jump);
        match jump {
            Some(text::Jump::Inspect(id)) => {
                self.show_tab(TAB_SITES);
                self.open_site(Some(id), 0);
            }
            Some(text::Jump::Sites) => self.show_tab(TAB_SITES),
            Some(text::Jump::Test) => self.show_tab(TAB_TEST),
            Some(text::Jump::None) | None => {}
        }
    }

    // ---- commands ----

    fn send(&self, cmd: Cmd) {
        let sent = self.ctl.borrow().as_ref().is_some_and(|c| c.send(cmd));
        if !sent {
            self.crashed();
        }
    }

    /// The worker is gone; its supervisor and the engine went with it.
    fn crashed(&self) {
        // What moved ahead of the worker goes back to what it last told: nobody will act on it.
        if let Some(v) = self.view.borrow_mut().take() {
            self.app().set_autostart(v.autostart);
            *self.sites.borrow_mut() = v.sites;
        }
        self.clear_toast();
        self.show_face(&text::Face {
            tone: text::Tone::Error,
            title: "Something went wrong",
            subtitle: "Everything is disconnected. Quit the app from its tray menu and start it again.".to_owned(),
            status: "The logs have the details".to_owned(),
            jump: text::Jump::None,
            action: text::Action::None,
            action_text: "Connect",
            primary: false,
            calm: false,
        });
        let a = self.app();
        a.set_busy(false);
        a.set_waiting("".into());
        a.set_applying(false);
        a.set_waiting_for(WaitingFor::default());
        a.set_can_change(false);
        a.set_can_retry(false);
        a.set_can_give_up(false);
        a.set_testing(false);
        a.set_scanning(false);
        a.set_measuring(false);
        a.set_reporting(false);
        self.menu.set_can_test(false);
        self.tray.set_can_test(false);
        self.show_sites();
    }

    fn act(&self, action: Action) {
        self.quiet_start.set(false);
        match action {
            Action::None => {}
            Action::Connect => {
                self.send_sites();
                self.send(Cmd::Connect);
            }
            Action::Disconnect => self.send(Cmd::Disconnect),
            Action::Retry => self.send(Cmd::Retry),
            Action::Cancel => {
                if let Some(c) = &*self.ctl.borrow() {
                    c.cancel_diag();
                }
            }
        }
    }

    fn run_test(&self) {
        if self.app().get_can_change() {
            self.send_sites();
            self.test_page.set(0);
            self.send(Cmd::Test);
        }
    }

    fn run_scan(&self) {
        if self.app().get_can_change() {
            self.send_sites();
            self.send(Cmd::ScanMethods);
        }
    }

    fn picked(&self, kind: MenuKind, i: usize) {
        match kind {
            MenuKind::None => {}
            MenuKind::Method => {
                let choice = match i.checked_sub(1) {
                    None => Some(StrategyChoice::Auto),
                    Some(i) => text::METHODS.get(i).map(|(s, ..)| StrategyChoice::Manual(*s)),
                };
                if let Some(choice) = choice {
                    self.send(Cmd::SetMethod(choice));
                }
            }
            MenuKind::Dns => {
                let Some(choice) = DNS_ROWS.get(i).cloned() else {
                    return;
                };
                let custom = matches!(choice, DnsChoice::Custom(_));
                self.app().set_custom_dns_open(custom);
                if !custom {
                    self.send(Cmd::SetDns(choice));
                    return;
                }
                let known = self.view.borrow().as_ref().and_then(|v| v.custom_dns.clone());
                match known {
                    Some(url) => self.send(Cmd::SetDns(DnsChoice::Custom(url))),
                    // Nothing to use yet: the address is typed on the Network page.
                    None => self.show_tab(TAB_NETWORK),
                }
            }
            MenuKind::Profile => {
                let name = self.view.borrow().as_ref().and_then(|v| v.profiles.get(i).cloned());
                if let Some(name) = name {
                    self.send(Cmd::UseProfile(name));
                }
            }
            MenuKind::Isp => {
                if let Some((_, stored)) = text::ISPS.get(i) {
                    self.send(Cmd::SetIsp(stored.map_or(IspChoice::Auto, |n| IspChoice::Manual(n.to_owned()))));
                }
            }
        }
    }

    fn copy_report(&self) {
        let report = self.view.borrow().as_ref().map(|v| {
            let mut cfg = Config {
                sites: v.running().sites.clone(),
                ..Config::default()
            };
            cfg.apply_network_settings(v.running().network.clone());
            let code = crate::report_code::load_or_create(&self.code_file);
            compare::report(
                &cfg,
                v.comparison.as_deref(),
                v.method_scan.as_deref(),
                self.app().get_speed_offered().then_some(v.speed.as_deref()),
                text::face(v).title,
                &platform::windows_version(),
                code.as_deref(),
            )
        });
        let Some(report) = report else {
            return;
        };
        let mut done = Err(anyhow::anyhow!("no window"));
        with_hwnd(self.panel.window(), |h| done = win::copy_text(h, &report));
        match done {
            Ok(()) => self.toast("Summary copied. Your own sites are numbered, not named.", Tone::Good, None),
            Err(e) => {
                tracing::warn!("cannot copy the report: {e:#}");
                self.toast("The summary could not be copied. Try again.", Tone::Error, None);
            }
        }
    }

    // ---- send report ----

    /// Keep the report that was just made. On the page that sends it the user opens it by hand.
    fn report_ready(&self, path: PathBuf) {
        let sending = self.app().get_open() && self.app().get_test_page_open() == SUB_SEND;
        if !sending {
            win::reveal(&path);
        }
        // The Scan the panel shows is the one the report was given.
        let scan = self.view.borrow().as_ref().and_then(|v| v.method_scan.as_ref().map(|s| s.at));
        *self.made.borrow_mut() = Some(Made { path, at: Instant::now(), scan });
        self.show_report_state();
    }

    fn show_report_state(&self) {
        let scan = self.view.borrow().as_ref().and_then(|v| v.method_scan.as_ref().map(|s| s.at));
        let made = self.made.borrow();
        let (line, there) = text::report_state(made.as_ref().map(|m| (m.at.elapsed(), m.scan)), scan);
        self.app().set_report_line(line.into());
        self.app().set_report_made(there);
    }

    fn with_report(&self, f: impl FnOnce(&std::path::Path)) {
        // Deleted by hand meanwhile.
        self.made.borrow_mut().take_if(|m| !m.path.is_file());
        match &*self.made.borrow() {
            Some(m) => f(&m.path),
            None => self.toast("The report file is gone. Make a new one.", Tone::Warning, None),
        }
        self.show_report_state();
    }

    // ---- short messages ----

    fn toast_note(&self, note: &Note) {
        self.toast(&text::note(note), text::note_tone(note).into(), None);
        if *note == Note::Reopen {
            self.toast_timer.set_interval(TOAST_TIME_LONG);
        }
    }

    /// Show a message for a moment. `undo` is the list to go back to when the user wants that.
    fn toast(&self, message: &str, tone: Tone, undo: Option<Vec<Site>>) {
        let a = self.app();
        a.set_toast(message.into());
        a.set_toast_tone(tone);
        a.set_toast_undo(undo.is_some());
        *self.undo.borrow_mut() = undo;
        self.toast_timer.start(slint::TimerMode::SingleShot, TOAST_TIME, || {
            with_ui(Ui::clear_toast);
        });
    }

    fn clear_toast(&self) {
        self.toast_timer.stop();
        self.app().set_toast("".into());
        self.undo.borrow_mut().take();
    }

    fn undo(&self) {
        if !self.app().get_can_change() {
            return;
        }
        let before = self.undo.borrow_mut().take();
        self.clear_toast();
        if let Some(before) = before {
            *self.sites.borrow_mut() = before;
            self.sites_edited();
        }
    }

    // ---- my sites ----

    /// Returns whether the text was accepted.
    fn add_site(&self, title: &str, host: &str) -> bool {
        if !self.app().get_can_change() {
            return false;
        }
        let added = sites::add(&mut self.sites.borrow_mut(), host);
        match added {
            Ok(i) => {
                let name = {
                    let mut sites = self.sites.borrow_mut();
                    if !title.trim().is_empty() {
                        sites[i].set_label(title);
                    }
                    sites[i].title().to_owned()
                };
                self.app().set_search_text("".into());
                self.sites_page.set(i / SITE_ROWS);
                self.sites_edited();
                self.toast(&format!("{name} is on the list"), Tone::Good, None);
                true
            }
            Err(why) => {
                self.toast(why, Tone::Warning, None);
                false
            }
        }
    }

    fn remove_site(&self, i: usize) {
        let before = self.sites.borrow().clone();
        if i >= before.len() {
            return;
        }
        let gone = self.sites.borrow_mut().remove(i);
        self.sites_edited();
        self.toast(&format!("{} removed", gone.title()), Tone::Error, Some(before));
    }

    fn edit(&self, i: usize, f: impl FnOnce(&mut Site)) {
        if let Some(site) = self.sites.borrow_mut().get_mut(i) {
            f(site);
        }
        self.sites_edited();
    }

    /// Change the open site, or say why that is not possible.
    fn try_edit(&self, f: impl FnOnce(&mut Site) -> Result<(), &'static str>) -> bool {
        if !self.app().get_can_change() {
            return false;
        }
        let done = {
            let id = self.selected.borrow();
            let mut sites = self.sites.borrow_mut();
            match sites.iter_mut().find(|s| Some(s.id()) == *id) {
                Some(site) => f(site),
                None => return false,
            }
        };
        match done {
            Ok(()) => self.sites_edited(),
            Err(why) => self.toast(why, Tone::Warning, None),
        }
        done.is_ok()
    }

    fn sites_edited(&self) {
        // Going back to the list from before the last removal would lose this change.
        if self.undo.borrow_mut().take().is_some() {
            self.app().set_toast_undo(false);
        }
        self.sites_changed.set(true);
        self.send_sites();
    }

    /// Show one site, or the list for `None`.
    fn open_site(&self, id: Option<SiteId>, direction: i32) {
        let a = self.app();
        a.set_editing("".into());
        a.set_address_edit(false);
        a.set_removing(false);
        a.set_adding(false);
        *self.selected.borrow_mut() = id;
        self.address_page.set(0);
        self.slide(direction);
        self.show_sites();
    }

    /// The user turns to something else: their changes count from now on.
    fn leave_sites(&self) {
        self.send_sites();
        let a = self.app();
        a.set_editing("".into());
        a.set_address_edit(false);
        a.set_removing(false);
        a.set_adding(false);
        if self.selected.borrow_mut().take().is_some() || !a.get_search_text().is_empty() {
            a.set_search_text("".into());
            self.show_sites();
        }
    }

    fn send_sites(&self) {
        if self.sites_changed.replace(false) {
            let sites = self.sites.borrow().clone();
            self.lists_sent.set(self.lists_sent.get().wrapping_add(1));
            self.send(Cmd::SetSites(sites));
            self.show_sites();
        }
    }

    fn go_sites(&self, page: i32) {
        let from = self.sites_page.get();
        self.sites_page.set(page.max(0) as usize);
        self.show_sites();
        let a = self.app();
        a.set_sites_direction((self.sites_page.get() as i32 - from as i32).signum());
        if self.sites_page.get() != from {
            a.set_sites_serial(a.get_sites_serial().wrapping_add(1));
        }
    }

    fn go_addresses(&self, page: i32) {
        let from = self.address_page.get();
        self.address_page.set(page.max(0) as usize);
        self.app().set_editing("".into());
        self.show_sites();
        let a = self.app();
        a.set_addresses_direction((self.address_page.get() as i32 - from as i32).signum());
        if self.address_page.get() != from {
            a.set_addresses_serial(a.get_addresses_serial().wrapping_add(1));
        }
    }

    fn show_sites(&self) {
        let a = self.app();
        let view = self.view.borrow();
        let none: Vec<SiteResult> = Vec::new();
        let results = view.as_ref().map_or(&none, |v| &v.results);
        let index = text::ResultIndex::new(results);
        let sites = self.sites.borrow();
        let waits: &[SiteId] = view.as_ref().map_or(&[], |v| &v.waiting.sites);
        let row = |i: usize, site: &Site| {
            let (letter, category) = face_of(site);
            let waiting = waits.contains(&site.id());
            let (status, tone) = if waiting { (text::WAITS, text::Tone::Off) } else { index.label(site) };
            SiteRow {
                index: i as i32,
                title: site.title().into(),
                letter,
                category,
                review: site.discovery_candidates().len() as i32,
                addresses: site.addresses().len().to_string().into(),
                status: status.into(),
                tone: tone.into(),
                on: site.enabled(),
                waiting,
            }
        };

        let query = a.get_search_text();
        let hits: Vec<(usize, &Site)> = sites.iter().enumerate().filter(|(_, s)| s.matches(&query)).collect();
        let last = pages(hits.len(), SITE_ROWS) - 1;
        self.sites_page.set(self.sites_page.get().min(last));
        let page = self.sites_page.get();
        sync(
            &self.site_rows,
            hits.iter().skip(page * SITE_ROWS).take(SITE_ROWS).map(|(i, s)| row(*i, s)).collect(),
        );
        a.set_sites_page(page as i32);
        a.set_sites_pages(last as i32 + 1);
        a.set_searching(!query.trim().is_empty());
        let enabled = sites.iter().filter(|s| s.enabled()).count();
        let count = if sites.len() == 1 { "1 site".to_owned() } else { format!("{} sites", sites.len()) };
        a.set_sites_summary(format!("{count} · {enabled} enabled").into());
        a.set_sites_note(
            if waits.is_empty() {
                "Catalogue updates keep your switches and your own addresses."
            } else {
                "Press Apply above to use the marked changes."
            }
            .into(),
        );

        let id = self.selected.borrow().clone();
        let open = id.and_then(|id| sites.iter().enumerate().find(|(_, s)| s.id() == id));
        a.set_detail(open.is_some());
        let Some((i, site)) = open else {
            // The line on top is for the open site; it would stay after "Back".
            a.set_discovering(false);
            return;
        };
        let mut all = site.addresses();
        // The user's own first: a few among dozens of the catalogue.
        all.sort_by_key(|a| a.source == sites::AddressSource::Catalogue);
        let rows = if site.discovery_candidates().is_empty() { ADDRESS_ROWS } else { ADDRESS_ROWS_REVIEW };
        a.set_address_rows(rows as i32 / 2);
        a.set_removed_count(site.removed_count() as i32);
        a.set_added_count(all.iter().filter(|a| a.source != sites::AddressSource::Catalogue).count() as i32);
        let last = pages(all.len(), rows) - 1;
        self.address_page.set(self.address_page.get().min(last));
        let page = self.address_page.get();
        let on = all.iter().filter(|a| a.on).count();
        let shown = row(i, site);
        a.set_site_summary(format!("{on}/{} addresses active · {}", all.len(), shown.status).into());
        a.set_site(shown);
        a.set_addresses_page(page as i32);
        a.set_addresses_pages(last as i32 + 1);
        sync(
            &self.address_rows,
            all.into_iter()
                .skip(page * rows)
                .take(rows)
                .map(|x| AddressRow {
                    kind: match x.source {
                        sites::AddressSource::Catalogue => "Catalogue",
                        sites::AddressSource::Custom => "Custom",
                        sites::AddressSource::Discovered => "Discovered",
                    }
                    .into(),
                    custom: x.source != sites::AddressSource::Catalogue,
                    editable: x.editable(),
                    removable: x.removable,
                    on: x.on,
                    host: x.host.into(),
                })
                .collect(),
        );
        let found = site.discovery_candidates();
        a.set_candidate_count(found.len() as i32);
        a.set_candidates(strings(found.iter().take(CANDIDATES).map(|c| c.host.as_str())));
        a.set_discovering(view.as_ref().is_some_and(|v| v.discovering.as_ref() == Some(&site.id())));
    }

    // ---- updates ----

    /// Ask GitHub when that is wanted and the last answer is old. Failures are tried again later.
    fn look_for_update(&self) {
        let wanted = self.view.borrow().as_ref().is_some_and(|v| v.preferences.auto_check_updates);
        let fresh = self.update_checked.get().is_some_and(|t| t.elapsed() < UPDATE_AGE);
        if !wanted || fresh || self.update_asking.get() {
            return;
        }
        let check = Arc::clone(&self.check_update);
        let started = std::thread::Builder::new()
            .name("karasu-update".into())
            .spawn(move || {
                let found = check();
                let _ = slint::invoke_from_event_loop(move || with_ui(|ui| ui.update_answer(found)));
            });
        self.update_asking.set(started.is_ok());
    }

    fn update_answer(&self, found: Result<Option<String>>) {
        self.update_asking.set(false);
        match found {
            Ok(version) => {
                // An answer nobody wants any more counts for nothing.
                if self.view.borrow().as_ref().is_some_and(|v| v.preferences.auto_check_updates) {
                    self.update_checked.set(Some(Instant::now()));
                    self.app().set_update(version.unwrap_or_default().into());
                }
            }
            Err(e) => tracing::debug!("no answer about updates: {e:#}"),
        }
        self.show_update();
    }

    fn show_update(&self) {
        let a = self.app();
        let version = a.get_update();
        a.set_update_strip(!version.is_empty() && !self.update_hidden.get());
        a.set_update_detail(
            if !version.is_empty() {
                format!("v{version} is available")
            } else if self.update_checked.get().is_some() {
                format!("Up to date · v{}", env!("CARGO_PKG_VERSION"))
            } else {
                format!("v{}", env!("CARGO_PKG_VERSION"))
            }
            .into(),
        );
        if a.get_open() {
            self.place();
        }
    }

    /// Stop everything first, then quit; [`EXIT_LIMIT`] is the fallback.
    fn exit(&self) {
        if self.exit_timer.running() {
            return;
        }
        tracing::info!("exit requested");
        self.close();
        self.tray.set_status("Exiting".into());
        self.tray.set_can_act(false);
        self.tray.set_can_test(false);
        self.exit_timer
            .start(slint::TimerMode::SingleShot, EXIT_LIMIT, || {
                tracing::error!("the engine did not stop in time; leaving anyway");
                let _ = slint::quit_event_loop();
            });
        let sent = self
            .ctl
            .borrow()
            .as_ref()
            .is_some_and(|c| c.send(Cmd::Exit));
        if !sent {
            let _ = slint::quit_event_loop();
        }
    }

    // ---- events from the worker ----

    fn on_event(&self, event: Event) {
        let exiting = self.exit_timer.running();
        match event {
            Event::Crashed if !exiting => self.crashed(),
            Event::Stopped | Event::Crashed => {
                let _ = slint::quit_event_loop();
            }
            Event::Changed(view) if !exiting => self.show(*view),
            Event::Report(path) if !exiting => self.report_ready(path),
            Event::Changed(_) | Event::Report(_) => {}
        }
    }

    fn show(&self, v: View) {
        let first = self.view.borrow().is_none();
        if self.theme.replace(v.preferences.theme) != v.preferences.theme || first {
            self.apply_theme();
        }
        let news = self
            .view
            .borrow()
            .as_ref()
            .is_some_and(|old| old.note_count != v.note_count);
        let check_again = v.preferences.auto_check_updates
            && self.view.borrow().as_ref().is_some_and(|old| !old.preferences.auto_check_updates);
        // During a test the worker still shows the list from before it.
        if !self.sites_changed.get() && v.lists_taken == self.lists_sent.get() {
            self.sites.borrow_mut().clone_from(&v.sites);
        }
        self.show_face(&text::face(&v));
        self.show_connection(&v);
        self.show_network(&v);
        self.show_test(&v);
        self.show_scan(&v);
        self.show_speed(&v);
        let note = v.note.clone().filter(|_| news);
        // Started with Windows, and the network never came: without a word nobody would notice.
        let unseen = v.phase == Phase::InternetLost && self.quiet_start.get();
        if unseen || matches!(v.phase, Phase::On(State::Active | State::NotBlocked | State::NoneWorks)) {
            self.quiet_start.set(false);
        }
        if connection_over(&v.phase) {
            self.missed.borrow_mut().take_if(|n| *n == Note::Reopen);
        }
        let unwanted = !v.preferences.auto_check_updates;
        *self.view.borrow_mut() = Some(v);
        // An answer that came between the click and this view was taken for a wanted one.
        if unwanted && (self.update_checked.take().is_some() || !self.app().get_update().is_empty()) {
            self.app().set_update("".into());
            self.show_update();
        }
        // Switched on again: ask now, not at the next look.
        if check_again {
            self.look_for_update();
        }
        if unseen && !self.app().get_open() {
            self.open_on_start();
        }
        self.show_report_state();
        self.show_sites();
        if first {
            self.show_update();
            self.update_timer
                .start(slint::TimerMode::SingleShot, self.first_check, || {
                    with_ui(|ui| {
                        ui.look_for_update();
                        ui.update_timer.start(slint::TimerMode::Repeated, UPDATE_POLL, || {
                            with_ui(Ui::look_for_update);
                        });
                    });
                });
        }
        if let Some(note) = note {
            if self.app().get_open() {
                self.toast_note(&note);
            } else {
                keep_missed(&mut self.missed.borrow_mut(), note);
            }
        }
    }

    /// The state of the connection, on the panel, in the tray and in its menu.
    fn show_face(&self, f: &text::Face) {
        for a in [self.app(), self.menu.global::<App>()] {
            a.set_tone(f.tone.into());
            a.set_title(f.title.into());
            a.set_subtitle(f.subtitle.as_str().into());
            a.set_status(f.status.as_str().into());
            a.set_action(f.action.into());
            a.set_action_text(f.action_text.into());
            a.set_action_primary(f.primary);
            a.set_calm_ring(f.calm);
            a.set_jump(match f.jump {
                text::Jump::None => Jump::None,
                text::Jump::Inspect(_) => Jump::Inspect,
                text::Jump::Test => Jump::Test,
                text::Jump::Sites => Jump::Sites,
            });
        }
        self.tray.set_status(f.title.into());
        self.tray.set_tone(f.tone.into());
        self.tray.set_action_text(f.action_text.into());
        self.tray.set_can_act(f.action != text::Action::None);
    }

    fn show_connection(&self, v: &View) {
        let a = self.app();
        let testing = matches!(v.phase, Phase::Testing(_));
        let scanning = matches!(v.phase, Phase::Scanning(_));
        let measuring = matches!(v.phase, Phase::Measuring(_));
        let reporting = matches!(v.phase, Phase::Diag { .. });
        let leaving = v.phase == Phase::Stopping { restart: false };
        a.set_busy(testing || scanning || measuring || reporting || leaving
            || matches!(v.phase, Phase::Stopping { .. }
                | Phase::On(State::Starting | State::Searching | State::Reconnecting | State::Waiting)));
        a.set_testing(testing);
        a.set_scanning(scanning);
        a.set_measuring(measuring);
        a.set_reporting(reporting);
        let free = !(testing || scanning || measuring || reporting || leaving);
        a.set_can_change(free);
        a.set_waiting(text::waiting(v).into());
        a.set_applying(v.applying);
        a.set_waiting_for(WaitingFor {
            mode: v.waiting.mode,
            method: v.waiting.method,
            isp: v.waiting.isp,
            dns: v.waiting.dns,
            quic: v.waiting.quic,
            udp: v.waiting.udp,
            sites: !v.waiting.sites.is_empty(),
        });
        self.menu.set_can_test(free);
        self.tray.set_can_test(free);
        a.set_can_give_up(matches!(v.phase, Phase::On(State::Failed(_))));
        // Also when a site stayed closed: until a day has passed the app does not look again.
        let closed = v
            .results
            .iter()
            .any(|r| matches!(r.state, SiteState::NotOpened | SiteState::Partial));
        a.set_can_retry(match v.phase {
            Phase::On(State::NoneWorks) => true,
            Phase::On(State::Active) => closed && v.running().network.strategy == StrategyChoice::Auto,
            _ => false,
        });
        if v.autostart_taken == self.autostarts_sent.get() {
            a.set_autostart(v.autostart);
        }
        a.set_check_updates(v.preferences.auto_check_updates);

        let used = v.running();
        let t = text::tally(&used);
        let judged = t.total > 0 && t.unchecked < t.total;
        let enabled = used.sites.iter().filter(|s| s.enabled()).count();
        a.set_sites_value(if judged {
            format!("{} / {} OK", t.open, t.total)
        } else if v.sites.is_empty() {
            "None".to_owned()
        } else {
            format!("{enabled} on")
        }
        .into());
        a.set_sites_tone(match judged {
            true if t.closed.is_empty() => Tone::Good,
            true => Tone::Warning,
            false => Tone::Off,
        });
        self.menu.set_profile(v.active_profile.as_str().into());
        let mut parts = Vec::new();
        if judged {
            parts.push(format!("{}/{} sites", t.open, t.total));
        }
        if let monitor::PacketActivity::Dpi(s) = v.runtime.packets {
            parts.push(text::strategy_name(s).to_owned());
        }
        if let monitor::DnsActivity::Ready { latency_ms, .. } = v.runtime.dns {
            parts.push(format!("{latency_ms} ms"));
        }
        self.menu.set_summary(if parts.is_empty() {
            text::face(v).status.into()
        } else {
            parts.join(" · ").into()
        });
    }

    fn show_network(&self, v: &View) {
        let a = self.app();
        a.set_general(v.network.mode == Mode::General);
        a.set_quic(v.network.quic_block);
        a.set_udp(v.network.udp_fake);

        let (detail, note, tone) = text::method_state(v);
        a.set_method_value(text::method_name(v.network.strategy).into());
        a.set_method_detail(detail.into());
        a.set_method_note(note.into());
        a.set_method_tone(tone.into());
        a.set_method(match v.network.strategy {
            StrategyChoice::Auto => 0,
            StrategyChoice::Manual(s) => text::METHODS
                .iter()
                .position(|(id, ..)| *id == s)
                .map_or(-1, |i| i as i32 + 1),
        });

        let (detail, tone) = text::dns_state(v);
        a.set_dns_value(text::dns_name(&v.network.dns).into());
        a.set_dns_detail(detail.into());
        a.set_dns_tone(tone.into());
        a.set_dns_quiet(v.runtime.dns_quiet);
        a.set_dns_note(match &v.network.dns {
            _ if v.runtime.dns_quiet => crate::health::QUIET,
            DnsChoice::Auto => text::DNS_AUTO,
            _ => "",
        }
        .into());
        let custom = matches!(v.network.dns, DnsChoice::Custom(_));
        let row = DNS_ROWS
            .iter()
            .position(|d| *d == v.network.dns || custom && matches!(d, DnsChoice::Custom(_)));
        a.set_dns(row.map_or(-1, |i| i as i32));
        let changed = self.view.borrow().as_ref().is_none_or(|old| old.network.dns != v.network.dns);
        if changed {
            a.set_custom_dns_open(custom);
        }
        // Only a new address: the user may be typing.
        let known = v.custom_dns.as_deref().unwrap_or_default();
        if a.get_custom_dns() != known {
            a.set_custom_dns(known.into());
        }

        a.set_profiles(strings(v.profiles.iter().map(String::as_str)));
        a.set_profile(v.profiles.iter().position(|p| *p == v.active_profile).map_or(-1, |i| i as i32));
        a.set_profile_name(v.active_profile.as_str().into());
        a.set_profile_changed(v.profile_changed);
        a.set_profile_fixed(v.active_profile == DEFAULT_PROFILE);
        a.set_auto_profile(v.auto_profile);
        let network = v.link.map_or("", text::link_name);
        a.set_network_name(network.into());
        a.set_profile_detail(if v.profile_changed {
            "Edited · Save it under Manage".to_owned()
        } else if !v.auto_profile {
            "Chosen by hand".to_owned()
        } else if network.is_empty() {
            "Follows the network".to_owned()
        } else {
            format!("Follows the network · {network}")
        }
        .into());

        let isp = text::isp_index(&v.network.isp);
        let mut names: Vec<&str> = text::ISPS.iter().map(|(name, _)| *name).collect();
        // One the list does not offer keeps its own row.
        if let (None, IspChoice::Manual(name)) = (isp, &v.network.isp) {
            names.push(name);
        }
        let isp = isp.unwrap_or(text::ISPS.len());
        a.set_isp(isp as i32);
        a.set_isp_name(names[isp].into());
        a.set_isps(strings(names));
    }

    // ---- scan of the methods ----

    fn show_scan(&self, v: &View) {
        let a = self.app();
        let scan = v.method_scan.as_deref();
        let running = match &v.phase {
            Phase::Scanning(at) => Some(at),
            _ => None,
        };
        a.set_scan_line(match (running, scan) {
            (Some(at), _) => text::scan_step(at),
            (None, Some(s)) => text::scan_result(s),
            (None, None) => "Tries every method on your enabled sites".to_owned(),
        }
        .into());
        a.set_scan_progress(running.map_or(0.0, |at| (at.step - 1) as f32 / at.total as f32));
        let best = scan.filter(|_| running.is_none()).and_then(MethodScan::best);
        let mut rows = vec![scan_row(-1, "Without a method", scan, scan.map(|s| &s.without[..]), false)];
        for (i, (method, name, _)) in text::METHODS.iter().enumerate() {
            let row = scan.and_then(|s| s.rows.iter().find(|r| r.method == *method));
            rows.push(ScanRow {
                running: running.is_some_and(|at| at.doing == Doing::Method(*method)),
                best: best == Some(*method),
                chosen: v.network.strategy == StrategyChoice::Manual(*method),
                ..scan_row(i as i32, name, scan, row.map(|r| &r.rounds[..]), row.is_some_and(|r| r.disturbs))
            });
        }
        rows[0].running = running.is_some_and(|at| at.doing == Doing::Without);
        sync(&self.scan_rows, rows);
        let (title, detail) = scan_box(scan, running.is_some_and(|at| at.doing == Doing::Asking));
        a.set_scan_box(title.into());
        a.set_scan_box_detail(detail.into());
    }

    // ---- measure my Internet ----

    fn show_speed(&self, v: &View) {
        let a = self.app();
        let s = v.speed.as_deref();
        let running = match &v.phase {
            Phase::Measuring(at) => Some(at),
            _ => None,
        };
        a.set_speed_line(match (running, s) {
            (Some(at), _) => text::measure_step(at),
            (None, Some(speed::Speed { end: speed::End::Off, .. })) => "Switched off at the moment".to_owned(),
            (None, Some(_)) => "Without the app, and with it".to_owned(),
            (None, None) => "Speed, delay and lost tries".to_owned(),
        }
        .into());
        a.set_speed_progress(running.map_or(0.0, |at| (at.step - 1) as f32 / at.total as f32));
        a.set_speed_rows(ModelRc::new(VecModel::from_iter(speed_rows(s, running))));
        let ended = s.filter(|_| running.is_none());
        a.set_speed_result(ended.map_or_else(String::new, speed::Speed::sentence).into());
        a.set_speed_about(match ended {
            Some(speed::Speed { end: speed::End::Engine(m), .. }) => text::explain_failure(m),
            Some(s) => text::measure_about(s),
            None => String::new(),
        }
        .into());
        a.set_speed_offer(text::measure_offer().into());
    }

    // ---- connection test ----

    fn go_test(&self, page: i32) {
        let from = self.test_page.get();
        self.test_page.set(page.max(0) as usize);
        let view = self.view.borrow();
        if let Some(v) = view.as_ref() {
            self.show_test(v);
        }
        let a = self.app();
        a.set_test_direction((self.test_page.get() as i32 - from as i32).signum());
        if self.test_page.get() != from {
            a.set_test_serial(a.get_test_serial().wrapping_add(1));
        }
    }

    fn show_test(&self, v: &View) {
        let a = self.app();
        let c = v.comparison.as_deref();
        let running = match v.phase {
            Phase::Testing(stage) => Some(stage),
            _ => None,
        };
        a.set_test_subtitle(match running {
            Some(s) => format!("Running stage {}/3: {}…", s.index() + 1, s.name()),
            None => match v.phase {
                Phase::Diag { step, total } => format!("Creating the full report, step {step} of {total}…"),
                _ => test_remark(v),
            },
        }
        .into());
        let best = c.filter(|_| running.is_none()).and_then(best_stage);
        let cards = Stage::ALL.map(|s| stage_card(s, c, running, best));
        a.set_stages(ModelRc::new(VecModel::from_iter(cards)));

        let (line, word, tone) = internet(v);
        let note = engine_failure(v).unwrap_or_default();
        let wide = !note.is_empty() || line.chars().count() > HALF_CARD;
        let on_page = if wide { TEST_ROWS_WIDE } else { TEST_ROWS };
        a.set_test_wide(wide);
        a.set_test_lines(on_page as i32);
        a.set_internet(line.into());
        a.set_internet_word(word.into());
        a.set_internet_tone(tone);
        a.set_test_note(note.into());

        let count = c.map_or(0, |c| c.sites.len());
        let last = pages(count, on_page) - 1;
        self.test_page.set(self.test_page.get().min(last));
        let page = self.test_page.get();
        a.set_test_page(page as i32);
        a.set_test_pages(last as i32 + 1);
        let rows = c.into_iter().flat_map(|c| {
            (page * on_page..count.min((page + 1) * on_page)).map(|i| TestRow {
                site: v
                    .sites
                    .iter()
                    .find(|s| s.id() == c.sites[i].id)
                    .map_or(c.sites[i].name.as_str(), Site::title)
                    .into(),
                cells: ModelRc::new(VecModel::from_iter(Stage::ALL.map(|s| test_cell(c, s, i)))),
            })
        });
        a.set_test_rows(ModelRc::new(VecModel::from_iter(rows)));

        let (health, word, tone) = health(v);
        a.set_health(health.into());
        a.set_health_word(word.into());
        a.set_health_tone(tone);

        let (value, detail, tone) = match (running, c) {
            (Some(s), _) => ("Testing…".to_owned(), format!("Stage {} of 3", s.index() + 1), Tone::Busy),
            (None, Some(c)) if c.engine_error.is_some() => (error_name(c.engine_error.as_deref()), "3-stage compare".to_owned(), Tone::Error),
            (None, Some(c)) => {
                let (value, tone) = last_result(c);
                (value, "3-stage compare".to_owned(), tone)
            }
            (None, None) => match &v.phase {
                Phase::On(State::Failed(m)) => (error_name(Some(m)), "3-stage compare".to_owned(), Tone::Error),
                _ => ("Not run yet".to_owned(), "3-stage compare".to_owned(), Tone::Off),
            },
        };
        a.set_test_value(value.into());
        a.set_test_detail(detail.into());
        a.set_test_tone(tone);
    }
}

/// One line of the Scan's table. `rounds`: `None` or empty while nothing was measured.
fn scan_row(index: i32, name: &str, scan: Option<&MethodScan>, rounds: Option<&[Round]>, disturbs: bool) -> ScanRow {
    let none = || TestCell { text: "–".into(), tone: Tone::Off };
    let mut row = ScanRow {
        index,
        name: name.into(),
        small: none(),
        browser: none(),
        time: "–".into(),
        again: none(),
        running: false,
        best: false,
        chosen: false,
        can_use: false,
    };
    let (Some(scan), Some(rounds)) = (scan, rounds.filter(|r| !r.is_empty())) else {
        return row;
    };
    let all = scan.reachable();
    let cell = |size| {
        let n = scan.opened(rounds, size);
        let (text, tone) = match (n.always, n.sometimes) {
            _ if all == 0 => ("–".to_owned(), Tone::Off),
            (always, 0) => (format!("{always} / {all}"), if always == all { Tone::Good } else if always > 0 { Tone::Warning } else { Tone::Off }),
            // Not the same in both rounds.
            (always, more) => (format!("{always}–{} / {all}", always + more), Tone::Warning),
        };
        TestCell { text: text.into(), tone }
    };
    (row.small, row.browser) = (cell(Size::Small), cell(Size::Large));
    if disturbs {
        row.browser = TestCell { text: "Harmful".into(), tone: Tone::Error };
    }
    if let Some(ms) = scan.ms(rounds) {
        row.time = format!("{ms} ms").into();
        let (again, of) = rounds.iter().fold((0, 0), |(a, c), r| (a + r.again, c + r.connections));
        if let Some(percent) = (100 * again).checked_div(of) {
            row.again = TestCell { text: format!("{percent}%").into(), tone: if percent >= 10 { Tone::Warning } else { Tone::Off } };
        }
        row.can_use = index >= 0 && !disturbs && scan.end != End::Running;
    }
    row
}

/// The table of "Measure my Internet": what was measured, without the app and with it.
fn speed_rows(s: Option<&speed::Speed>, running: Option<&speed::Step>) -> Vec<SpeedRow> {
    use speed::{Doing, Way};
    type Value = fn(&Side) -> Option<String>;
    let rows: [(&str, Doing, Value); 5] = [
        ("Download", Doing::Transfer(Way::Down), |s| s.down_kbps().map(|k| text::mbit(Some(k)))),
        ("Upload", Doing::Transfer(Way::Up), |s| s.up_kbps().map(|k| text::mbit(Some(k)))),
        ("Delay", Doing::Delay, |s| s.delay_ms().map(|ms| format!("{ms} ms"))),
        ("Delay varies by", Doing::Delay, |s| s.varies_ms().map(|ms| format!("{ms} ms"))),
        ("Lost tries", Doing::Delay, |s| (s.tries > 0).then(|| format!("{} of {}", s.lost, s.tries))),
    ];
    let row = |(name, doing, value): (&str, Doing, Value)| {
        let cell = |side: Option<&Side>, with: bool| -> SharedString {
            if running.is_some_and(|at| at.with == with && at.doing == doing) {
                return "Measuring…".into();
            }
            side.and_then(value).unwrap_or_else(|| "–".to_owned()).into()
        };
        SpeedRow { name: name.into(), without: cell(s.map(|s| &s.without), false), with: cell(s.map(|s| &s.with), true) }
    };
    rows.into_iter().map(row).collect()
}

/// The card about the box: its title and what is known.
fn scan_box(scan: Option<&MethodScan>, asking: bool) -> (&'static str, String) {
    const TITLE: &str = "What blocks here";
    let text = match scan {
        _ if asking => "Asking with a few harmless connections…".to_owned(),
        None => "The scan takes up to two minutes. Your connection stops meanwhile and comes back as it was. Nothing is changed by itself.".to_owned(),
        Some(s) => match (&s.end, &s.dpi) {
            (End::Engine(m), _) => text::explain_failure(m),
            (End::LineLost, _) => "No ordinary site answered any more. Scan again when the Internet is back.".to_owned(),
            (_, Some(Ok(d))) => d.findings().join(" "),
            (_, Some(Err(why))) => why.sentence().to_owned(),
            (_, None) => "Not known yet".to_owned(),
        },
    };
    (TITLE, text)
}

/// "Error 1275"
fn error_name(message: Option<&str>) -> String {
    message
        .and_then(text::win32_code)
        .map_or_else(|| "Engine error".to_owned(), |c| format!("Error {c}"))
}

/// What the last stage that was measured opened.
fn last_result(c: &Comparison) -> (String, Tone) {
    let last = c.stages.iter().rev().find_map(StageResult::summary);
    let (open, all, ms) = last.unwrap_or((0, 0, None));
    if all == 0 {
        return ("No sites".to_owned(), Tone::Off);
    }
    (
        ms.map_or_else(|| format!("{open} / {all}"), |ms| format!("{open} / {all} · {ms} ms")),
        if open == all { Tone::Good } else { Tone::Warning },
    )
}

/// The stage that opened most; of equals the later one.
fn best_stage(c: &Comparison) -> Option<Stage> {
    if c.engine_error.is_some() {
        return None;
    }
    Stage::ALL
        .into_iter()
        .filter_map(|s| c.stage(s).summary().map(|(open, ..)| (open, s)))
        .filter(|(open, _)| *open > 0)
        .max_by_key(|(open, s)| (*open, s.index()))
        .map(|(_, s)| s)
}

fn stage_card(s: Stage, c: Option<&Comparison>, running: Option<Stage>, best: Option<Stage>) -> StageCard {
    let no_dns = c.is_some_and(|c| {
        matches!(c.dns, compare::DnsOutcome::Off | compare::DnsOutcome::Failed)
    });
    let (metric, detail) = if running == Some(s) {
        ("Testing…".to_owned(), "Probing…".to_owned())
    } else {
        match c.map(|c| c.stage(s)) {
            None | Some(StageResult::Pending) => ("–".to_owned(), "Not run yet".to_owned()),
            Some(StageResult::Skipped(why)) => (
                "–".to_owned(),
                match why {
                    Skip::DnsOff => "Secure DNS is off",
                    Skip::DnsUnavailable => "DNS did not answer",
                    Skip::NoMethodNeeded => "No method needed",
                    Skip::NoNetwork => "No network",
                    Skip::NoMethodFound => "No method worked",
                    Skip::Engine => "Engine error",
                }
                .to_owned(),
            ),
            Some(r) => {
                let (open, all, ms) = r.summary().unwrap_or_default();
                (
                    if all == 0 { "–".to_owned() } else { format!("{open} / {all}") },
                    match ms {
                        _ if !r.network_ok() => "No network".to_owned(),
                        _ if all == 0 => "No sites".to_owned(),
                        Some(ms) => format!("Avg {ms} ms"),
                        None => "No site opened".to_owned(),
                    },
                )
            }
        }
    };
    StageCard {
        name: if s == Stage::DnsDpi && no_dns { "DPI only" } else { s.name() }.into(),
        metric: metric.into(),
        detail: detail.into(),
        running: running == Some(s),
        best: best == Some(s),
    }
}

fn test_cell(c: &Comparison, s: Stage, site: usize) -> TestCell {
    let (text, tone) = match c.stage(s) {
        StageResult::Measured { sites, .. } => match sites.get(site) {
            Some(Verdict::Open { ms }) => (format!("{ms} ms"), Tone::Good),
            Some(Verdict::Blocked) if s == Stage::DnsDpi => ("Blocked".to_owned(), Tone::Warning),
            Some(Verdict::Blocked) => ("Blocked".to_owned(), Tone::Off),
            _ => ("No answer".to_owned(), Tone::Off),
        },
        _ => ("–".to_owned(), Tone::Off),
    };
    TestCell { text: text.into(), tone }
}

/// The Internet connection itself, as the last test found it.
fn internet(v: &View) -> (String, &'static str, Tone) {
    let c = v.comparison.as_deref();
    match c.and_then(|c| Some((c.internet_sentence()?, c.internet.as_ref()?.verdict().0))) {
        // The word beside it says that it works.
        Some((line, crate::health::Verdict::Fine)) => {
            let rest = line.strip_prefix("Your Internet works.").unwrap_or(&line).trim();
            let rest = rest.trim_end_matches('.');
            (if rest.is_empty() { "Ordinary sites answer" } else { rest }.to_owned(), "Works", Tone::Good)
        }
        Some((line, crate::health::Verdict::Trouble)) => (line, "Problem", Tone::Error),
        Some((line, crate::health::Verdict::Unclear)) => (line, "Not clear", Tone::Warning),
        None if matches!(v.phase, Phase::Testing(_)) => ("Measuring without the app…".to_owned(), "Testing…", Tone::Busy),
        None => ("Measured during the test".to_owned(), "Not checked", Tone::Off),
    }
}

/// The driver and engine apart from the sites: what is known, one word and its colour.
fn health(v: &View) -> (String, &'static str, Tone) {
    if matches!(v.phase, Phase::Testing(_) | Phase::Scanning(_) | Phase::Measuring(_) | Phase::Diag { .. }) {
        return ("Being tested".to_owned(), "Testing…", Tone::Busy);
    }
    if let Some(m) = engine_error(v) {
        let what = text::win32_code(m).map_or_else(|| "Stopped with an error".to_owned(), |c| format!("Blocked (code {c})"));
        return (what, "Error", Tone::Error);
    }
    match (v.runtime.packets, &v.comparison) {
        (monitor::PacketActivity::Dpi(s), _) => {
            (format!("Active · {}", text::strategy_name(s)), "Healthy", Tone::Good)
        }
        (monitor::PacketActivity::PassThrough, _) => {
            ("Running · Pass-through".to_owned(), "Healthy", Tone::Good)
        }
        (_, Some(c)) if c.engine_error.is_none() && c.stages[2] != StageResult::Pending => {
            ("Worked in the last test".to_owned(), "Healthy", Tone::Good)
        }
        _ => ("Not running".to_owned(), "Not checked", Tone::Off),
    }
}

/// The engine's error that still says something: that of the connection, or of the last test while
/// there is no connection that has started an engine since.
fn engine_error(v: &View) -> Option<&str> {
    match &v.phase {
        Phase::On(State::Failed(m)) => Some(m),
        Phase::On(_) => None,
        _ => v.comparison.as_deref().and_then(|c| c.engine_error.as_deref()),
    }
}

/// Why the engine did not run, and what to do about it.
fn engine_failure(v: &View) -> Option<String> {
    engine_error(v).map(text::explain_failure)
}

/// What there is to say about the result, under the title of the page.
fn test_remark(v: &View) -> String {
    match v.comparison.as_deref() {
        Some(c) if c.method_breaks_a_control() => "An ordinary site stopped answering with this method.".to_owned(),
        Some(c) if c.stages.iter().any(|s| matches!(s, StageResult::Measured { .. }) && !s.network_ok()) => {
            "No control host answered, so the sites have no verdict.".to_owned()
        }
        Some(c) if c.left_out > 0 => {
            format!("The first {} sites were measured; {} were left out.", c.sites.len(), c.left_out)
        }
        _ => "Compare Pass-through, DNS only and DNS + DPI".to_owned(),
    }
}

/// Is the connection over, and with it what was to be said about it? Not while it is only made again,
/// or a test runs.
fn connection_over(phase: &Phase) -> bool {
    matches!(phase, Phase::Off | Phase::InternetLost | Phase::Stopping { restart: false })
}

/// Keep what the user must hear when the panel opens. An error does not give way to a hint.
fn keep_missed(missed: &mut Option<Note>, note: Note) {
    let error = |n: &Note| text::note_tone(n) == text::Tone::Error;
    if error(&note) || note == Note::Reopen && !missed.as_ref().is_some_and(error) {
        *missed = Some(note);
    }
}

/// Any pair of corners but the one that is lit now.
fn other_light(now: i32, random: u32) -> i32 {
    (now + 1 + (random % (LIGHTS - 1)) as i32).rem_euclid(LIGHTS as i32)
}

fn with_hwnd(window: &slint::Window, f: impl FnOnce(*mut std::ffi::c_void)) {
    use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    window.with_winit_window(|w| {
        if let Ok(RawWindowHandle::Win32(h)) = w.window_handle().map(|h| h.as_raw()) {
            f(h.hwnd.get() as *mut std::ffi::c_void);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test of an empty list: the control hosts answered, there was no site to ask.
    fn nothing_measured() -> Comparison {
        let empty = StageResult::Measured { sites: Vec::new(), controls: vec![true], wrong_certs: 0 };
        Comparison {
            internet: None,
            dns_seen: None,
            sites: Vec::new(),
            left_out: 0,
            stages: [empty.clone(), empty, StageResult::Skipped(Skip::NoMethodNeeded)],
            method: None,
            dns: compare::DnsOutcome::Off,
            engine_error: None,
        }
    }

    #[test]
    fn an_old_driver_error_does_not_stand_beside_a_healthy_engine() {
        let mut c = nothing_measured();
        c.engine_error = Some("WinDivertOpen failed: win32 error 1275".to_owned());
        c.stages[2] = StageResult::Skipped(Skip::Engine);
        let mut v = text::tests::view(Phase::Off);
        v.comparison = Some(Arc::new(c));
        // Nothing has run since: the error is what is known.
        assert_eq!(health(&v).1, "Error");
        assert!(engine_failure(&v).is_some());
        v.phase = Phase::On(State::Active);
        v.runtime.packets = monitor::PacketActivity::Dpi(crate::engine::StrategyId::Disorder);
        assert_eq!(health(&v).1, "Healthy");
        assert_eq!(engine_failure(&v), None);
        // Still connecting: neither the old error nor a clean bill.
        v.phase = Phase::On(State::Starting);
        v.runtime.packets = monitor::PacketActivity::Stopped;
        assert_eq!(health(&v).1, "Not checked");
        assert_eq!(engine_failure(&v), None);
    }

    #[test]
    fn an_empty_list_is_not_counted_as_nought_of_nought() {
        let c = nothing_measured();
        assert_eq!(last_result(&c), ("No sites".to_owned(), Tone::Off));
        let card = stage_card(Stage::PassThrough, Some(&c), None, best_stage(&c));
        assert_eq!((card.metric.as_str(), card.detail.as_str()), ("–", "No sites"));
    }

    #[test]
    fn a_closed_panel_loses_neither_an_error_nor_the_hint() {
        let mut missed = None;
        keep_missed(&mut missed, Note::ScanDone);
        assert_eq!(missed, None);
        keep_missed(&mut missed, Note::Reopen);
        keep_missed(&mut missed, Note::ScanDone);
        assert_eq!(missed, Some(Note::Reopen));
        keep_missed(&mut missed, Note::NotSaved);
        keep_missed(&mut missed, Note::Reopen);
        assert_eq!(missed, Some(Note::NotSaved));
        // Waking up, another network or a test do not end the connection.
        for phase in [
            Phase::On(State::Reconnecting), Phase::On(State::Waiting), Phase::On(State::Searching),
            Phase::Stopping { restart: true }, Phase::Testing(Stage::DnsOnly), Phase::Measuring(speed::FIRST),
        ] {
            assert!(!connection_over(&phase), "{phase:?}");
        }
        assert!(connection_over(&Phase::Off) && connection_over(&Phase::Stopping { restart: false }));
    }

    /// Whoever presses "Send report" is told what is public, and nothing goes along by itself.
    #[test]
    fn the_form_is_told_nothing_and_says_that_it_is_public() {
        // The whole address: a page of the project and the name of the form, and no other value.
        assert_eq!(REPORT_FORM, "https://github.com/trgtefecngz/karasu-dpi/issues/new?template=report.yml");
        let form = include_str!("../../.github/ISSUE_TEMPLATE/report.yml");
        for said in [
            "This page is public", "Open the report file and read it before you attach it", "your GitHub name stands beside it",
            "Bu sayfa herkese açıktır", "Rapor dosyasını eklemeden önce aç ve oku", "GitHub adın görünür",
        ] {
            assert!(form.contains(said), "{said}");
        }
        // The consent must be given, and only what a report is for is asked.
        let consent = form.split("id: public").nth(1).unwrap();
        assert!(consent.contains("required: true"));
        let ids: Vec<&str> = form.lines().filter_map(|l| l.trim().strip_prefix("id: ")).collect();
        assert_eq!(ids, ["provider", "line", "result", "file", "public"]);
        // The panel says it too, before the browser opens.
        let page = include_str!("../../ui/advanced.slint");
        assert!(page.contains("Everybody can read the form") && page.contains("The app sends nothing"));
    }

    #[test]
    fn the_lights_never_stay_where_they_are() {
        for now in 0..LIGHTS as i32 {
            let mut seen: Vec<i32> = (0..100).map(|random| other_light(now, random)).collect();
            assert!(!seen.contains(&now));
            seen.sort_unstable();
            seen.dedup();
            assert_eq!(seen.len(), LIGHTS as usize - 1, "every other pair can come");
            assert!((0..LIGHTS as i32).contains(&other_light(now, u32::MAX)));
        }
    }
}
