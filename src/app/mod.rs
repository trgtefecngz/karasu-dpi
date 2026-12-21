//! The tray app: one tray icon and one small panel (no main window) over [`control::Controller`].
//!
//! Everything here runs on the UI thread and must not block; see [`control`] for the worker.

pub mod control;
#[cfg(any(test, feature = "preview"))]
pub mod fake;
pub mod text;
mod win;

use crate::auto::cache::Cache;
use crate::auto::monitor::{self, State};
use crate::auto::select::{SiteResult, SiteState};
use crate::config::{DnsChoice, Mode, StrategyChoice};
use crate::{diag, logging, platform, sites};
use anyhow::{Context, Result};
use control::{Backend, Cmd, Controller, Event, Phase, View};
use sites::Site;
use slint::winit_030::{winit, EventResult, WinitWindowAccessor};
use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, VecModel};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod ui {
    slint::include_modules!();
}
use ui::{Choice, Page, Panel, SiteRow, Tone, Tray};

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

/// How the app differs between the real exe and the preview.
struct Setup {
    backend: Backend,
    logs_dir: PathBuf,
    /// Started with Windows: connect at once and stay in the tray.
    quiet: bool,
    /// Fixed dark (true) or light theme; `None` follows Windows.
    dark: Option<bool>,
    /// For screenshots of the preview: stay open without the focus, and start on My sites with
    /// this card open.
    stay: bool,
    card: Option<usize>,
}

/// The release exe. Returns the process exit code.
pub fn run() -> i32 {
    platform::autostart::pin_exe();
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
        quiet: std::env::args().any(|a| a == platform::autostart::ARG),
        dark: None,
        stay: false,
        card: None,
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
        diag: Box::new(|cfg, cancel, progress| {
            let mut deps = diag::Deps::real(monitor::PROBE_TIMEOUT);
            deps.cancel = cancel;
            diag::run(&deps, cfg, progress)
        }),
        scan: Arc::new(crate::scan::ask),
        config_path: platform::paths::config_path(),
        autostart: Box::new(platform::autostart::sync),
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
        tray: Tray::new().context("create the tray icon")?,
        ctl: RefCell::new(None),
        choices: RefCell::new(None),
        dns_list: RefCell::new(Vec::new()),
        sites: RefCell::new(Vec::new()),
        sites_changed: Cell::new(false),
        results: RefCell::new(Vec::new()),
        site_rows: Rc::new(VecModel::default()),
        open_card: Cell::new(None),
        stay: setup.stay,
        hidden_at: Cell::new(None),
        started_at: Cell::new(None),
        dark: setup.dark,
        logs_dir: setup.logs_dir,
        exit_timer: slint::Timer::default(),
    });
    ui.panel.set_site_rows(ui.site_rows.clone().into());
    ui.wire();
    UI.with(|u| *u.borrow_mut() = Some(ui));

    let ctl = Controller::start(setup.backend, |event| {
        let _ = slint::invoke_from_event_loop(move || with_ui(|ui| ui.on_event(event)));
    })
    .context("start the control thread")?;
    with_ui(|ui| *ui.ctl.borrow_mut() = Some(ctl));
    let quiet = setup.quiet;
    if quiet {
        with_ui(|ui| ui.send(Cmd::Connect));
    }
    instance.on_second_start(|| {
        let _ = slint::invoke_from_event_loop(|| with_ui(Ui::open_on_start));
    })?;
    slint::spawn_local(async move {
        if !win::allow_tray_clicks() {
            tracing::warn!("the tray window was not found");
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
        if let Some(card) = setup.card {
            with_ui(|ui| {
                ui.panel.set_page(Page::Sites);
                ui.open_site(card);
            });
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
    tray: Tray,
    ctl: RefCell<Option<Controller>>,
    /// The choices the option lists were last filled for.
    choices: RefCell<Option<(Mode, StrategyChoice, DnsChoice)>>,
    /// What the rows of the Secure DNS list stand for.
    dns_list: RefCell<Vec<DnsChoice>>,
    /// The user's list as the panel shows it. Changes are sent as one when the user leaves the
    /// page, because each one reconnects.
    sites: RefCell<Vec<Site>>,
    sites_changed: Cell<bool>,
    /// What the last search found, for the cards.
    results: RefCell<Vec<SiteResult>>,
    site_rows: Rc<VecModel<SiteRow>>,
    /// The card that shows its addresses.
    open_card: Cell<Option<usize>>,
    stay: bool,
    /// When the panel last lost the focus.
    hidden_at: Cell<Option<Instant>>,
    /// When the panel was opened by starting the app; see [`START_GRACE`].
    started_at: Cell<Option<Instant>>,
    dark: Option<bool>,
    logs_dir: PathBuf,
    /// Runs from the Exit command on.
    exit_timer: slint::Timer,
}

impl Ui {
    fn wire(&self) {
        let p = &self.panel;
        p.on_toggle(|| with_ui(Ui::toggle));
        p.on_retry(|| with_ui(|ui| ui.send(Cmd::Retry)));
        p.on_open_logs(|| with_ui(|ui| win::open_folder(&ui.logs_dir)));
        p.on_diagnose(|| with_ui(|ui| ui.send(Cmd::Diagnose)));
        p.on_cancel_diagnose(|| {
            with_ui(|ui| {
                if let Some(c) = &*ui.ctl.borrow() {
                    c.cancel_diag();
                }
            });
        });
        p.on_pick(|page, i| with_ui(|ui| ui.pick(page, i as usize)));
        p.on_dismiss(|| with_ui(Ui::close));
        p.on_set_autostart(|on| with_ui(|ui| ui.send(Cmd::SetAutostart(on))));
        p.on_add_site(|raw| {
            let mut added = false;
            with_ui(|ui| added = ui.add_site(&raw));
            added
        });
        p.on_remove_site(|i| with_ui(|ui| ui.remove_site(i as usize)));
        p.on_open_site(|i| with_ui(|ui| ui.open_site(i as usize)));
        p.on_switch_address(|i, j, on| {
            with_ui(|ui| ui.switch_address(i as usize, j as usize, on));
        });
        p.on_left_sites(|| with_ui(Ui::send_sites));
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
        let t = &self.tray;
        t.on_open_panel(|| with_ui(Ui::tray_click));
        t.on_toggle(|| with_ui(Ui::toggle));
        t.on_open_logs(|| with_ui(|ui| win::open_folder(&ui.logs_dir)));
        t.on_exit(|| with_ui(Ui::exit));
    }

    // ---- panel ----

    fn tray_click(&self) {
        let closed_now = self
            .hidden_at
            .take()
            .is_some_and(|t| t.elapsed() < REOPEN_GUARD);
        if self.panel.get_open() {
            self.close();
        } else if !closed_now {
            self.open();
        }
    }

    fn focus_lost(&self) {
        if !self.panel.get_open() || self.stay {
            return;
        }
        if self
            .started_at
            .take()
            .is_some_and(|t| t.elapsed() < START_GRACE)
        {
            // Ask once more; from then on it behaves as usual.
            self.with_hwnd(win::to_foreground);
            return;
        }
        self.hidden_at.set(Some(Instant::now()));
        self.close();
    }

    fn open_on_start(&self) {
        self.started_at.set(Some(Instant::now()));
        self.open();
    }

    fn open(&self) {
        if self.exit_timer.running() {
            return;
        }
        let dark = self.dark.unwrap_or_else(win::system_dark);
        self.panel.set_dark(dark);
        win::set_menu_theme(dark);
        self.panel.invoke_reset();
        self.panel.set_open(true);
        // Before it shows, so it does not jump; and after, because the first `show` sets the size.
        self.place();
        if let Err(e) = self.panel.show() {
            tracing::error!("cannot show the panel: {e}");
            self.panel.set_open(false);
            return;
        }
        self.place();
        self.with_hwnd(|h| {
            win::round_corners(h);
            win::to_foreground(h);
        });
    }

    fn close(&self) {
        self.send_sites();
        self.panel.set_open(false);
        let _ = self.panel.hide();
    }

    fn place(&self) {
        self.panel.window().with_winit_window(|w| {
            let (work, monitor) = win::work_area();
            let size = w.outer_size();
            let margin = (MARGIN * w.scale_factor()).round() as i32;
            let (x, y) = win::corner(
                &work,
                &monitor,
                size.width as i32,
                size.height as i32,
                margin,
            );
            w.set_outer_position(winit::dpi::PhysicalPosition::new(x, y));
        });
    }

    fn with_hwnd(&self, f: impl FnOnce(*mut std::ffi::c_void)) {
        use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        self.panel.window().with_winit_window(|w| {
            if let Ok(RawWindowHandle::Win32(h)) = w.window_handle().map(|h| h.as_raw()) {
                f(h.hwnd.get() as *mut std::ffi::c_void);
            }
        });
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
        let title = "Something went wrong";
        let p = &self.panel;
        p.set_tone(Tone::Error);
        p.set_headline(title.into());
        p.set_detail(
            "Everything is disconnected. Exit the app from its tray menu and start it again."
                .into(),
        );
        p.set_is_on(false);
        p.set_can_act(false);
        p.set_can_retry(false);
        p.set_diagnosing(false);
        self.tray.set_tone(Tone::Error);
        self.tray.set_status(title.into());
        self.tray.set_is_on(false);
        self.tray.set_can_toggle(false);
    }

    fn toggle(&self) {
        self.send(if self.panel.get_is_on() {
            Cmd::Disconnect
        } else {
            Cmd::Connect
        });
    }

    fn pick(&self, page: Page, i: usize) {
        let cmd = match page {
            Page::Main | Page::Sites => None,
            Page::Mode => MODES.get(i).map(|(m, _)| Cmd::SetMode(*m)),
            Page::Method => i
                .checked_sub(1)
                .map_or(Some(StrategyChoice::Auto), |i| {
                    text::METHODS
                        .get(i)
                        .map(|(s, ..)| StrategyChoice::Manual(*s))
                })
                .map(Cmd::SetMethod),
            Page::Dns => self.dns_list.borrow().get(i).cloned().map(Cmd::SetDns),
        };
        if let Some(cmd) = cmd {
            self.send(cmd);
        }
    }

    // ---- my sites ----

    /// Returns whether the text was accepted. The card opens, so the user sees what was found.
    fn add_site(&self, raw: &str) -> bool {
        let added = sites::add(&mut self.sites.borrow_mut(), raw);
        match added {
            Ok(i) => {
                self.open_card.set(Some(i));
                self.sites_edited();
                true
            }
            Err(why) => {
                self.panel.set_site_error(why.into());
                false
            }
        }
    }

    fn remove_site(&self, i: usize) {
        {
            let mut sites = self.sites.borrow_mut();
            if i >= sites.len() {
                return;
            }
            sites.remove(i);
        }
        self.open_card.set(match self.open_card.get() {
            Some(o) if o > i => Some(o - 1),
            Some(o) if o == i => None,
            o => o,
        });
        self.sites_edited();
    }

    /// Open a card, or close it when it is the open one.
    fn open_site(&self, i: usize) {
        self.open_card
            .set((self.open_card.get() != Some(i)).then_some(i));
        self.show_sites();
    }

    fn switch_address(&self, i: usize, j: usize, on: bool) {
        if let Some(site) = self.sites.borrow_mut().get_mut(i) {
            if let Some(a) = site.addresses().get(j) {
                site.switch(&a.host, on);
            }
        }
        self.sites_edited();
    }

    fn sites_edited(&self) {
        self.sites_changed.set(true);
        self.panel.set_site_error("".into());
        self.show_sites();
    }

    fn show_sites(&self) {
        let sites = self.sites.borrow();
        let results = self.results.borrow();
        let result_index = text::ResultIndex::new(&results);
        let mut rows = Vec::new();
        for (i, site) in sites.iter().enumerate() {
            let open = self.open_card.get() == Some(i);
            let (state, bad) = result_index.label(site);
            rows.push(SiteRow {
                head: true,
                title: site.name.as_str().into(),
                detail: text::site_detail(site).into(),
                state: state.into(),
                bad,
                open,
                site: i as i32,
                ..SiteRow::default()
            });
            let addresses = if open { site.addresses() } else { Vec::new() };
            rows.extend(addresses.into_iter().enumerate().map(|(j, a)| SiteRow {
                title: a.host.into(),
                on: a.on,
                site: i as i32,
                address: j as i32,
                ..SiteRow::default()
            }));
        }
        self.panel.set_site_count(sites.len() as i32);
        // Rows that stay keep their place, so a click does not lose the keyboard focus.
        let model = &self.site_rows;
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

    fn send_sites(&self) {
        self.panel.set_site_error("".into());
        if self.sites_changed.replace(false) {
            let sites = self.sites.borrow().clone();
            self.send(Cmd::SetSites(sites));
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
        self.tray.set_can_toggle(false);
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
            Event::Changed(view) if !exiting => self.show(view),
            Event::Report(path) if !exiting => win::reveal(&path),
            Event::Changed(_) | Event::Report(_) => {}
        }
    }

    fn show(&self, v: View) {
        let h = text::headline(&v);
        let tone = match h.tone {
            text::Tone::Off => Tone::Off,
            text::Tone::Busy => Tone::Busy,
            text::Tone::Good => Tone::Good,
            text::Tone::Warning => Tone::Warning,
            text::Tone::Error => Tone::Error,
        };
        let blocked = matches!(v.phase, Phase::Stopping { .. } | Phase::Diag { .. });
        let on = matches!(v.phase, Phase::On(_) | Phase::Stopping { .. });
        let p = &self.panel;
        p.set_tone(tone);
        p.set_headline(h.title.into());
        p.set_detail(h.detail.into());
        p.set_note(v.note.as_ref().map(text::note).unwrap_or_default().into());
        p.set_is_on(on);
        p.set_can_act(!blocked);
        // Also when a site stayed closed: until a day has passed the app does not look again.
        let closed = v
            .results
            .iter()
            .any(|r| matches!(r.state, SiteState::NotOpened | SiteState::Partial));
        p.set_can_retry(match v.phase {
            Phase::On(State::NoneWorks | State::Failed(_)) => true,
            Phase::On(State::Active) => closed && v.method == StrategyChoice::Auto,
            _ => false,
        });
        p.set_diagnosing(matches!(v.phase, Phase::Diag { .. }));
        if let Phase::Diag { step, total } = v.phase {
            p.set_progress(step as f32 / total as f32);
        }
        p.set_mode(text::mode_name(v.mode).into());
        p.set_method(text::method_name(v.method).into());
        p.set_dns(text::dns_name(&v.dns).into());
        p.set_dns_warning(if v.dns_down {
            "Secure DNS unavailable".into()
        } else {
            "".into()
        });
        p.set_autostart(v.autostart);
        let mut news = *self.results.borrow() != v.results;
        *self.results.borrow_mut() = v.results;
        if !self.sites_changed.get() && *self.sites.borrow() != v.sites {
            *self.sites.borrow_mut() = v.sites;
            news = true;
        }
        if news {
            self.show_sites();
        }
        self.tray.set_status(h.title.into());
        self.tray.set_tone(tone);
        self.tray.set_is_on(on);
        self.tray.set_can_toggle(!blocked);

        let choices = (v.mode, v.method, v.dns);
        if self.choices.borrow().as_ref() != Some(&choices) {
            self.fill_lists(&choices);
            *self.choices.borrow_mut() = Some(choices);
        }
    }

    fn fill_lists(&self, (mode, method, dns): &(Mode, StrategyChoice, DnsChoice)) {
        fn row(title: &str, detail: &str, selected: bool) -> Choice {
            Choice {
                title: title.into(),
                detail: detail.into(),
                selected,
            }
        }
        fn model(rows: impl IntoIterator<Item = Choice>) -> ModelRc<Choice> {
            ModelRc::new(VecModel::from_iter(rows))
        }
        let modes = MODES.map(|(m, detail)| row(text::mode_name(m), detail, m == *mode));
        self.panel.set_modes(model(modes));

        let auto = row(
            "Auto",
            "Finds the one that works on your network (recommended)",
            *method == StrategyChoice::Auto,
        );
        let manual = text::METHODS
            .iter()
            .map(|(s, name, detail)| row(name, detail, *method == StrategyChoice::Manual(*s)));
        self.panel
            .set_methods(model(std::iter::once(auto).chain(manual)));

        let mut list = vec![
            (DnsChoice::Cloudflare, "Encrypted, 1.1.1.1"),
            (DnsChoice::Google, "Encrypted, 8.8.8.8"),
            (DnsChoice::Quad9, "Encrypted, 9.9.9.9"),
            (
                DnsChoice::Off,
                "Uses your internet provider's DNS. Blocked sites may not open.",
            ),
        ];
        // A custom server can only be set in the config file for now. It stays in the list until
        // the app restarts, so picking another one can be undone.
        let custom = std::iter::once(dns)
            .chain(self.dns_list.borrow().iter())
            .find(|d| matches!(d, DnsChoice::Custom(_)))
            .cloned();
        if let Some(c) = custom {
            list.push((c, "The server from your config file"));
        }
        let rows = list
            .iter()
            .map(|(d, detail)| row(text::dns_name(d), detail, d == dns));
        self.panel.set_dnses(model(rows));
        *self.dns_list.borrow_mut() = list.into_iter().map(|(d, _)| d).collect();
    }
}

/// The rows of the Mode list.
const MODES: [(Mode, &str); 2] = [
    (
        Mode::Targeted,
        "Only the sites under My sites. Everything else is left alone.",
    ),
    (
        Mode::General,
        "Every site. VPNs and tunnels that only use QUIC (Hysteria2, TUIC, MASQUE) stop working in this mode.",
    ),
];
