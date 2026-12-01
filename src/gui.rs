use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
#[cfg(feature = "gui")]
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::session::ControlSession;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipboardSyncState {
    Unseeded,
    Seeded,
}

pub type ClipboardSeedingState = ClipboardSyncState;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardEvent {
    SystemTextRead(String),
    RemoteTextReceived(String),
    ConnectionChanged(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardAction {
    PostToRemote(String),
    WriteToSystem(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardSyncMachine {
    last_host: String,
    last_remote: String,
    state: ClipboardSyncState,
    connected: bool,
}

impl ClipboardSyncMachine {
    pub fn new() -> Self {
        Self {
            last_host: String::new(),
            last_remote: String::new(),
            state: ClipboardSyncState::Unseeded,
            connected: false,
        }
    }

    pub fn normalize(text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let replaced = text.replace("\r\n", "\n");
        replaced.trim_end_matches(['\r', '\n']).to_string()
    }

    pub fn step(&mut self, event: ClipboardEvent) -> Option<ClipboardAction> {
        match event {
            ClipboardEvent::ConnectionChanged(is_connected) => {
                self.connected = is_connected;
                None
            }
            ClipboardEvent::SystemTextRead(raw_text) => {
                let trimmed = raw_text.trim();
                if trimmed.is_empty() {
                    return None;
                }
                let norm = Self::normalize(&raw_text);
                match self.state {
                    ClipboardSyncState::Unseeded => {
                        self.state = ClipboardSyncState::Seeded;
                        self.last_host = norm;
                        None
                    }
                    ClipboardSyncState::Seeded => {
                        if !self.connected {
                            self.last_host = norm;
                            return None;
                        }
                        if norm != self.last_host && norm != self.last_remote {
                            self.last_host = norm;
                            Some(ClipboardAction::PostToRemote(raw_text))
                        } else {
                            None
                        }
                    }
                }
            }
            ClipboardEvent::RemoteTextReceived(raw_text) => {
                let trimmed = raw_text.trim();
                if trimmed.is_empty() {
                    return None;
                }
                let norm = Self::normalize(&raw_text);
                match self.state {
                    ClipboardSyncState::Unseeded => {
                        self.state = ClipboardSyncState::Seeded;
                        self.last_remote = norm.clone();
                        self.last_host = norm;
                        Some(ClipboardAction::WriteToSystem(raw_text))
                    }
                    ClipboardSyncState::Seeded => {
                        if norm != self.last_remote {
                            self.last_remote = norm.clone();
                            self.last_host = norm;
                            Some(ClipboardAction::WriteToSystem(raw_text))
                        } else {
                            None
                        }
                    }
                }
            }
        }
    }

    pub fn on_host_clipboard(&mut self, text: &str, is_connected: bool) -> Option<String> {
        self.step(ClipboardEvent::ConnectionChanged(is_connected));
        match self.step(ClipboardEvent::SystemTextRead(text.to_string())) {
            Some(ClipboardAction::PostToRemote(t)) => Some(t),
            _ => None,
        }
    }

    pub fn on_remote_clipboard(&mut self, text: &str) -> Option<String> {
        match self.step(ClipboardEvent::RemoteTextReceived(text.to_string())) {
            Some(ClipboardAction::WriteToSystem(t)) => Some(t),
            _ => None,
        }
    }

    pub fn seeding_state(&self) -> ClipboardSeedingState {
        self.state
    }

    pub fn poll_remote_in_cell(
        cell: &std::cell::RefCell<Self>,
        is_connected: bool,
        remote_clipboard: &str,
    ) -> Option<String> {
        let mut machine = cell.try_borrow_mut().ok()?;
        machine.step(ClipboardEvent::ConnectionChanged(is_connected));
        if remote_clipboard.is_empty() {
            return None;
        }
        match machine.step(ClipboardEvent::RemoteTextReceived(
            remote_clipboard.to_string(),
        )) {
            Some(ClipboardAction::WriteToSystem(text)) => Some(text),
            _ => None,
        }
    }

    pub fn poll_system_in_cell(
        cell: &std::cell::RefCell<Self>,
        system_text: &str,
    ) -> Option<String> {
        let mut machine = cell.try_borrow_mut().ok()?;
        match machine.step(ClipboardEvent::SystemTextRead(system_text.to_string())) {
            Some(ClipboardAction::PostToRemote(text)) => Some(text),
            _ => None,
        }
    }
}

impl Default for ClipboardSyncMachine {
    fn default() -> Self {
        Self::new()
    }
}

pub fn run_clipboard_sync_tick<W, R, S>(
    clip_machine: &std::rc::Rc<std::cell::RefCell<ClipboardSyncMachine>>,
    is_connected: bool,
    remote_clipboard: &str,
    mut write_system: W,
    request_system: R,
    send_remote: S,
) where
    W: FnMut(&str),
    R: FnOnce(Box<dyn FnOnce(Option<String>)>),
    S: FnOnce(&str) + 'static,
{
    if !is_connected {
        let _ = ClipboardSyncMachine::poll_remote_in_cell(clip_machine, false, "");
        return;
    }

    if let Some(remote_text) =
        ClipboardSyncMachine::poll_remote_in_cell(clip_machine, is_connected, remote_clipboard)
    {
        write_system(&remote_text);
    }

    let machine_for_cb = clip_machine.clone();
    request_system(Box::new(move |text_opt| {
        if let Some(text) = text_opt {
            if let Some(post_text) =
                ClipboardSyncMachine::poll_system_in_cell(&machine_for_cb, &text)
            {
                send_remote(&post_text);
            }
        }
    }));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolTab {
    Chat,
    Files,
    Clipboard,
    Audio,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeName {
    AutoTime,
    AutoOs,
    Onedark,
    Onelight,
    VscodeDark,
    VscodeLight,
    GruvboxDark,
    GruvboxLight,
}

impl ThemeName {
    pub fn as_str(&self) -> &'static str {
        match self {
            ThemeName::AutoTime => "auto-time",
            ThemeName::AutoOs => "auto-os",
            ThemeName::Onedark => "onedark",
            ThemeName::Onelight => "onelight",
            ThemeName::VscodeDark => "vscode-dark",
            ThemeName::VscodeLight => "vscode-light",
            ThemeName::GruvboxDark => "gruvbox-dark",
            ThemeName::GruvboxLight => "gruvbox-light",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageCode {
    Vi,
    En,
}

impl LanguageCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            LanguageCode::Vi => "vi",
            LanguageCode::En => "en",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecialKey {
    Super,
    CtrlAltDel,
    F9NextMonitor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "payload")]
pub enum ToolbarAction {
    ToggleConnectModal,
    DisconnectRemote,
    StartHostSharing,
    StopHostSharing,
    ToggleToolsPopover,
    SelectToolTab(ToolTab),
    SetTheme(ThemeName),
    CycleTheme,
    SetLanguage(LanguageCode),
    SelectMonitor(Option<usize>),
    SendSpecialKey(SpecialKey),
    ToggleToolbarCollapse,
    SetToolbarCollapsed(bool),
    ToggleFullscreen,
    CopyHostId,
    ShowWindow,
    HideToTray,
    SetMinimizeToTray(bool),
    QuitApplication,
    #[serde(rename = "input", alias = "Input")]
    Input(crate::input::InputEvent),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseDisposition {
    HideToTray,
    ExitApplication,
}

pub fn decide_window_close(
    minimize_to_tray_enabled: bool,
    tray_available: bool,
    force_quit: bool,
) -> CloseDisposition {
    if force_quit {
        CloseDisposition::ExitApplication
    } else if minimize_to_tray_enabled && tray_available {
        CloseDisposition::HideToTray
    } else {
        CloseDisposition::ExitApplication
    }
}

#[derive(Debug, Clone)]
pub struct GuiConfig {
    pub url: String,
    pub title: String,
    pub default_width: f64,
    pub default_height: f64,
    pub icon_bytes: Option<&'static [u8]>,
    pub viewer_path: Option<PathBuf>,
    pub disable_dmabuf: bool,
    pub disable_compositing: bool,
    pub enable_native_menubar: bool,
    pub enable_tray: bool,
    pub start_minimized: bool,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            url: "http://127.0.0.1:8765/".to_string(),
            title: "UltraDesk (Rust)".to_string(),
            default_width: 1200.0,
            default_height: 820.0,
            icon_bytes: Some(crate::server::DEFAULT_APP_ICON_PNG),
            viewer_path: None,
            disable_dmabuf: true,
            disable_compositing: true,
            enable_native_menubar: false,
            enable_tray: true,
            start_minimized: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuiLaunchOutcome {
    ClosedCleanly,
    FallbackToBrowser(String),
}

impl GuiLaunchOutcome {
    pub fn from_exit(exit_code: Option<i32>, elapsed: Duration) -> Self {
        match exit_code {
            Some(0) => Self::ClosedCleanly,
            Some(code) if elapsed < Duration::from_secs(3) => {
                Self::FallbackToBrowser(format!("native GUI exited early with code {}", code))
            }
            None if elapsed < Duration::from_secs(1) => {
                Self::FallbackToBrowser("native GUI terminated by signal on startup".to_string())
            }
            _ => Self::ClosedCleanly,
        }
    }
}

#[cfg(feature = "gui")]
enum UserEvent {
    IpcMessage(String),
    MenuEvent(muda::MenuEvent),
    TrayEvent(tray_icon::TrayIconEvent),
    ExitRequested,
    #[cfg(not(target_os = "linux"))]
    Tick,
}

#[cfg(feature = "gui")]
pub fn launch_native_gui(
    config: GuiConfig,
    session: ControlSession,
    shutdown: Arc<AtomicBool>,
) -> GuiLaunchOutcome {
    #[cfg(target_os = "linux")]
    {
        if config.disable_dmabuf {
            std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
        }
        if config.disable_compositing {
            std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
        }
    }

    let run_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_native_gui_inner(config, session, shutdown)
    }));

    match run_res {
        Ok(outcome) => outcome,
        Err(panic_err) => {
            let msg = if let Some(s) = panic_err.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = panic_err.downcast_ref::<String>() {
                s.clone()
            } else {
                "native GUI panicked during execution".to_string()
            };
            GuiLaunchOutcome::FallbackToBrowser(msg)
        }
    }
}

#[cfg(not(feature = "gui"))]
pub fn launch_native_gui(
    _config: GuiConfig,
    _session: ControlSession,
    _shutdown: Arc<AtomicBool>,
) -> GuiLaunchOutcome {
    GuiLaunchOutcome::FallbackToBrowser("GUI feature disabled at compile time".to_string())
}

#[cfg(all(feature = "gui", target_os = "linux"))]
fn run_native_gui_inner(
    config: GuiConfig,
    session: ControlSession,
    shutdown: Arc<AtomicBool>,
) -> GuiLaunchOutcome {
    use std::rc::Rc;
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::platform::run_return::EventLoopExtRunReturn;
    use tao::platform::unix::WindowExtUnix;
    use tao::window::{Icon, WindowBuilder};
    use wry::WebViewBuilderExtUnix;

    if let Err(e) = gtk::init() {
        return GuiLaunchOutcome::FallbackToBrowser(format!("failed to initialize GTK: {}", e));
    }

    use gtk::prelude::CssProviderExt;
    let css_provider = gtk::CssProvider::new();
    let _ = css_provider.load_from_data(
        b"menubar, menubar menuitem, menu, menuitem { font-family: 'Host Grotesk', 'Noto Sans', 'Cantarell', sans-serif; font-size: 13px; font-weight: 500; padding: 4px 8px; } menubar { background-color: #21252b; border-bottom: 1px solid rgba(171, 178, 191, 0.14); color: #e5e9f0; } menubar menuitem:hover, menuitem:hover { background-color: #2c313c; color: #ffffff; } menu { background-color: #21252b; border: 1px solid rgba(171, 178, 191, 0.18); padding: 4px 0; }",
    );
    if let Some(screen) = gtk::gdk::Screen::default() {
        gtk::StyleContext::add_provider_for_screen(
            &screen,
            &css_provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }

    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();

    let icon = config.icon_bytes.and_then(|bytes| {
        image::load_from_memory(bytes).ok().and_then(|img| {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            Icon::from_rgba(rgba.into_raw(), w, h).ok()
        })
    });

    let mut window_builder = WindowBuilder::new()
        .with_title(&config.title)
        .with_inner_size(tao::dpi::LogicalSize::new(
            config.default_width,
            config.default_height,
        ));

    if let Some(ic) = icon {
        window_builder = window_builder.with_window_icon(Some(ic));
    }

    let window = match window_builder.build(&event_loop) {
        Ok(w) => w,
        Err(e) => {
            return GuiLaunchOutcome::FallbackToBrowser(format!("failed to build window: {}", e))
        }
    };

    let vbox = match window.default_vbox() {
        Some(v) => v,
        None => {
            return GuiLaunchOutcome::FallbackToBrowser(
                "failed to obtain default vbox for GTK window".to_string(),
            )
        }
    };

    let ipc_proxy = event_loop.create_proxy();
    let webview_builder = wry::WebViewBuilder::new()
        .with_initialization_script("window.__ULTRADESK_DISABLE_WEBCODECS__ = true;")
        .with_url(&config.url)
        .with_ipc_handler(move |req| {
            let body = req.into_body();
            let _ = ipc_proxy.send_event(UserEvent::IpcMessage(body));
        });

    let webview = match webview_builder.build_gtk(vbox) {
        Ok(wv) => Rc::new(wv),
        Err(e) => {
            return GuiLaunchOutcome::FallbackToBrowser(format!(
                "failed to build native webview: {}",
                e
            ))
        }
    };

    let _menu_guard = if config.enable_native_menubar {
        let menu = build_native_menubar();
        let gtk_window = window.gtk_window();
        let vbox_menu = window.default_vbox();
        let _ = menu.init_for_gtk_window(gtk_window, vbox_menu);
        Some(menu)
    } else {
        None
    };

    let tray_icon = if config.enable_tray {
        build_tray_icon(config.icon_bytes)
    } else {
        None
    };
    let tray_available = tray_icon.is_some();

    if tray_available || config.enable_native_menubar {
        let menu_proxy = event_loop.create_proxy();
        muda::MenuEvent::set_event_handler(Some(move |event: muda::MenuEvent| {
            let _ = menu_proxy.send_event(UserEvent::MenuEvent(event));
        }));
    }
    if tray_available {
        let tray_proxy = event_loop.create_proxy();
        tray_icon::TrayIconEvent::set_event_handler(Some(
            move |event: tray_icon::TrayIconEvent| {
                let _ = tray_proxy.send_event(UserEvent::TrayEvent(event));
            },
        ));
        if config.start_minimized {
            window.set_visible(false);
        }
    }

    let shutdown_timer = shutdown.clone();
    let webview_timer = webview.clone();
    let viewer_path = config.viewer_path.clone();
    let mut last_mtime: Option<std::time::SystemTime> = viewer_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok().and_then(|m| m.modified().ok()));

    let timeout_proxy = event_loop.create_proxy();

    gtk::glib::timeout_add_local(Duration::from_millis(500), move || {
        if shutdown_timer.load(Ordering::SeqCst) {
            let _ = timeout_proxy.send_event(UserEvent::ExitRequested);
            return gtk::glib::ControlFlow::Break;
        }

        if let Some(ref path) = viewer_path {
            if let Ok(metadata) = std::fs::metadata(path) {
                if let Ok(mtime) = metadata.modified() {
                    if let Some(prev) = last_mtime {
                        if mtime > prev {
                            last_mtime = Some(mtime);
                            let _ = webview_timer.evaluate_script("window.location.reload()");
                        }
                    } else {
                        last_mtime = Some(mtime);
                    }
                }
            }
        }

        gtk::glib::ControlFlow::Continue
    });

    let webview_loop = webview.clone();
    let window_loop = &window;

    event_loop.run_return(|event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            tao::event::Event::WindowEvent {
                event: tao::event::WindowEvent::CloseRequested,
                ..
            } => {
                match decide_window_close(
                    session.minimize_to_tray(),
                    tray_available,
                    shutdown.load(Ordering::SeqCst),
                ) {
                    CloseDisposition::HideToTray => {
                        window_loop.set_visible(false);
                    }
                    CloseDisposition::ExitApplication => {
                        *control_flow = ControlFlow::Exit;
                    }
                }
            }
            tao::event::Event::UserEvent(user_event) => {
                match user_event {
                    UserEvent::ExitRequested => {
                        *control_flow = ControlFlow::Exit;
                    }
                    UserEvent::TrayEvent(tray_event) => {
                        if is_tray_restore_event(&tray_event) {
                            show_and_focus_window(window_loop);
                        }
                    }
                    UserEvent::IpcMessage(msg) => {
                        if let Ok(action) = serde_json::from_str::<ToolbarAction>(&msg) {
                            dispatch_toolbar_action(
                                action,
                                window_loop,
                                &webview_loop,
                                &session,
                                control_flow,
                                true,
                            );
                        } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(&msg) {
                            if val.get("action").and_then(|a| a.as_str()) == Some("input") {
                                if let Some(event_val) = val.get("payload").or_else(|| val.get("event")) {
                                    if let Ok(event) = serde_json::from_value::<crate::input::InputEvent>(event_val.clone()) {
                                        let _ = session.send_input(event);
                                    }
                                }
                            }
                        }
                    }
                    UserEvent::MenuEvent(menu_event) => {
                        let id_str: &str = menu_event.id.as_ref();
                        if let Some(action) = menu_id_to_action(id_str) {
                            dispatch_toolbar_action(
                                action,
                                window_loop,
                                &webview_loop,
                                &session,
                                control_flow,
                                false,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    });

    drop(tray_icon);
    shutdown.store(true, Ordering::SeqCst);
    session.disconnect();
    GuiLaunchOutcome::ClosedCleanly
}

pub fn resolve_webview_data_dir_from(
    local_app_data: Option<&str>,
    app_data: Option<&str>,
    user_profile: Option<&str>,
    temp_dir: &std::path::Path,
) -> PathBuf {
    for base in [local_app_data, app_data].into_iter().flatten() {
        let trimmed = base.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("ultradesk-rust")
                .join("WebView2");
        }
    }
    if let Some(home) = user_profile {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("AppData")
                .join("Local")
                .join("ultradesk-rust")
                .join("WebView2");
        }
    }
    temp_dir.join("ultradesk-rust-webview2")
}

#[cfg(all(feature = "gui", not(target_os = "linux")))]
fn resolve_webview_data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let local_app_data = std::env::var("LOCALAPPDATA").ok();
        let app_data = std::env::var("APPDATA").ok();
        let user_profile = std::env::var("USERPROFILE").ok();
        let dir = resolve_webview_data_dir_from(
            local_app_data.as_deref(),
            app_data.as_deref(),
            user_profile.as_deref(),
            &std::env::temp_dir(),
        );
        let _ = std::fs::create_dir_all(&dir);
        Some(dir)
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

#[cfg(all(feature = "gui", not(target_os = "linux")))]
fn run_native_gui_inner(
    config: GuiConfig,
    session: ControlSession,
    shutdown: Arc<AtomicBool>,
) -> GuiLaunchOutcome {
    use std::rc::Rc;
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::platform::run_return::EventLoopExtRunReturn;
    use tao::window::{Icon, WindowBuilder};

    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();

    let icon = config.icon_bytes.and_then(|bytes| {
        image::load_from_memory(bytes).ok().and_then(|img| {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            Icon::from_rgba(rgba.into_raw(), w, h).ok()
        })
    });

    let mut window_builder = WindowBuilder::new()
        .with_title(&config.title)
        .with_visible(false)
        .with_inner_size(tao::dpi::LogicalSize::new(
            config.default_width,
            config.default_height,
        ));

    if let Some(ic) = icon {
        window_builder = window_builder.with_window_icon(Some(ic));
    }

    let window = match window_builder.build(&event_loop) {
        Ok(w) => w,
        Err(e) => {
            return GuiLaunchOutcome::FallbackToBrowser(format!("failed to build window: {}", e))
        }
    };

    let mut web_context = wry::WebContext::new(resolve_webview_data_dir());
    let ipc_proxy = event_loop.create_proxy();
    let webview_builder = wry::WebViewBuilder::new_with_web_context(&mut web_context)
        .with_url(&config.url)
        .with_ipc_handler(move |req| {
            let body = req.into_body();
            let _ = ipc_proxy.send_event(UserEvent::IpcMessage(body));
        });

    let webview = match webview_builder.build(&window) {
        Ok(wv) => Rc::new(wv),
        Err(e) => {
            drop(window);
            return GuiLaunchOutcome::FallbackToBrowser(format!(
                "failed to build native webview: {}",
                e
            ));
        }
    };

    let _menu_guard = if config.enable_native_menubar {
        let menu = build_native_menubar();
        #[cfg(target_os = "macos")]
        menu.init_for_nsapp();
        #[cfg(target_os = "windows")]
        {
            use tao::platform::windows::WindowExtWindows;
            let _ = unsafe { menu.init_for_hwnd(window.hwnd()) };
        }
        Some(menu)
    } else {
        None
    };

    let tray_icon = if config.enable_tray {
        build_tray_icon(config.icon_bytes)
    } else {
        None
    };
    let tray_available = tray_icon.is_some();

    if tray_available || config.enable_native_menubar {
        let menu_proxy = event_loop.create_proxy();
        muda::MenuEvent::set_event_handler(Some(move |event: muda::MenuEvent| {
            let _ = menu_proxy.send_event(UserEvent::MenuEvent(event));
        }));
    }
    if tray_available {
        let tray_proxy = event_loop.create_proxy();
        tray_icon::TrayIconEvent::set_event_handler(Some(
            move |event: tray_icon::TrayIconEvent| {
                let _ = tray_proxy.send_event(UserEvent::TrayEvent(event));
            },
        ));
    }
    if !(config.start_minimized && tray_available) {
        window.set_visible(true);
    }

    #[cfg(target_os = "windows")]
    let win_key_hook = {
        use tao::platform::windows::WindowExtWindows;
        crate::windows::WindowsKeyCaptureHook::install(window.hwnd(), session.clone())
    };
    #[cfg(not(target_os = "windows"))]
    let win_key_hook: Option<crate::windows::WindowsKeyCaptureHook> = None;

    let viewer_path = config.viewer_path.clone();
    let mut last_mtime: Option<std::time::SystemTime> = viewer_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok().and_then(|m| m.modified().ok()));

    let ticker_stop = Arc::new(AtomicBool::new(false));
    let ticker_stop_bg = ticker_stop.clone();
    let shutdown_bg = shutdown.clone();
    let tick_proxy = event_loop.create_proxy();
    std::thread::spawn(move || {
        while !ticker_stop_bg.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(500));
            if shutdown_bg.load(Ordering::SeqCst) {
                let _ = tick_proxy.send_event(UserEvent::ExitRequested);
                break;
            }
            if tick_proxy.send_event(UserEvent::Tick).is_err() {
                break;
            }
        }
    });

    let webview_loop = webview.clone();
    let window_loop = &window;
    let mut hook_tick_counter: u32 = 0;

    event_loop.run_return(|event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            tao::event::Event::WindowEvent {
                event: tao::event::WindowEvent::CloseRequested,
                ..
            } => {
                match decide_window_close(
                    session.minimize_to_tray(),
                    tray_available,
                    shutdown.load(Ordering::SeqCst),
                ) {
                    CloseDisposition::HideToTray => {
                        if let Some(ref hook) = win_key_hook {
                            hook.release_all_held();
                        }
                        window_loop.set_visible(false);
                    }
                    CloseDisposition::ExitApplication => {
                        *control_flow = ControlFlow::Exit;
                    }
                }
            }
            tao::event::Event::WindowEvent {
                event: tao::event::WindowEvent::Focused(true),
                ..
            } => {
                if let Some(ref hook) = win_key_hook {
                    hook.promote_to_front();
                }
            }
            tao::event::Event::WindowEvent {
                event: tao::event::WindowEvent::Focused(false),
                ..
            } => {
                if let Some(ref hook) = win_key_hook {
                    hook.on_focus_lost();
                }
            }
            tao::event::Event::UserEvent(user_event) => match user_event {
                UserEvent::ExitRequested => {
                    *control_flow = ControlFlow::Exit;
                }
                UserEvent::TrayEvent(tray_event) => {
                    if is_tray_restore_event(&tray_event) {
                        show_and_focus_window(window_loop);
                        if let Some(ref hook) = win_key_hook {
                            hook.promote_to_front();
                        }
                    }
                }
                UserEvent::Tick => {
                    if shutdown.load(Ordering::SeqCst) {
                        *control_flow = ControlFlow::Exit;
                        return;
                    }
                    hook_tick_counter = hook_tick_counter.wrapping_add(1);
                    if hook_tick_counter <= 6 || hook_tick_counter.is_multiple_of(4) {
                        if let Some(ref hook) = win_key_hook {
                            hook.promote_to_front();
                        }
                    }
                    if let Some(ref path) = viewer_path {
                        if let Ok(metadata) = std::fs::metadata(path) {
                            if let Ok(mtime) = metadata.modified() {
                                if let Some(prev) = last_mtime {
                                    if mtime > prev {
                                        last_mtime = Some(mtime);
                                        let _ = webview_loop
                                            .evaluate_script("window.location.reload()");
                                    }
                                } else {
                                    last_mtime = Some(mtime);
                                }
                            }
                        }
                    }
                }
                UserEvent::IpcMessage(msg) => {
                    if let Ok(action) = serde_json::from_str::<ToolbarAction>(&msg) {
                        dispatch_toolbar_action(
                            action,
                            window_loop,
                            &webview_loop,
                            &session,
                            control_flow,
                            true,
                        );
                    } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(&msg) {
                        if val.get("action").and_then(|a| a.as_str()) == Some("input") {
                            if let Some(event_val) =
                                val.get("payload").or_else(|| val.get("event"))
                            {
                                if let Ok(event) = serde_json::from_value::<
                                    crate::input::InputEvent,
                                >(event_val.clone())
                                {
                                    let _ = session.send_input(event);
                                }
                            }
                        }
                    }
                }
                UserEvent::MenuEvent(menu_event) => {
                    let id_str: &str = menu_event.id.as_ref();
                    if let Some(action) = menu_id_to_action(id_str) {
                        dispatch_toolbar_action(
                            action,
                            window_loop,
                            &webview_loop,
                            &session,
                            control_flow,
                            false,
                        );
                    }
                }
            },
            _ => {}
        }
    });

    drop(win_key_hook);
    drop(tray_icon);
    ticker_stop.store(true, Ordering::SeqCst);
    shutdown.store(true, Ordering::SeqCst);
    session.disconnect();
    GuiLaunchOutcome::ClosedCleanly
}

#[cfg(feature = "gui")]
fn show_and_focus_window(window: &tao::window::Window) {
    window.set_visible(true);
    window.set_minimized(false);
    window.set_focus();
}

#[cfg(feature = "gui")]
fn is_tray_restore_event(event: &tray_icon::TrayIconEvent) -> bool {
    matches!(
        event,
        tray_icon::TrayIconEvent::Click {
            button: tray_icon::MouseButton::Left,
            button_state: tray_icon::MouseButtonState::Up,
            ..
        } | tray_icon::TrayIconEvent::DoubleClick {
            button: tray_icon::MouseButton::Left,
            ..
        }
    )
}

#[cfg(feature = "gui")]
fn build_tray_menu() -> muda::Menu {
    let menu = muda::Menu::new();
    let show_item = muda::MenuItem::with_id("ShowWindow", "Show / Hide UltraDesk", true, None);
    let connect_item = muda::MenuItem::with_id("ToggleConnectModal", "Connect...", true, None);
    let disconnect_item = muda::MenuItem::with_id("DisconnectRemote", "Disconnect", true, None);
    let start_share_item =
        muda::MenuItem::with_id("StartHostSharing", "Start host sharing", true, None);
    let stop_share_item =
        muda::MenuItem::with_id("StopHostSharing", "Stop host sharing", true, None);
    let quit_item = muda::MenuItem::with_id("QuitApplication", "Quit UltraDesk", true, None);
    let _ = menu.append_items(&[
        &show_item,
        &muda::PredefinedMenuItem::separator(),
        &connect_item,
        &disconnect_item,
        &muda::PredefinedMenuItem::separator(),
        &start_share_item,
        &stop_share_item,
        &muda::PredefinedMenuItem::separator(),
        &quit_item,
    ]);
    menu
}

#[cfg(feature = "gui")]
fn build_tray_icon(icon_bytes: Option<&'static [u8]>) -> Option<tray_icon::TrayIcon> {
    let icon = icon_bytes.and_then(|bytes| {
        image::load_from_memory(bytes).ok().and_then(|img| {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            tray_icon::Icon::from_rgba(rgba.into_raw(), w, h).ok()
        })
    });
    let menu = build_tray_menu();
    let mut builder = tray_icon::TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("UltraDesk")
        .with_menu_on_left_click(false);
    if let Some(ic) = icon {
        builder = builder.with_icon(ic);
    }
    match builder.build() {
        Ok(tray) => Some(tray),
        Err(e) => {
            eprintln!("Warning: failed to create system tray icon ({})", e);
            None
        }
    }
}

#[cfg(feature = "gui")]
fn dispatch_toolbar_action(
    action: ToolbarAction,
    window: &tao::window::Window,
    webview: &wry::WebView,
    session: &ControlSession,
    control_flow: &mut tao::event_loop::ControlFlow,
    from_webview: bool,
) {
    match action {
        ToolbarAction::ToggleFullscreen => {
            if window.fullscreen().is_some() {
                window.set_fullscreen(None);
            } else {
                window.set_fullscreen(Some(tao::window::Fullscreen::Borderless(None)));
            }
        }
        ToolbarAction::ShowWindow => {
            if window.is_visible() {
                window.set_visible(false);
            } else {
                show_and_focus_window(window);
            }
        }
        ToolbarAction::HideToTray => {
            window.set_visible(false);
        }
        ToolbarAction::SetMinimizeToTray(enabled) => {
            let _ = session.update_ui_preferences(None, None, None, Some(enabled));
        }
        ToolbarAction::QuitApplication => {
            *control_flow = tao::event_loop::ControlFlow::Exit;
        }
        ToolbarAction::Input(ref event) => {
            let _ = session.send_input(event.clone());
        }
        ref act => {
            match act {
                ToolbarAction::ToggleConnectModal if !from_webview => {
                    show_and_focus_window(window);
                }
                ToolbarAction::DisconnectRemote if !from_webview => {
                    session.disconnect();
                }
                ToolbarAction::StartHostSharing if !from_webview => {
                    let _ = session.host_start();
                }
                ToolbarAction::StopHostSharing if !from_webview => {
                    let _ = session.host_stop();
                }
                ToolbarAction::SetTheme(ref theme) => {
                    let _ = session.update_ui_preferences(Some(theme.as_str()), None, None, None);
                }
                ToolbarAction::SetLanguage(ref lang) => {
                    let _ = session.update_ui_preferences(None, Some(lang.as_str()), None, None);
                }
                ToolbarAction::SetToolbarCollapsed(collapsed) => {
                    let _ = session.update_ui_preferences(None, None, Some(*collapsed), None);
                }
                _ => {}
            }
            if !from_webview {
                if let Ok(json_str) = serde_json::to_string(act) {
                    let script = format!(
                        "if (typeof window.__ultradesk_dispatch_action === 'function') {{ const act = {}; window.__ultradesk_dispatch_action(act.action, act.payload); }}",
                        json_str
                    );
                    let _ = webview.evaluate_script(&script);
                }
            }
        }
    }
}

#[cfg(feature = "gui")]
fn build_native_menubar() -> muda::Menu {
    let menu = muda::Menu::new();
    let file_menu = muda::Submenu::new("File", true);
    let connect_item = muda::MenuItem::with_id("ToggleConnectModal", "Connect...", true, None);
    let disconnect_item = muda::MenuItem::with_id("DisconnectRemote", "Disconnect", true, None);
    let start_share_item =
        muda::MenuItem::with_id("StartHostSharing", "Start host sharing", true, None);
    let stop_share_item =
        muda::MenuItem::with_id("StopHostSharing", "Stop host sharing", true, None);
    let quit_item = muda::MenuItem::with_id("QuitApplication", "Quit", true, None);
    let _ = file_menu.append_items(&[
        &connect_item,
        &disconnect_item,
        &muda::PredefinedMenuItem::separator(),
        &start_share_item,
        &stop_share_item,
        &muda::PredefinedMenuItem::separator(),
        &quit_item,
    ]);

    let view_menu = muda::Submenu::new("View", true);
    let fullscreen_item =
        muda::MenuItem::with_id("ToggleFullscreen", "Toggle fullscreen", true, None);
    let collapse_item =
        muda::MenuItem::with_id("ToggleToolbarCollapse", "Toggle toolbar", true, None);
    let _ = view_menu.append_items(&[&fullscreen_item, &collapse_item]);

    let remote_menu = muda::Submenu::new("Remote", true);
    let super_key_item =
        muda::MenuItem::with_id("SendSpecialKey:super", "Send Super key", true, None);
    let cad_key_item = muda::MenuItem::with_id(
        "SendSpecialKey:ctrl_alt_del",
        "Send Ctrl+Alt+Del",
        true,
        None,
    );
    let f9_key_item = muda::MenuItem::with_id(
        "SendSpecialKey:f9_next_monitor",
        "Next monitor (F9)",
        true,
        None,
    );
    let _ = remote_menu.append_items(&[&super_key_item, &cad_key_item, &f9_key_item]);

    let tools_menu = muda::Submenu::new("Tools", true);
    let toggle_tools_item =
        muda::MenuItem::with_id("ToggleToolsPopover", "Session tools", true, None);
    let chat_tab_item = muda::MenuItem::with_id("SelectToolTab:chat", "Chat", true, None);
    let files_tab_item = muda::MenuItem::with_id("SelectToolTab:files", "Files", true, None);
    let clip_tab_item = muda::MenuItem::with_id("SelectToolTab:clipboard", "Clipboard", true, None);
    let audio_tab_item = muda::MenuItem::with_id("SelectToolTab:audio", "Audio", true, None);
    let _ = tools_menu.append_items(&[
        &toggle_tools_item,
        &muda::PredefinedMenuItem::separator(),
        &chat_tab_item,
        &files_tab_item,
        &clip_tab_item,
        &audio_tab_item,
    ]);

    let theme_menu = muda::Submenu::new("Theme", true);
    let cycle_theme_item = muda::MenuItem::with_id("CycleTheme", "Cycle theme", true, None);
    let theme_auto_time =
        muda::MenuItem::with_id("SetTheme:auto-time", "Auto (system time)", true, None);
    let theme_auto_os = muda::MenuItem::with_id("SetTheme:auto-os", "Auto (OS theme)", true, None);
    let theme_onedark = muda::MenuItem::with_id("SetTheme:onedark", "One Dark Pro", true, None);
    let theme_onelight = muda::MenuItem::with_id("SetTheme:onelight", "One Light", true, None);
    let theme_vsc_dark =
        muda::MenuItem::with_id("SetTheme:vscode-dark", "VS Code Dark+", true, None);
    let theme_vsc_light =
        muda::MenuItem::with_id("SetTheme:vscode-light", "VS Code Light+", true, None);
    let theme_gruv_dark =
        muda::MenuItem::with_id("SetTheme:gruvbox-dark", "Gruvbox Dark", true, None);
    let theme_gruv_light =
        muda::MenuItem::with_id("SetTheme:gruvbox-light", "Gruvbox Light", true, None);
    let _ = theme_menu.append_items(&[
        &cycle_theme_item,
        &muda::PredefinedMenuItem::separator(),
        &theme_auto_time,
        &theme_auto_os,
        &theme_onedark,
        &theme_onelight,
        &theme_vsc_dark,
        &theme_vsc_light,
        &theme_gruv_dark,
        &theme_gruv_light,
    ]);

    let lang_menu = muda::Submenu::new("Language", true);
    let lang_vi = muda::MenuItem::with_id("SetLanguage:vi", "Tiếng Việt (VI)", true, None);
    let lang_en = muda::MenuItem::with_id("SetLanguage:en", "English (EN)", true, None);
    let _ = lang_menu.append_items(&[&lang_vi, &lang_en]);

    let _ = menu.append_items(&[
        &file_menu,
        &view_menu,
        &remote_menu,
        &tools_menu,
        &theme_menu,
        &lang_menu,
    ]);

    menu
}

#[cfg(feature = "gui")]
fn menu_id_to_action(id: &str) -> Option<ToolbarAction> {
    match id {
        "ShowWindow" => Some(ToolbarAction::ShowWindow),
        "HideToTray" => Some(ToolbarAction::HideToTray),
        "ToggleConnectModal" => Some(ToolbarAction::ToggleConnectModal),
        "DisconnectRemote" => Some(ToolbarAction::DisconnectRemote),
        "StartHostSharing" => Some(ToolbarAction::StartHostSharing),
        "StopHostSharing" => Some(ToolbarAction::StopHostSharing),
        "QuitApplication" => Some(ToolbarAction::QuitApplication),
        "ToggleFullscreen" => Some(ToolbarAction::ToggleFullscreen),
        "ToggleToolbarCollapse" => Some(ToolbarAction::ToggleToolbarCollapse),
        "ToggleToolsPopover" => Some(ToolbarAction::ToggleToolsPopover),
        "CycleTheme" => Some(ToolbarAction::CycleTheme),
        "CopyHostId" => Some(ToolbarAction::CopyHostId),
        "SendSpecialKey:super" => Some(ToolbarAction::SendSpecialKey(SpecialKey::Super)),
        "SendSpecialKey:ctrl_alt_del" => {
            Some(ToolbarAction::SendSpecialKey(SpecialKey::CtrlAltDel))
        }
        "SendSpecialKey:f9_next_monitor" => {
            Some(ToolbarAction::SendSpecialKey(SpecialKey::F9NextMonitor))
        }
        "SelectToolTab:chat" => Some(ToolbarAction::SelectToolTab(ToolTab::Chat)),
        "SelectToolTab:files" => Some(ToolbarAction::SelectToolTab(ToolTab::Files)),
        "SelectToolTab:clipboard" => Some(ToolbarAction::SelectToolTab(ToolTab::Clipboard)),
        "SelectToolTab:audio" => Some(ToolbarAction::SelectToolTab(ToolTab::Audio)),
        "SetTheme:auto-time" => Some(ToolbarAction::SetTheme(ThemeName::AutoTime)),
        "SetTheme:auto-os" => Some(ToolbarAction::SetTheme(ThemeName::AutoOs)),
        "SetTheme:onedark" => Some(ToolbarAction::SetTheme(ThemeName::Onedark)),
        "SetTheme:onelight" => Some(ToolbarAction::SetTheme(ThemeName::Onelight)),
        "SetTheme:vscode-dark" => Some(ToolbarAction::SetTheme(ThemeName::VscodeDark)),
        "SetTheme:vscode-light" => Some(ToolbarAction::SetTheme(ThemeName::VscodeLight)),
        "SetTheme:gruvbox-dark" => Some(ToolbarAction::SetTheme(ThemeName::GruvboxDark)),
        "SetTheme:gruvbox-light" => Some(ToolbarAction::SetTheme(ThemeName::GruvboxLight)),
        "SetLanguage:vi" => Some(ToolbarAction::SetLanguage(LanguageCode::Vi)),
        "SetLanguage:en" => Some(ToolbarAction::SetLanguage(LanguageCode::En)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decide_window_close_matrix() {
        assert_eq!(
            decide_window_close(true, true, false),
            CloseDisposition::HideToTray
        );
        assert_eq!(
            decide_window_close(true, false, false),
            CloseDisposition::ExitApplication
        );
        assert_eq!(
            decide_window_close(false, true, false),
            CloseDisposition::ExitApplication
        );
        assert_eq!(
            decide_window_close(true, true, true),
            CloseDisposition::ExitApplication
        );
    }

    #[test]
    fn test_resolve_webview_data_dir_from_prefers_writable_local_appdata() {
        let fallback_tmp = PathBuf::from("/tmp");
        assert_eq!(
            resolve_webview_data_dir_from(
                Some(r"C:\Users\Alice\AppData\Local"),
                Some(r"C:\Users\Alice\AppData\Roaming"),
                Some(r"C:\Users\Alice"),
                &fallback_tmp,
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
                .join("ultradesk-rust")
                .join("WebView2")
        );
        assert_eq!(
            resolve_webview_data_dir_from(
                None,
                Some(r"C:\Users\Alice\AppData\Roaming"),
                Some(r"C:\Users\Alice"),
                &fallback_tmp,
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Roaming")
                .join("ultradesk-rust")
                .join("WebView2")
        );
        assert_eq!(
            resolve_webview_data_dir_from(None, None, None, &fallback_tmp),
            fallback_tmp.join("ultradesk-rust-webview2")
        );
    }
}
