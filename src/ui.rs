// The window. Everything is drawn here and works with the left mouse button and the wheel alone,
// because players are often checked over a remote session that passes nothing else.
use crate::report::{self, category, column, Report, CATEGORIES, KINDS};
use crate::scan::{Options, Progress, State};
use crate::sigs::{Game, Level::{self, *}};
use crate::theme::{self, Picture};
use crate::win::{self, fmt, w};
use std::cell::RefCell;
use std::collections::HashSet;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::Graphics::GdiPlus::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

// Colours, 0xRRGGBB, or 0xAARRGGBB for a see-through layer over the wallpaper. Grey, except for what means something.
const INK: u32 = 0x141414;
const LINE: u32 = 0x24FFFFFF;
const EDGE: u32 = 0x3CFFFFFF;
const TEXT: u32 = 0xF0F0F0;
const SOFT: u32 = 0xCCCCCC;
const MUTE: u32 = 0xA0A0A0;
const FAINT: u32 = 0x767676;
const HOVER: u32 = 0x12FFFFFF;
const RAISED: u32 = 0x16FFFFFF;
const SEL: u32 = 0xDADADA;
const BAR: u32 = 0x808080;
const PANEL: u32 = 0xF2151515;
const HIGH: u32 = 0xE58A90;
const MED: u32 = 0xDBBB74;
const INFO: u32 = 0xB4B4B4;
const OK: u32 = 0x86C79E;
/// Height of the bar with the tabs, and of the one along the bottom.
const TOP: i32 = 46;
const BOTTOM: i32 = 44;

fn tone(l: Level) -> u32 {
    match l {
        High => HIGH,
        Medium => MED,
        Info => INFO,
    }
}

#[derive(Clone, Copy)]
enum F {
    Small,
    Body,
    Bold,
    Mono,
    Title,
    Big,
    Huge,
    Mark,
    Logo,
}
const FONTS: &[(i32, i32)] = &[(13, 400), (15, 400), (15, 600), (14, 400), (18, 600), (28, 600), (84, 600), (20, 400), (108, 400)];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tab {
    Summary,
    Findings,
    Timeline,
    Evidence,
    Log,
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Act {
    Pick(Game),
    Start,
    Elevate,
    Nav(Tab),
    Level(Option<Level>),
    Kind(&'static str),
    Group(usize),
    GoGroup(usize),
    Section(usize),
    Row(usize),
    CloseRow,
    /// A bar of the activity strip.
    Slice(usize),
    ClearSpan,
    Event(usize),
    OpenReport,
    OpenFolder,
    Copy,
    Again,
    Minimise,
    Maximise,
    Close,
}
/// Work that has to wait until the window state is released.
enum Later {
    Nothing,
    Scan,
    Elevate,
    Open(String),
    Folder(String),
    Copy(Vec<std::path::PathBuf>),
    Show(SHOW_WINDOW_CMD),
    Close,
}

#[derive(Clone, Copy, Default)]
struct Scroller {
    pos: i32,
    content: i32,
    view: RECT,
}
impl Scroller {
    fn height(&self) -> i32 {
        self.view.bottom - self.view.top
    }
    fn thumb(&self, min: i32) -> Option<(i32, i32)> {
        let h = self.height();
        if self.content <= h || h <= 0 {
            return None;
        }
        let len = ((h as i64 * h as i64 / self.content as i64) as i32).max(min).min(h);
        Some((self.view.top + ((h - len) as i64 * self.pos as i64 / (self.content - h) as i64) as i32, len))
    }
    fn clamp(&mut self) {
        self.pos = self.pos.clamp(0, (self.content - self.height()).max(0));
    }
}

fn rc(l: i32, t: i32, r: i32, b: i32) -> RECT {
    RECT { left: l, top: t, right: r, bottom: b }
}
fn inside(r: &RECT, p: (i32, i32)) -> bool {
    p.0 >= r.left && p.0 < r.right && p.1 >= r.top && p.1 < r.bottom
}
fn bgr(c: u32) -> u32 {
    (c & 0xFF) << 16 | (c & 0xFF00) | c >> 16
}
fn win_path(s: &str) -> bool {
    s.len() < 400 && s.get(1..3) == Some(":\\")
}
fn low(s: &str) -> String {
    s.to_lowercase()
}
/// "2026-12-22 00:34", or nothing.
fn stamp(t: win::Ft) -> String {
    if t > 0 {
        fmt(t)[..16].into()
    } else {
        String::new()
    }
}

struct Ui {
    dc: HDC,
    k: f32,
    /// Iosevka, and the same sizes in a Windows font for text Iosevka has no letters for.
    fonts: Vec<HFONT>,
    other: Vec<HFONT>,
    /// Whether Iosevka and the logo could be loaded.
    own: (bool, bool),
    picture: Picture,
    backdrop: (HBITMAP, i32, i32),
    hits: Vec<(RECT, Act)>,
    mouse: (i32, i32),
    clip: RECT,
    scroll: [Scroller; 3],
}
impl Ui {
    fn px(&self, v: i32) -> i32 {
        (v as f32 * self.k).round() as i32
    }
    fn make_fonts(&mut self) {
        unsafe {
            for f in self.fonts.drain(..).chain(self.other.drain(..)) {
                DeleteObject(f);
            }
        }
        let make = |size: i32, weight: i32, face: &str| unsafe { CreateFontW(-self.px(size), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, w(face).as_ptr()) };
        let fonts = FONTS.iter().enumerate().map(|(i, (size, weight))| {
            make(*size, *weight, match (i >= F::Mark as usize, self.own.0) {
                (true, _) => "discord-rice icons",
                (_, false) => "Consolas",
                _ if *weight == 600 => "Iosevka Semibold",
                _ => "Iosevka",
            })
        }).collect();
        let other = FONTS.iter().map(|(size, weight)| make(*size - 1, *weight, "Segoe UI")).collect();
        (self.fonts, self.other) = (fonts, other);
    }
    /// Selects the font for a text: a file name in Chinese, say, is not left as a row of boxes.
    fn pick(&self, t: &[u16], f: F) {
        unsafe {
            SelectObject(self.dc, self.fonts[f as usize]);
            if t.iter().all(|c| (32..127).contains(c)) {
                return;
            }
            let mut g = vec![0u16; t.len()];
            GetGlyphIndicesW(self.dc, t.as_ptr(), t.len() as i32, g.as_mut_ptr(), GGI_MARK_NONEXISTING_GLYPHS);
            if g.iter().zip(t).any(|(g, c)| *g == 0xFFFF && *c >= 32) {
                SelectObject(self.dc, self.other[f as usize]);
            }
        }
    }
    fn line(&self, f: F) -> i32 {
        self.px((FONTS[f as usize].0 * 3 + 1) / 2)
    }
    fn fill(&self, r: RECT, c: u32) {
        unsafe {
            if c >> 24 == 0 {
                SetDCBrushColor(self.dc, bgr(c));
                FillRect(self.dc, &r, GetStockObject(DC_BRUSH));
                return;
            }
            let (mut g, mut b) = (null_mut(), null_mut());
            GdipCreateFromHDC(self.dc, &mut g);
            GdipCreateSolidFill(c, &mut b);
            GdipFillRectangleI(g, b as *mut _, r.left, r.top, r.right - r.left, r.bottom - r.top);
            GdipDeleteBrush(b as *mut _);
            GdipDeleteGraphics(g);
        }
    }
    fn round(&self, r: RECT, radius: i32, c: u32) {
        self.shape(r, radius, c, false);
    }
    fn outline(&self, r: RECT, radius: i32, c: u32) {
        self.shape(rc(r.left, r.top, r.right - 1, r.bottom - 1), radius, c, true);
    }
    fn shape(&self, r: RECT, radius: i32, c: u32, line: bool) {
        let (x, y, wd, h) = (r.left, r.top, r.right - r.left, r.bottom - r.top);
        let d = (self.px(radius) * 2).min(wd).min(h);
        if d <= 0 {
            return;
        }
        let c = if c >> 24 == 0 { 0xFF000000 | c } else { c };
        unsafe {
            // Made anew each time, because GDI+ takes over the clip area only at this point.
            let (mut g, mut p) = (null_mut(), null_mut());
            GdipCreateFromHDC(self.dc, &mut g);
            GdipSetSmoothingMode(g, SmoothingModeAntiAlias);
            GdipCreatePath(FillModeAlternate, &mut p);
            GdipAddPathArcI(p, x, y, d, d, 180.0, 90.0);
            GdipAddPathArcI(p, x + wd - d, y, d, d, 270.0, 90.0);
            GdipAddPathArcI(p, x + wd - d, y + h - d, d, d, 0.0, 90.0);
            GdipAddPathArcI(p, x, y + h - d, d, d, 90.0, 90.0);
            GdipClosePathFigure(p);
            if line {
                let mut pen = null_mut();
                GdipCreatePen1(c, 1.0, UnitPixel, &mut pen);
                GdipDrawPath(g, pen, p);
                GdipDeletePen(pen);
            } else {
                let mut b = null_mut();
                GdipSetPixelOffsetMode(g, PixelOffsetModeHalf);
                GdipCreateSolidFill(c, &mut b);
                GdipFillPath(g, b as *mut _, p);
                GdipDeleteBrush(b as *mut _);
            }
            GdipDeletePath(p);
            GdipDeleteGraphics(g);
        }
    }
    /// A thin box with its name set into the top line, like a shelf in steam-rice.
    fn shelf(&self, r: RECT, name: &str) {
        let (a, b) = (r.left + self.px(12), r.left + self.px(28) + self.width(name, F::Bold));
        self.fill(rc(r.left, r.top, a, r.top + 1), EDGE);
        self.fill(rc(b, r.top, r.right, r.top + 1), EDGE);
        self.fill(rc(r.left, r.top + 1, r.left + 1, r.bottom), EDGE);
        self.fill(rc(r.right - 1, r.top + 1, r.right, r.bottom), EDGE);
        self.fill(rc(r.left + 1, r.bottom - 1, r.right - 1, r.bottom), EDGE);
        self.one(a + self.px(8), r.top - self.line(F::Bold) / 2, b - a, name, F::Bold, TEXT);
    }
    fn logo(&self, x: i32, y: i32, f: F, c: u32) {
        if self.own.1 {
            self.one(x, y, self.px(150), theme::LOGO, f, c);
        }
    }
    /// "# findings", the way a page starts.
    fn title(&self, x: i32, y: i32, wd: i32, s: &str) {
        self.one(x, y, wd, "#", F::Title, FAINT);
        self.one(x + self.px(18), y, wd - self.px(18), s, F::Title, TEXT);
    }
    fn draw(&self, r: &mut RECT, s: &str, f: F, c: u32, flags: u32) -> i32 {
        let t: Vec<u16> = s.encode_utf16().take(3000).collect();
        // Windows reads past the start of an empty text and crashes.
        if t.is_empty() {
            return 0;
        }
        unsafe {
            self.pick(&t, f);
            SetTextColor(self.dc, bgr(c));
            DrawTextW(self.dc, t.as_ptr(), t.len() as i32, r, flags | DT_NOPREFIX)
        }
    }
    fn width(&self, s: &str, f: F) -> i32 {
        let t: Vec<u16> = s.encode_utf16().take(400).collect();
        let mut z = SIZE { cx: 0, cy: 0 };
        unsafe {
            self.pick(&t, f);
            GetTextExtentPoint32W(self.dc, t.as_ptr(), t.len() as i32, &mut z);
        }
        z.cx
    }
    /// One line, cut with dots when it does not fit.
    fn one(&self, x: i32, y: i32, wd: i32, s: &str, f: F, c: u32) {
        if y < self.clip.bottom && y + self.line(f) > self.clip.top && wd > 0 {
            // A path that does not fit loses its middle, so the file name stays readable.
            let name = if win_path(s) { format!("...\\{}", s.rsplit('\\').next().unwrap_or(s)) } else { String::new() };
            let long_name = !name.is_empty() && self.width(&name, f) > wd && self.width(s, f) > wd;
            let cut = if name.is_empty() || long_name { DT_END_ELLIPSIS } else { DT_PATH_ELLIPSIS };
            let s = if long_name { &name } else { s };
            self.draw(&mut rc(x, y, x + wd, y + self.line(f)), s, f, c, DT_SINGLELINE | cut | DT_VCENTER);
        }
    }
    fn right(&self, x: i32, y: i32, s: &str, f: F, c: u32) -> i32 {
        let wd = self.width(s, f);
        self.one(x - wd, y, wd + 2, s, f, c);
        wd
    }
    /// As many lines as it takes; returns the height.
    fn wrap(&self, x: i32, y: i32, wd: i32, s: &str, f: F, c: u32) -> i32 {
        const HOW: u32 = DT_WORDBREAK | DT_EDITCONTROL;
        let mut r = rc(x, y, x + wd.max(20), y);
        self.draw(&mut r, s, f, c, HOW | DT_CALCRECT);
        // A little room above and below, so it lines up with single lines beside it.
        let (h, pad) = (r.bottom - r.top, self.px(1));
        if y < self.clip.bottom && y + h > self.clip.top {
            self.draw(&mut rc(x, y + pad, x + wd.max(20), y + pad + h), s, f, c, HOW);
        }
        h + 2 * pad
    }
    /// Height that `wrap` will take.
    fn tall(&self, wd: i32, s: &str, f: F) -> i32 {
        let mut r = rc(0, 0, wd.max(20), 0);
        self.draw(&mut r, s, f, TEXT, DT_WORDBREAK | DT_EDITCONTROL | DT_CALCRECT);
        r.bottom + 2 * self.px(1)
    }
    /// Makes an area clickable and tells whether the mouse is over it.
    fn hit(&mut self, r: RECT, a: Act) -> bool {
        let c = rc(r.left.max(self.clip.left), r.top.max(self.clip.top), r.right.min(self.clip.right), r.bottom.min(self.clip.bottom));
        if c.left >= c.right || c.top >= c.bottom {
            return false;
        }
        self.hits.push((c, a));
        inside(&c, self.mouse)
    }
    fn button(&mut self, r: RECT, s: &str, a: Act, main: bool) {
        let hot = self.hit(r, a);
        self.round(r, 3, match (main, hot) {
            (true, false) => SEL,
            (true, true) => 0xFAFAFA,
            (false, false) => RAISED,
            (false, true) => 0x30FFFFFF,
        });
        if !main {
            self.outline(r, 3, EDGE);
        }
        self.draw(&mut r.clone(), s, F::Bold, if main { INK } else { TEXT }, DT_SINGLELINE | DT_CENTER | DT_VCENTER);
    }
    /// A row of filters; returns the height used.
    fn chips(&mut self, x: i32, y: i32, wd: i32, list: &[(String, usize, Act, bool)]) -> i32 {
        let (h, mut cx, mut cy) = (self.px(28), x, y);
        for (name, n, act, on) in list {
            let n = n.to_string();
            let (a, b) = (self.width(name, F::Body), self.width(&n, F::Body));
            let full = a + b + self.px(30);
            if cx + full > x + wd && cx > x {
                cx = x;
                cy += h + self.px(4);
            }
            let r = rc(cx, cy, cx + full, cy + h);
            let hot = self.hit(r, *act);
            if *on || hot {
                self.round(r, 3, if *on { SEL } else { HOVER });
            }
            if !*on {
                self.outline(r, 3, if hot { EDGE } else { LINE });
            }
            let ty = cy + (h - self.line(F::Body)) / 2;
            self.one(cx + self.px(11), ty, a + 2, name, F::Body, if *on { INK } else { SOFT });
            self.one(cx + self.px(19) + a, ty, b + 2, &n, F::Body, if *on { 0x555555 } else { MUTE });
            cx += full + self.px(4);
        }
        cy + h - y
    }
    /// Starts a scrolling area and returns where its content begins.
    fn begin(&mut self, i: usize, view: RECT) -> i32 {
        self.scroll[i].view = view;
        self.scroll[i].clamp();
        unsafe {
            SaveDC(self.dc);
            IntersectClipRect(self.dc, view.left, view.top, view.right, view.bottom);
        }
        self.clip = view;
        view.top - self.scroll[i].pos
    }
    fn end(&mut self, i: usize, bottom: i32, all: RECT) {
        unsafe { RestoreDC(self.dc, -1) };
        self.clip = all;
        let s = &mut self.scroll[i];
        s.content = bottom - (s.view.top - s.pos);
        // The content got shorter, for example after a filter: the next paint starts further up.
        s.clamp();
        let s = *s;
        if let Some((y, len)) = s.thumb(self.px(36)) {
            let r = rc(s.view.right - self.px(9), y + 2, s.view.right - self.px(3), y + len - 2);
            let hot = self.mouse.0 >= s.view.right - self.px(14) && inside(&s.view, self.mouse);
            self.round(r, 2, if hot { 0x90FFFFFF } else { 0x40FFFFFF });
        }
    }
}

struct App {
    u: Ui,
    o: Options,
    admin: bool,
    note: String,
    scanning: bool,
    shown: f64,
    progress: Arc<Mutex<Progress>>,
    rep: Option<Report>,
    tab: Tab,
    level: Option<Level>,
    kind: &'static str,
    open: HashSet<usize>,
    section: usize,
    row: Option<usize>,
    /// Timeline rows that pass the filter.
    rows: Vec<usize>,
    /// Column widths of the table on screen, and what they were worked out for.
    cols: (usize, i32, Vec<i32>),
    drag: Option<(usize, i32)>,
    down: Option<Act>,
    /// The part of the activity strip that is picked, where the drag began, and what was picked before it.
    span: Option<(usize, usize)>,
    anchor: Option<(usize, Option<(usize, usize)>)>,
    strip: RECT,
    zoomed: bool,
    begun: Instant,
    /// When the report was put on the clipboard, and whether that worked.
    copied: Option<(Instant, bool)>,
}

const WM_DONE: u32 = WM_APP + 1;
static RESULT: Mutex<Option<Report>> = Mutex::new(None);
thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}
fn with<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|a| a.try_borrow_mut().ok().and_then(|mut a| a.as_mut().map(f)))
}

const READS: &[&str] = &[
    "Running programs, and the memory of the game", "Which programs were started, and when", "Deleted, renamed and changed files", "File and folder names, programs and scripts in folders, and the Recycle Bin",
    "Opened folders, Explorer searches and typed commands", "Drivers, startup programs and Windows logs",
    "Websites looked up or visited: only cheat sites and cheat downloads are shown",
];
fn reads(g: Game) -> impl Iterator<Item = &'static str> {
    READS.iter().copied().chain([match g {
        Game::Cs => "Steam accounts used on this PC",
        Game::Minecraft => "Mods, game logs, and the names of Minecraft accounts",
    }])
}

impl App {
    fn paint(&mut self, wd: i32, h: i32) {
        let all = rc(0, 0, wd, h);
        self.u.hits.clear();
        self.u.clip = all;
        self.wallpaper(wd, h);
        unsafe { SetBkMode(self.u.dc, TRANSPARENT as i32) };
        let area = rc(0, self.u.px(TOP), wd, h - self.u.px(BOTTOM));
        if self.scanning {
            self.scan_page(area);
        } else if let Some(r) = self.rep.take() {
            match self.tab {
                Tab::Summary => self.summary(&r, area),
                Tab::Findings => self.findings(&r, area),
                Tab::Timeline => self.timeline(&r, area),
                Tab::Evidence => self.evidence(&r, area),
                Tab::Log => self.log(&r, area),
            }
            self.rep = Some(r);
        } else {
            self.start_page(area);
        }
        self.top_bar(wd);
        self.bottom_bar(wd, h);
    }
    fn wallpaper(&mut self, wd: i32, h: i32) {
        let u = &mut self.u;
        unsafe {
            if (u.backdrop.1, u.backdrop.2) != (wd, h) {
                DeleteObject(u.backdrop.0);
                u.backdrop = (u.picture.backdrop(wd, h), wd, h);
            }
            if u.backdrop.0.is_null() {
                return u.fill(rc(0, 0, wd, h), INK);
            }
            let dc = CreateCompatibleDC(u.dc);
            let old = SelectObject(dc, u.backdrop.0);
            BitBlt(u.dc, 0, 0, wd, h, dc, 0, 0, SRCCOPY);
            SelectObject(dc, old);
            DeleteDC(dc);
        }
    }

    /// Logo, tabs in brackets, a cursor, and the window buttons. The rest of the bar moves the window.
    fn top_bar(&mut self, wd: i32) {
        let (tab, zoomed) = (self.tab, self.zoomed);
        let u = &mut self.u;
        let h = u.px(TOP);
        u.fill(rc(0, h - 1, wd, h), EDGE);
        u.logo(u.px(14), (h - u.line(F::Mark)) / 2, F::Mark, TEXT);
        let ty = (h - u.line(F::Body)) / 2;
        let mut x = u.px(44);
        u.one(x, ty, u.px(90), "ss-rice", F::Bold, TEXT);
        x += u.width("ss-rice", F::Bold) + u.px(20);
        let cell = u.width("[", F::Bold);
        if let Some(r) = self.rep.as_ref().filter(|_| !self.scanning) {
            let rows = r.sections.iter().map(|s| s.rows.len()).sum::<usize>();
            for (t, name, n) in [
                (Tab::Summary, "summary", 0), (Tab::Findings, "findings", r.findings.len()), (Tab::Timeline, "timeline", r.events.len()),
                (Tab::Evidence, "evidence", rows), (Tab::Log, "scan log", r.skips.len()),
            ] {
                let n = if n > 0 { n.to_string() } else { String::new() };
                let (a, b) = (u.width(name, F::Bold), if n.is_empty() { 0 } else { u.width(&n, F::Small) + cell });
                let full = a + b + 2 * cell;
                let hot = u.hit(rc(x, 0, x + full + u.px(8), h - 1), Act::Nav(t));
                if tab == t {
                    u.one(x, ty, cell + 2, "[", F::Bold, MUTE);
                    u.one(x + full - cell, ty, cell + 2, "]", F::Bold, MUTE);
                }
                u.one(x + cell, ty, a + 2, name, if tab == t { F::Bold } else { F::Body }, if tab == t || hot { TEXT } else { SOFT });
                if !n.is_empty() {
                    u.one(x + 2 * cell + a, ty + u.px(1), b, &n, F::Small, MUTE);
                }
                x += full + u.px(8);
            }
            x += u.px(4);
        } else {
            let s = if self.scanning { format!("scanning for {} cheats", low(self.o.game.short())) } else { "screenshare scanner".into() };
            u.one(x, ty, wd, &s, F::Body, MUTE);
            x += u.width(&s, F::Body) + u.px(10);
        }
        if self.begun.elapsed().as_millis() / 530 % 2 == 0 {
            u.fill(rc(x, ty + u.px(3), x + cell, ty + u.px(20)), SOFT);
        }
        let bw = u.px(40);
        for (i, (a, sign)) in [(Act::Close, "\u{D7}"), (Act::Maximise, if zoomed { "-" } else { "+" }), (Act::Minimise, "_")].into_iter().enumerate() {
            let r = rc(wd - (i as i32 + 1) * bw, 0, wd - i as i32 * bw, h - 1);
            let hot = u.hit(r, a);
            let (s, c) = (u.px(if hot { 18 } else { 12 }), if !hot { 0x70FFFFFF } else if i == 0 { HIGH } else { SEL });
            let (dx, dy) = ((r.left + r.right - s) / 2, (r.top + r.bottom - s) / 2);
            u.round(rc(dx, dy, dx + s, dy + s), 9, c);
            if hot {
                u.draw(&mut r.clone(), sign, F::Bold, INK, DT_SINGLELINE | DT_CENTER | DT_VCENTER);
            }
        }
    }

    fn bottom_bar(&mut self, wd: i32, h: i32) {
        let u = &mut self.u;
        let y = h - u.px(BOTTOM);
        u.fill(rc(0, y, wd, h), 0x50000000);
        u.fill(rc(0, y, wd, y + 1), EDGE);
        let ty = y + (u.px(BOTTOM) - u.line(F::Body)) / 2;
        let rep = self.rep.as_ref().filter(|_| !self.scanning);
        let word = if self.scanning { "scan" } else if rep.is_some() { "done" } else { "ready" };
        let bw = u.width(word, F::Bold) + u.px(24);
        u.fill(rc(0, y + 1, bw, h), SEL);
        u.one(u.px(12), ty, bw, word, F::Bold, INK);
        let mut right = wd - u.px(10);
        let text = match rep {
            Some(r) => {
                for (s, a, main) in [("scan again", Act::Again, false), ("show files", Act::OpenFolder, false), ("copy report", Act::Copy, false), ("open report", Act::OpenReport, true)] {
                    let w = u.width(s, F::Bold) + u.px(24);
                    u.button(rc(right - w, y + u.px(8), right, h - u.px(7)), s, a, main);
                    right -= w + u.px(6);
                }
                match self.copied.filter(|x| x.0.elapsed().as_secs() < 8) {
                    Some((_, true)) => "copied, paste with Ctrl+V".into(),
                    Some(_) => "copying failed, use show files".into(),
                    None => format!("{} \u{B7} {} \u{B7} {} failed", if r.admin { "admin" } else { "not admin" }, report::span(r.secs), r.failed),
                }
            }
            None if self.scanning => "reading only, nothing is changed or sent".into(),
            None => if self.admin { "administrator".into() } else { "not administrator".into() },
        };
        u.one(bw + u.px(14), ty, right - bw - u.px(if wd > u.px(960) { 90 } else { 24 }), &text, F::Body, MUTE);
        if wd > u.px(960) {
            u.right(right - u.px(8), ty, &format!("v{}", crate::VERSION), F::Body, FAINT);
        }
    }

    fn start_page(&mut self, area: RECT) {
        let u = &mut self.u;
        let x = u.px(40);
        let wide = (area.right - 2 * x).min(u.px(860));
        let mut y = u.begin(0, area) + u.px(34);
        let tx = x + u.px(140);
        u.logo(x, y - u.px(24), F::Logo, SOFT);
        let mut ty = y + u.px(8);
        u.one(tx, ty, wide - u.px(140), "check this pc for cheats", F::Big, TEXT);
        ty += u.line(F::Big) + u.px(4);
        u.wrap(tx, ty, wide - u.px(140), "The scan only reads: it changes nothing and sends nothing anywhere.", F::Body, SOFT);
        y += u.px(128);
        // The game decides which cheats and which checks a scan looks for.
        let (cw, ch) = ((wide - u.px(12)) / 2, u.px(62));
        for (i, (g, name, about)) in [(Game::Cs, "counter-strike", "CS:GO legacy and CS2"), (Game::Minecraft, "minecraft", "Java Edition, any launcher")].into_iter().enumerate() {
            let l = x + i as i32 * (cw + u.px(12));
            let r = rc(l, y, l + cw, y + ch);
            let (hot, on) = (u.hit(r, Act::Pick(g)), self.o.game == g);
            u.round(r, 3, if on { SEL } else if hot { 0x20FFFFFF } else { 0x0AFFFFFF });
            if !on {
                u.outline(r, 3, EDGE);
            }
            u.one(l + u.px(18), y + u.px(11), cw, name, F::Bold, if on { INK } else { TEXT });
            u.one(l + u.px(18), y + u.px(33), cw, about, F::Body, if on { 0x444444 } else { MUTE });
            if on {
                u.right(l + cw - u.px(18), y + u.px(11), "[x]", F::Bold, INK);
            } else {
                u.right(l + cw - u.px(18), y + u.px(11), "[ ]", F::Bold, FAINT);
            }
        }
        y += ch + u.px(28);
        let first = y;
        y += u.px(18);
        for r in reads(self.o.game) {
            u.one(x + u.px(18), y, u.px(20), "-", F::Body, FAINT);
            u.one(x + u.px(36), y, wide - u.px(50), r, F::Body, SOFT);
            y += u.px(23);
        }
        y += u.px(10);
        u.shelf(rc(x, first, x + wide, y), "what it reads");
        y += u.px(26);
        let first = y;
        y += u.px(20);
        y += u.wrap(x + u.px(18), y, wide - u.px(36), &format!("{}. It stays on this PC until you send it to someone.", self.o.out_dir.display()), F::Body, SOFT) + u.px(14);
        u.shelf(rc(x, first, x + wide, y), "where the report goes");
        y += u.px(22);
        let bh = u.px(40);
        if self.admin {
            u.button(rc(x, y, x + u.px(240), y + bh), "agree and start the scan", Act::Start, true);
        } else {
            u.button(rc(x, y, x + u.px(290), y + bh), "agree and scan as administrator", Act::Elevate, true);
            u.button(rc(x + u.px(300), y, x + u.px(550), y + bh), "scan without administrator", Act::Start, false);
        }
        y += bh + u.px(12);
        if !self.admin {
            y += u.wrap(x, y, wide, "Without administrator rights the scan skips Prefetch, deleted files and several other records.", F::Body, MUTE) + u.px(8);
        }
        if !self.note.is_empty() {
            y += u.wrap(x, y, wide, &self.note, F::Body, MED);
        }
        let all = rc(0, 0, area.right, area.bottom + u.px(BOTTOM));
        u.end(0, y + u.px(20), all);
    }

    fn scan_page(&mut self, area: RECT) {
        let u = &mut self.u;
        let (wd, h) = (area.right, area.bottom);
        let p = self.progress.lock().unwrap();
        self.shown = self.shown.max(p.fraction().min(0.995));
        let m = u.px(20);
        let mut y = area.top + u.px(8);
        // A low window gets a smaller number, so the names below keep their room.
        let big = if h - y > u.px(560) { F::Huge } else { F::Big };
        u.one(m - u.px(3), y, wd - 2 * m, &format!("{}%", (self.shown * 100.0) as i32), big, TEXT);
        y += u.line(big) + u.px(if h - y > u.px(560) { -4 } else { 6 });
        // A bar of blocks, like the sliders in the rice settings.
        const CELLS: i32 = 50;
        let on = (self.shown * CELLS as f64) as i32;
        for i in 0..CELLS {
            let at = |i: i32| m + (wd - 2 * m + u.px(3)) * i / CELLS;
            u.fill(rc(at(i), y, at(i + 1) - u.px(3), y + u.px(20)), if i < on { 0xB0B0B0 } else if i == on { 0xFFFFFF } else { 0x20FFFFFF });
        }
        y += u.px(30);
        let done = p.steps.iter().filter(|s| !matches!(s.state, State::Waiting | State::Running)).count();
        u.one(m, y, wd - 2 * m, &format!("{done} of {} checks done", p.list.len()), F::Body, SOFT);
        u.right(wd - m, y, &report::span(p.begun.elapsed().as_secs_f64()), F::Body, SOFT);
        y += u.px(38);
        // As many columns as fit, so every step stays on screen.
        let rh = u.px(24);
        let ncol = (p.list.len() as i32 * rh + h - y - 1) / (h - y - u.px(8)).max(rh);
        let ncol = ncol.clamp(2, 4);
        let per = (p.list.len() as i32 + ncol - 1) / ncol;
        let gap = u.px(16);
        let cw = (wd - 2 * m + gap) / ncol;
        let cell = u.width("0", F::Body);
        for (i, (s, st)) in p.list.iter().zip(&p.steps).enumerate() {
            let (cx, cy) = (m + i as i32 / per * cw, y + i as i32 % per * rh);
            let (c, side) = match st.state {
                State::Waiting => (FAINT, String::new()),
                State::Running => (TEXT, format!("{:.1} s", st.started.map_or(0.0, |t| t.elapsed().as_secs_f64()))),
                State::Done => (SOFT, format!("{:.1} s", st.secs)),
                State::Skipped | State::Failed => (MUTE, String::new()),
            };
            // Like the lines of a Linux system starting up.
            let (word, mark) = match (st.state, st.worst) {
                (State::Done, Some(High)) => ("high", HIGH),
                (State::Done, Some(Medium)) => (" med", MED),
                (State::Done, _) => (" ok", OK),
                (State::Running, _) => (" ..", TEXT),
                (State::Skipped, _) => ("skip", MUTE),
                (State::Failed, _) => ("fail", HIGH),
                (State::Waiting, _) => ("", FAINT),
            };
            let side = if cw < u.px(330) { String::new() } else { side };
            u.one(cx, cy, cell * 2, "[", F::Body, FAINT);
            u.one(cx + cell, cy, cell * 5, word, F::Body, mark);
            u.one(cx + cell * 5, cy, cell * 2, "]", F::Body, FAINT);
            let sw = u.right(cx + cw - gap, cy, &side, F::Small, MUTE);
            u.one(cx + cell * 7, cy, cw - gap - cell * 7 - sw - u.px(2), &low(s.name), F::Body, c);
        }
    }

    fn summary(&mut self, r: &Report, area: RECT) {
        let u = &mut self.u;
        let all = u.clip;
        let x = area.left + u.px(28);
        let wide = area.right - x - u.px(28);
        // Text inside a box.
        let (ix, iw) = (x + u.px(18), wide - u.px(36));
        let mut y = u.begin(0, area) + u.px(20);
        u.one(x, y, wide, &low(r.verdict), F::Big, r.level.map_or(OK, tone));
        y += u.line(F::Big) + u.px(4);
        y += u.wrap(x, y, wide.min(u.px(860)), &r.verdict_text, F::Body, SOFT) + u.px(4);
        if !r.admin {
            y += u.wrap(x, y, wide, "Not run as administrator, so several checks were skipped.", F::Body, MED) + u.px(4);
        }
        if !r.error.is_empty() {
            y += u.wrap(x, y, wide, &r.error, F::Body, MED) + u.px(4);
        }
        y += u.px(12);
        // Three panes that touch.
        let (tw, th) = (u.px(150), u.px(58));
        for (i, (l, n)) in [High, Medium, Info].iter().zip(r.counts).enumerate() {
            let b = rc(x + i as i32 * tw, y, x + (i as i32 + 1) * tw + 1, y + th);
            let hot = u.hit(rc(b.left, b.top, b.right - 1, b.bottom), Act::Level(Some(*l)));
            u.fill(b, if hot { 0x20FFFFFF } else { 0x0AFFFFFF });
            for e in [rc(b.left, b.top, b.right, b.top + 1), rc(b.left, b.bottom - 1, b.right, b.bottom), rc(b.left, b.top + 1, b.left + 1, b.bottom - 1)] {
                u.fill(e, EDGE);
            }
            if i == 2 {
                u.fill(rc(b.right - 1, b.top + 1, b.right, b.bottom - 1), EDGE);
            }
            let n = n.to_string();
            let nw = u.width(&n, F::Big);
            u.one(b.left + u.px(14), y + (th - u.line(F::Big)) / 2, nw + 2, &n, F::Big, if n == "0" { FAINT } else { tone(*l) });
            u.one(b.left + u.px(22) + nw, y + u.px(20), tw, &low(l.name()), F::Body, MUTE);
        }
        y += th + u.px(30);

        // Activity over the scan window.
        let first = y;
        y += u.px(42);
        let (tall, n) = (u.px(60), r.strip.len() as i32);
        let most = r.strip.iter().map(|s| s.events).max().unwrap_or(0).max(1) as f64;
        self.strip = rc(ix, y, ix + iw, y + tall);
        let mut over = None;
        for (i, s) in r.strip.iter().enumerate() {
            let (a, b) = (ix + iw * i as i32 / n, ix + iw * (i as i32 + 1) / n - u.px(3));
            let col = rc(ix + iw * i as i32 / n, y - u.px(4), ix + iw * (i as i32 + 1) / n, y + tall + u.px(10));
            let hot = u.hit(col, Act::Slice(i)) && self.anchor.is_none();
            let on = self.span.is_some_and(|(a, b)| (a..=b).contains(&i));
            if hot {
                over = Some((i, i));
            }
            if on || hot {
                u.fill(col, if on { 0x24FFFFFF } else { HOVER });
            }
            let bh = if s.events == 0 { 1 } else { u.px(3) + ((tall - u.px(3)) as f64 * (s.events as f64 / most).sqrt()) as i32 };
            u.fill(rc(a, y + tall - bh, b, y + tall), if on || hot { SEL } else { BAR });
            if s.high + s.medium > 0 {
                u.fill(rc(a, y + tall + u.px(3), b, y + tall + u.px(8)), if s.high > 0 { HIGH } else { MED });
            }
        }
        let mut free = 0;
        for t in &r.game_starts {
            let gx = ix + ((t - r.since) as f64 / (r.now - r.since).max(1) as f64 * iw as f64) as i32;
            u.fill(rc(gx, y - u.px(4), gx + u.px(2), y + tall), OK);
            let label = format!("game {}", &fmt(*t)[11..16]);
            let lw = u.width(&label, F::Small);
            let lx = gx.min(ix + iw - lw);
            if lx >= free {
                u.one(lx, y - u.px(24), lw + 2, &label, F::Small, OK);
                free = lx + lw + u.px(8);
            }
        }
        y += tall + u.px(12);
        u.one(ix, y, iw, &stamp(r.since), F::Small, MUTE);
        u.right(ix + iw, y, &stamp(r.now), F::Small, MUTE);
        if let Some(s) = over {
            // What the bar under the mouse holds.
            let text = format!("{}: {}", r.span_label(s), r.span_text(s));
            let room = iw - 2 * u.px(130);
            let w = (u.width(&text, F::Small) + 2).min(room);
            u.one(ix + (iw - w) / 2, y, w, &text, F::Small, TEXT);
        }
        y += u.px(22);
        let mut kx = ix;
        for (c, s) in [(BAR, "programs, files and devices"), (HIGH, "high finding"), (MED, "medium finding"), (OK, "game started")] {
            u.fill(rc(kx, y + u.px(5), kx + u.px(10), y + u.px(15)), c);
            let lw = u.width(s, F::Small);
            u.one(kx + u.px(16), y, lw + 2, s, F::Small, MUTE);
            kx += lw + u.px(36);
        }
        y += u.px(28);
        // The picked part.
        u.fill(rc(ix, y, ix + iw, y + 1), LINE);
        y += u.px(8);
        match self.span {
            Some(s) => {
                let label = r.span_label(s);
                let lw = u.width(&label, F::Bold);
                u.one(ix, y, lw + 2, &label, F::Bold, TEXT);
                u.one(ix + lw + u.px(16), y, iw - lw - u.px(16), &r.span_text(s), F::Body, SOFT);
            }
            None => u.one(ix, y, iw, "click a bar to see what happened, or drag over several", F::Body, MUTE),
        }
        y += u.px(30);
        if let Some(span) = self.span {
            let mut list: Vec<(usize, &report::Event)> = r.within(Some(span)).collect();
            let all = list.len();
            // What belongs to a finding comes first, then the newest.
            list.sort_by_key(|e| !e.1.hit);
            let (c1, c2) = (u.px(130), u.px(200));
            for (i, e) in list.into_iter().take(10) {
                let b = rc(x + 1, y, x + wide - 1, y + u.px(26));
                if u.hit(b, Act::Event(i)) {
                    u.fill(b, HOVER);
                }
                if e.hit {
                    u.fill(rc(x + 1, y, x + u.px(4), y + u.px(26)), MED);
                }
                let ty = y + u.px(2);
                u.one(ix, ty, c1, &e.when[5..], F::Body, MUTE);
                u.one(ix + c1, ty, c2 - u.px(12), &e.label, F::Body, TEXT);
                u.one(ix + c1 + c2, ty, iw - c1 - c2, &e.what, F::Body, SOFT);
                y += u.px(26);
            }
            y += u.px(8);
            let mut bx = ix;
            if all > 0 {
                let s = format!("show all {all} in the timeline");
                let w = u.width(&s, F::Bold) + u.px(24);
                u.button(rc(bx, y, bx + w, y + u.px(30)), &s, Act::Nav(Tab::Timeline), true);
                bx += w + u.px(6);
            }
            u.button(rc(bx, y, bx + u.px(70), y + u.px(30)), "clear", Act::ClearSpan, false);
            y += u.px(42);
        }
        u.shelf(rc(x, first, x + wide, y), &format!("last {} hours", r.hours));
        y += u.px(30);

        let top: Vec<(usize, &report::Group)> = r.groups.iter().enumerate().filter(|g| g.1.level == High).take(10).collect();
        if !top.is_empty() {
            let first = y;
            y += u.px(14);
            for (i, g) in top {
                let hot = u.hit(rc(x + 1, y, x + wide - 1, y + u.px(28)), Act::GoGroup(i));
                if hot {
                    u.fill(rc(x + 1, y, x + wide - 1, y + u.px(28)), HOVER);
                }
                let ty = y + u.px(3);
                let when = if g.when > 0 { stamp(g.when) } else { "no date".into() };
                u.right(ix + iw, ty, &when, F::Body, MUTE);
                let (tw, cw) = (u.px(140), if wide > u.px(640) { u.px(215) } else { 0 });
                u.one(ix + iw - tw - cw, ty, cw - u.px(12), &low(&g.check), F::Body, MUTE);
                u.one(ix, ty, u.px(16), ">", F::Bold, if hot { TEXT } else { HIGH });
                u.one(ix + u.px(18), ty, iw - tw - cw - u.px(30), &g.title, F::Body, TEXT);
                y += u.px(28);
            }
            y += u.px(10);
            u.shelf(rc(x, first, x + wide, y), "what stands out");
            y += u.px(30);
        }

        // The PC and the scan, the way a fetch tool shows a system.
        let who = |n: &str| low(r.facts.iter().find(|f| f.name == n).map_or("", |f| f.value.as_str()));
        let first = y;
        y += u.px(22);
        let logo = if wide > u.px(900) { u.px(150) } else { 0 };
        if logo > 0 {
            u.logo(ix, y - u.px(26), F::Logo, SOFT);
            for (i, c) in [0x3A3A3A, 0x6A6A6A, 0xA0A0A0, 0xDADADA, HIGH, MED, OK].into_iter().enumerate() {
                let px = ix + i as i32 * u.px(16);
                u.fill(rc(px, y + u.px(124), px + u.px(16), y + u.px(135)), c);
            }
        }
        let (fx0, fw) = (ix + logo, iw - logo);
        let two = fw > u.px(720);
        let (gap, label) = (u.px(28), u.px(192));
        let cw = if two { (fw - gap) / 2 } else { fw };
        let half = if two { r.facts.len().div_ceil(2) } else { r.facts.len() };
        let mut end = y + if logo > 0 { u.px(136) } else { 0 };
        for (c, part) in r.facts.chunks(half.max(1)).enumerate() {
            let (fx, mut fy) = (fx0 + c as i32 * (cw + gap), y);
            for f in part {
                u.one(fx, fy, label - u.px(8), &low(&f.name), F::Bold, TEXT);
                fy += u.wrap(fx + label, fy, cw - label, if f.value.is_empty() { "-" } else { &f.value }, F::Body, if f.warn { MED } else { SOFT }).max(u.line(F::Bold)) + u.px(4);
            }
            end = end.max(fy);
        }
        end += u.px(12);
        u.shelf(rc(x, first, x + wide, end), &format!("{}@{}", who("User"), who("Computer")));
        self.u.end(0, end + self.u.px(20), all);
    }

    fn findings(&mut self, r: &Report, area: RECT) {
        let u = &mut self.u;
        let x = area.left + u.px(28);
        let wide = area.right - x - u.px(28);
        let all = u.clip;
        let y0 = area.top + u.px(14);
        u.title(x, y0, wide, "findings");
        let mut chips = vec![("all".to_string(), r.findings.len(), Act::Level(None), self.level.is_none())];
        chips.extend([High, Medium, Info].iter().zip(r.counts).map(|(l, n)| (low(l.name()), n, Act::Level(Some(*l)), self.level == Some(*l))));
        let top = y0 + u.px(38) + u.chips(x, y0 + u.px(38), wide, &chips) + u.px(12);
        let mut y = u.begin(0, rc(area.left, top, area.right, area.bottom));
        let time_w = u.px(128);
        for (i, g) in r.groups.iter().enumerate().filter(|g| self.level.is_none_or(|l| l == g.1.level)) {
            let open = self.open.contains(&i);
            let first = y;
            let tx = x + u.px(18);
            let tw = wide - u.px(18) - time_w - u.px(60);
            // The head is measured first, so the highlight can go behind it.
            let title = format!("{}: {}", low(&g.check), g.title);
            let title_h = u.tall(tw, &title, F::Body);
            let single = g.items.len() == 1;
            let detail = &g.items[0].text;
            let below = if !single || detail.is_empty() {
                0
            } else if open {
                u.tall(wide - u.px(18), detail, F::Mono)
            } else {
                u.line(F::Mono)
            };
            let head = rc(x - u.px(10), y, x + wide + u.px(10), (y + title_h + below + u.px(20)).max(y + u.px(30)));
            if u.hit(head, Act::Group(i)) {
                u.fill(rc(head.left, head.top + 1, head.right, head.bottom), HOVER);
            }
            u.fill(rc(x, y, x + wide, y + 1), LINE);
            y += u.px(9);
            u.fill(rc(x + 1, y + u.px(6), x + u.px(8), y + u.px(17)), tone(g.level));
            u.wrap(tx, y, tw, &title, F::Body, TEXT);
            u.right(x + wide, y, &stamp(g.when), F::Body, MUTE);
            if !single {
                u.right(x + wide - time_w - u.px(8), y, &g.items.len().to_string(), F::Bold, SOFT);
            }
            y += title_h + u.px(2);
            if single && !detail.is_empty() {
                if open {
                    y += u.wrap(tx, y, wide - u.px(18), detail, F::Mono, SOFT);
                } else {
                    u.one(tx, y, wide - u.px(18), detail, F::Mono, SOFT);
                    y += u.line(F::Mono);
                }
            }
            if !single && open {
                y += u.px(8);
                for it in &g.items {
                    y += u.px(6);
                    u.right(x + wide, y, &stamp(it.when), F::Small, MUTE);
                    y += u.wrap(tx, y, wide - u.px(28) - time_w, &it.text, F::Mono, SOFT);
                }
            }
            y = (y + u.px(9)).max(first + u.px(30));
        }
        if r.groups.is_empty() {
            u.one(x, y, wide, "no findings", F::Body, MUTE);
        }
        u.end(0, y + u.px(20), all);
    }

    /// The full text of one table row, along the bottom. Returns where it begins.
    fn detail(&mut self, area: RECT, pairs: &[(String, &str)]) -> i32 {
        let u = &mut self.u;
        let all = u.clip;
        let top = area.bottom - ((area.bottom - area.top) * 2 / 5).min(u.px(250));
        u.fill(rc(area.left, top, area.right, area.bottom), PANEL);
        u.fill(rc(area.left, top, area.right, top + 1), EDGE);
        let x = area.left + u.px(20);
        let right = area.right - u.px(110);
        let mut y = u.begin(2, rc(area.left, top + 1, area.right, area.bottom)) + u.px(14);
        for (n, v) in pairs.iter().filter(|p| !p.1.is_empty()) {
            u.one(x, y, u.px(140), &low(n), F::Bold, TEXT);
            y += u.wrap(x + u.px(150), y, right - x - u.px(150), v, F::Body, SOFT) + u.px(6);
        }
        u.end(2, y + u.px(10), all);
        let u = &mut self.u;
        u.button(rc(area.right - u.px(94), top + u.px(12), area.right - u.px(20), top + u.px(42)), "close", Act::CloseRow, false);
        top
    }

    fn timeline(&mut self, r: &Report, area: RECT) {
        let x = area.left + self.u.px(28);
        let wide = area.right - x - self.u.px(28);
        let all = self.u.clip;
        let y0 = area.top + self.u.px(14);
        self.u.title(x, y0, wide, "timeline");
        let count = |k: &str| r.within(self.span).filter(|(_, e)| if k == "hit" { e.hit } else { k.is_empty() || e.kind == k }).count();
        let mut chips = vec![("all".to_string(), count(""), Act::Kind(""), self.kind.is_empty())];
        for (k, name) in KINDS.iter().chain(&[("hit", "Tied to a finding")]) {
            let n = count(k);
            if n > 0 {
                chips.push((low(name), n, Act::Kind(k), self.kind == *k));
            }
        }
        let mut top = y0 + self.u.px(38);
        if let Some(s) = self.span {
            // Always in sight while only a part of the timeline is listed.
            let s = format!("only {}  \u{D7}", r.span_label(s));
            let w = self.u.width(&s, F::Bold) + self.u.px(24);
            self.u.button(rc(x + self.u.px(130), y0 - self.u.px(1), x + self.u.px(130) + w, y0 + self.u.px(27)), &s, Act::ClearSpan, true);
        }
        top += self.u.chips(x, top, wide, &chips) + self.u.px(12);
        let mut bottom = area.bottom;
        if let Some(e) = self.row.and_then(|i| r.events.get(i)) {
            let time = e.when.clone();
            bottom = self.detail(rc(area.left, top, area.right, area.bottom), &[("Time".into(), &time), ("What happened".into(), &e.label), ("Program or file".into(), &e.what), ("Source".into(), &e.source)]);
        }
        let u = &mut self.u;
        let (c1, c2, c4) = (u.px(130), u.px(190), if wide > u.px(820) { u.px(215) } else { 0 });
        let c3 = wide - c1 - c2 - c4;
        for (cx, s) in [(x, "time"), (x + c1, "what happened"), (x + c1 + c2, "program, file or device"), (x + c1 + c2 + c3 + u.px(12), "source")] {
            // A last column without room is left out.
            if cx < x + wide {
                u.one(cx, top, u.px(220), s, F::Bold, TEXT);
            }
        }
        top += u.px(28);
        u.fill(rc(x, top - 1, x + wide, top), LINE);
        let rh = u.px(28);
        let y0 = u.begin(0, rc(area.left, top, area.right, bottom));
        let from = ((top - y0) / rh) as usize;
        for (n, &i) in self.rows.iter().enumerate().skip(from).take(((bottom - top) / rh + 2).max(0) as usize) {
            let e = &r.events[i];
            let y = y0 + n as i32 * rh;
            let b = rc(x - u.px(10), y, x + wide + u.px(10), y + rh);
            let hot = u.hit(b, Act::Row(i));
            if self.row == Some(i) || hot {
                u.fill(b, if self.row == Some(i) { SEL } else { HOVER });
            }
            if e.hit {
                u.fill(rc(x - u.px(10), y, x - u.px(7), y + rh), MED);
            }
            let ty = y + (rh - u.line(F::Body)) / 2;
            let ink = |c| if self.row == Some(i) { INK } else { c };
            u.one(x, ty, c1, &e.when[5..], F::Body, ink(MUTE));
            u.one(x + c1, ty, c2 - u.px(12), &e.label, F::Body, ink(TEXT));
            u.one(x + c1 + c2, ty, c3, &e.what, F::Body, ink(SOFT));
            u.one(x + c1 + c2 + c3 + u.px(12), ty, c4 - u.px(12), &e.source, F::Body, ink(MUTE));
        }
        if self.rows.is_empty() {
            u.one(x, y0 + u.px(8), wide, "Nothing with a time inside the scan window.", F::Body, MUTE);
        }
        u.end(0, y0 + self.rows.len() as i32 * rh + u.px(8), all);
    }

    fn evidence(&mut self, r: &Report, area: RECT) {
        let all = self.u.clip;
        let side = self.u.px(320).min((area.right - area.left) / 3);
        let split = area.left + side;
        {
            let u = &mut self.u;
            let mut y = u.begin(1, rc(area.left, area.top, split, area.bottom)) + u.px(14);
            let x = area.left;
            for (c, name) in CATEGORIES.iter().enumerate() {
                let list: Vec<(usize, &crate::scan::Section)> = r.sections.iter().enumerate().filter(|s| category(&s.1.name) == c && !s.1.rows.is_empty()).collect();
                if list.is_empty() {
                    continue;
                }
                u.one(x + u.px(16), y, side, &low(name), F::Bold, TEXT);
                y += u.px(27);
                for (i, s) in list {
                    let b = rc(x, y, split, y + u.px(26));
                    let hot = u.hit(b, Act::Section(i));
                    if i == self.section || hot {
                        u.fill(b, if i == self.section { SEL } else { HOVER });
                    }
                    let n = u.right(b.right - u.px(16), y + u.px(2), &s.rows.len().to_string(), F::Body, if i == self.section { 0x555555 } else { MUTE });
                    u.one(x + u.px(24), y + u.px(2), b.right - x - n - u.px(48), &low(&s.name), F::Body, if i == self.section { INK } else { SOFT });
                    y += u.px(26);
                }
                y += u.px(14);
            }
            u.end(1, y + u.px(10), all);
            u.fill(rc(split, area.top, split + 1, area.bottom), EDGE);
        }
        let Some(s) = r.sections.get(self.section) else { return };
        let x = split + self.u.px(24);
        let wide = area.right - x - self.u.px(24);
        let mut top = area.top + self.u.px(14);
        self.u.title(x, top, wide - self.u.px(270), &low(&s.name));
        top += self.u.px(42);
        let mut bottom = area.bottom;
        if let Some(row) = self.row.and_then(|i| s.rows.get(i)) {
            let pairs: Vec<(String, &str)> = s.cols.iter().zip(row).map(|(c, v)| (column(c), v.as_str())).collect();
            bottom = self.detail(rc(split + 1, top, area.right, area.bottom), &pairs);
        }
        if self.cols.0 != self.section || self.cols.1 != wide {
            self.cols = (self.section, wide, self.widths(s, wide));
        }
        let u = &mut self.u;
        let cols = &self.cols.2;
        if cols.contains(&0) {
            u.right(x + wide, top - u.px(38), "click a row to see all of it", F::Body, MUTE);
        }
        let gap = u.px(14);
        let mut cx = x;
        for (c, cw) in s.cols.iter().zip(cols) {
            u.one(cx, top, cw - gap, &low(&column(c)), F::Bold, TEXT);
            cx += cw;
        }
        top += u.px(28);
        u.fill(rc(x, top - 1, x + wide, top), LINE);
        let rh = u.px(28);
        let y0 = u.begin(0, rc(split + 1, top, area.right, bottom));
        let from = ((top - y0) / rh) as usize;
        for (n, row) in s.rows.iter().enumerate().skip(from).take(((bottom - top) / rh + 2).max(0) as usize) {
            let y = y0 + n as i32 * rh;
            let b = rc(x - u.px(10), y, x + wide + u.px(6), y + rh);
            let hot = u.hit(b, Act::Row(n));
            if self.row == Some(n) || hot {
                u.fill(b, if self.row == Some(n) { SEL } else { HOVER });
            }
            let mut cx = x;
            for (v, cw) in row.iter().zip(cols) {
                u.one(cx, y + (rh - u.line(F::Body)) / 2, cw - gap, v, F::Body, if self.row == Some(n) { INK } else { SOFT });
                cx += cw;
            }
        }
        u.end(0, y0 + s.rows.len() as i32 * rh + u.px(8), all);
    }
    /// Short columns get what they need; the long ones share what is left. Where that gets too narrow to read,
    /// the last columns are left to the detail panel (width 0), but a path always stays.
    fn widths(&self, s: &crate::scan::Section, wide: i32) -> Vec<i32> {
        let u = &self.u;
        let path = |i: usize| s.rows.iter().take(80).any(|r| win_path(&r[i]));
        let mut keep: Vec<usize> = (0..s.cols.len()).collect();
        keep.sort_by_key(|i| !path(*i));
        keep.truncate((wide / u.px(115)).max(2) as usize);
        let want: Vec<i32> = s.cols.iter().enumerate().map(|(i, c)| {
            s.rows.iter().take(80).map(|r| u.width(&r[i], F::Body)).max().unwrap_or(0).max(u.width(&column(c), F::Bold)) + u.px(18)
        }).enumerate().map(|(i, n)| if keep.contains(&i) { n } else { 0 }).collect();
        // Paths get a double share.
        let part: Vec<i32> = (0..want.len()).map(|i| if path(i) { 2 } else { 1 }).collect();
        // A date and time is always shown whole.
        let date = |i: usize| want[i] <= u.px(190) && s.rows.iter().take(80).any(|r| r[i].len() == 19 && r[i].starts_with("20") && r[i].as_bytes()[10] == b' ');
        let mut out = want.clone();
        let (mut left, mut open): (i32, Vec<usize>) = (wide, keep.clone());
        loop {
            let share = left / open.iter().map(|i| part[*i]).sum::<i32>().max(1);
            let (fit, more): (Vec<usize>, Vec<usize>) = open.iter().partition(|i| want[**i] <= share * part[**i] || date(**i));
            if fit.is_empty() || more.is_empty() {
                for i in &more {
                    out[*i] = share * part[*i];
                }
                break;
            }
            left -= fit.iter().map(|i| want[*i]).sum::<i32>();
            open = more;
        }
        out
    }

    fn log(&mut self, r: &Report, area: RECT) {
        let u = &mut self.u;
        let all = u.clip;
        let x = area.left + u.px(28);
        let wide = area.right - x - u.px(28);
        let mut y = u.begin(0, area) + u.px(14);
        u.title(x, y, wide, "scan log");
        y += u.px(44);
        u.one(x, y, wide, "skipped or partial checks", F::Bold, TEXT);
        y += u.px(30);
        let c1 = u.px(260);
        for (n, why) in &r.skips {
            u.fill(rc(x, y, x + wide, y + 1), LINE);
            u.one(x, y + u.px(6), c1 - u.px(10), &low(n), F::Body, TEXT);
            y += u.wrap(x + c1, y + u.px(6), wide - c1, why, F::Body, SOFT) + u.px(13);
        }
        if r.skips.is_empty() {
            u.one(x, y, wide, "none", F::Body, MUTE);
            y += u.px(24);
        }
        y += u.px(26);
        u.one(x, y, wide, "steps", F::Bold, TEXT);
        y += u.px(26);
        y += u.wrap(x, y, wide, "Several steps run at the same time, so the times add up to more than the whole scan.", F::Body, MUTE) + u.px(10);
        for t in &r.timings {
            u.fill(rc(x, y, x + wide, y + 1), LINE);
            u.one(x, y + u.px(5), c1 + u.px(20), &low(t.name), F::Body, SOFT);
            u.right(x + c1 + u.px(90), y + u.px(5), &format!("{:.2} s", t.secs), F::Body, MUTE);
            u.one(x + c1 + u.px(120), y + u.px(5), wide - c1 - u.px(120), &t.result, F::Body, if t.result == "Done" { MUTE } else { MED });
            y += u.px(29);
        }
        y += u.px(30);
        u.one(x, y, wide, "what this scan cannot see", F::Bold, TEXT);
        y += u.px(28);
        y += u.wrap(x, y, wide.min(u.px(760)), "A renamed cheat that left no trace of having run, a packed cheat whose memory holds no readable text, a kernel cheat that reads the game without a handle, and hardware (DMA) cheats. A clean result is not proof of a clean PC, and a Medium finding is not proof of cheating.", F::Body, SOFT);
        u.end(0, y + u.px(30), all);
    }

    // ------------------------------------------------------------ input
    fn act(&mut self, a: Act) -> Later {
        let top = |s: &mut Self| {
            s.u.scroll = Default::default();
            s.row = None;
        };
        match a {
            Act::Pick(g) => self.o.game = g,
            Act::Start => return Later::Scan,
            Act::Elevate => return Later::Elevate,
            Act::Again => {
                self.rep = None;
                top(self);
            }
            Act::Nav(t) => {
                self.tab = t;
                top(self);
            }
            Act::Level(l) => {
                self.tab = Tab::Findings;
                self.level = l;
                top(self);
            }
            Act::Kind(k) => {
                self.kind = k;
                top(self);
                self.filter();
            }
            Act::Group(i) => {
                if !self.open.remove(&i) {
                    self.open.insert(i);
                }
            }
            Act::GoGroup(i) => {
                self.tab = Tab::Findings;
                self.level = Some(High);
                self.open = HashSet::from([i]);
                top(self);
                // High groups come first, one short row each, so this lands close to the right one.
                self.u.scroll[0].pos = i as i32 * self.u.px(58);
                self.u.scroll[0].content = i32::MAX / 2;
            }
            Act::Section(i) => {
                self.section = i;
                self.row = None;
                self.u.scroll[0] = Default::default();
                self.u.scroll[2] = Default::default();
            }
            Act::Row(i) => {
                self.row = if self.row == Some(i) { None } else { Some(i) };
                self.u.scroll[2] = Default::default();
            }
            Act::CloseRow => self.row = None,
            // Picked while the button goes down and moves.
            Act::Slice(_) => {}
            Act::ClearSpan => {
                self.span = None;
                self.row = None;
                if self.tab == Tab::Timeline {
                    top(self);
                }
                self.filter();
            }
            Act::Event(i) => {
                self.tab = Tab::Timeline;
                self.kind = "";
                top(self);
                self.filter();
                self.row = Some(i);
                let n = self.rows.iter().position(|r| *r == i).unwrap_or(0) as i32;
                self.u.scroll[0].pos = (n - 3).max(0) * self.u.px(28);
                self.u.scroll[0].content = i32::MAX / 2;
            }
            Act::Minimise => return Later::Show(SW_MINIMIZE),
            Act::Maximise => return Later::Show(if self.zoomed { SW_RESTORE } else { SW_MAXIMIZE }),
            Act::Close => return Later::Close,
            Act::Copy => return self.rep.as_ref().map_or(Later::Nothing, |r| Later::Copy(vec![r.html.clone(), r.log.clone()])),
            Act::OpenReport => return self.rep.as_ref().map_or(Later::Nothing, |r| Later::Open(r.html.to_string_lossy().into_owned())),
            Act::OpenFolder => return self.rep.as_ref().map_or(Later::Nothing, |r| Later::Folder(r.html.to_string_lossy().into_owned())),
        }
        Later::Nothing
    }
    fn filter(&mut self) {
        let (k, span) = (self.kind, self.span);
        self.rows = self.rep.as_ref().map_or(vec![], |r| {
            r.within(span).filter(|(_, e)| if k == "hit" { e.hit } else { k.is_empty() || e.kind == k }).map(|x| x.0).collect()
        });
    }
    fn under(&self) -> Option<Act> {
        self.u.hits.iter().rev().find(|h| inside(&h.0, self.u.mouse)).map(|h| h.1)
    }
    fn press(&mut self) {
        let (mx, my) = self.u.mouse;
        let (bar, min) = (self.u.px(14), self.u.px(36));
        for (i, s) in self.u.scroll.iter_mut().enumerate() {
            let Some((y, len)) = s.thumb(min).filter(|_| inside(&s.view, (mx, my)) && mx >= s.view.right - bar) else { continue };
            // Next to the thumb: jump there, then drag on from it.
            let grab = if my >= y && my < y + len { my - y } else { len / 2 };
            self.drag = Some((i, grab));
            self.drag_to(my);
            return;
        }
        self.down = self.under();
        if let Some(Act::Slice(i)) = self.down {
            self.anchor = Some((i, self.span));
            self.span = Some((i, i));
        }
    }
    /// Dragging over the strip picks several bars. Tells whether that changed anything.
    fn pick_to(&mut self, mx: i32) -> bool {
        let (Some((from, _)), Some(n)) = (self.anchor, self.rep.as_ref().map(|r| r.strip.len() as i32)) else { return false };
        let i = ((mx - self.strip.left) * n / (self.strip.right - self.strip.left).max(1)).clamp(0, n - 1) as usize;
        let new = Some((from.min(i), from.max(i)));
        std::mem::replace(&mut self.span, new) != new
    }
    fn picked(&mut self) {
        let Some((i, before)) = self.anchor.take() else { return };
        // A second click on the same bar lets go of it.
        if before == Some((i, i)) && self.span == before {
            self.span = None;
        }
        self.row = None;
        self.filter();
    }
    fn drag_to(&mut self, my: i32) {
        let Some((i, grab)) = self.drag else { return };
        let min = self.u.px(36);
        let s = &mut self.u.scroll[i];
        if let Some((_, len)) = s.thumb(min) {
            let room = (s.height() - len).max(1) as i64;
            s.pos = ((my - grab - s.view.top) as i64 * (s.content - s.height()) as i64 / room) as i32;
            s.clamp();
        }
    }
    fn wheel(&mut self, by: i32) {
        let m = self.u.mouse;
        // The detail panel lies on top of the list, so it is asked first.
        let i = [2, 1, 0].into_iter().find(|&i| inside(&self.u.scroll[i].view, m) && self.u.scroll[i].content > 0).unwrap_or(0);
        self.u.scroll[i].pos += by;
        self.u.scroll[i].clamp();
    }
}

fn begin_scan(hwnd: HWND) {
    let Some((o, p)) = with(|a| {
        a.scanning = true;
        a.shown = 0.0;
        a.note.clear();
        a.progress = Arc::new(Mutex::new(Progress::new(a.o.game)));
        a.u.scroll = Default::default();
        (a.o.clone(), a.progress.clone())
    }) else { return };
    let h = hwnd as usize;
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crate::scan_and_save(&o, &p))).ok();
        *RESULT.lock().unwrap() = r;
        unsafe { PostMessageW(h as HWND, WM_DONE, 0, 0) };
    });
    unsafe { SetTimer(hwnd, 1, 50, None) };
}
fn finish(hwnd: HWND) {
    unsafe {
        KillTimer(hwnd, 1);
        SetTimer(hwnd, 2, 530, None);
    }
    let r = RESULT.lock().unwrap().take();
    with(|a| {
        a.scanning = false;
        a.tab = Tab::Summary;
        a.level = None;
        a.kind = "";
        a.span = None;
        a.anchor = None;
        a.copied = None;
        a.open.clear();
        a.row = None;
        a.cols = (usize::MAX, 0, vec![]);
        a.u.scroll = Default::default();
        match r {
            Some(r) => {
                a.section = (0..CATEGORIES.len()).find_map(|c| r.sections.iter().position(|s| category(&s.name) == c && !s.rows.is_empty())).unwrap_or(0);
                a.rep = Some(r);
            }
            None => a.note = "The scan stopped because of an error. The log file next to the report shows how far it got.".into(),
        }
        a.filter();
    });
}
fn elevate(hwnd: HWND) {
    let Some(o) = with(|a| a.o.clone()) else { return };
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let mut dir = o.out_dir.to_string_lossy().into_owned();
    if dir.ends_with('\\') {
        // A backslash before the closing quote would swallow the quote.
        dir.push('\\');
    }
    let args = format!("-Yes -Game {} -Hours {} -OutDir \"{dir}\" -FromSid {}", o.game.code(), o.hours, win::my_sid());
    let ok = unsafe { ShellExecuteW(hwnd, w("runas").as_ptr(), w(&exe).as_ptr(), w(&args).as_ptr(), null(), SW_SHOWNORMAL) } as usize > 32;
    if ok {
        unsafe { DestroyWindow(hwnd) };
    } else {
        with(|a| a.note = "Windows did not start it as administrator. Choose Yes when Windows asks, or scan without administrator.".into());
    }
}
fn later(hwnd: HWND, l: Later) {
    let run = |file: &str, args: &str| unsafe {
        ShellExecuteW(hwnd, null(), w(file).as_ptr(), if args.is_empty() { null() } else { w(args).as_ptr() }, null(), SW_SHOWNORMAL);
    };
    match l {
        Later::Nothing => {}
        Later::Scan => begin_scan(hwnd),
        Later::Elevate => elevate(hwnd),
        Later::Show(how) => unsafe {
            ShowWindow(hwnd, how);
        },
        Later::Close => unsafe {
            DestroyWindow(hwnd);
        },
        Later::Copy(files) => {
            let ok = win::copy_files(hwnd, &files);
            with(|a| a.copied = Some((Instant::now(), ok)));
            unsafe { InvalidateRect(hwnd, null(), 0) };
        }
        Later::Open(p) => run(&p, ""),
        Later::Folder(p) => run("explorer.exe", &format!("/select,\"{p}\"")),
    }
}

/// Width of the invisible frame that resizes the window.
fn border(hwnd: HWND) -> i32 {
    unsafe {
        let dpi = GetDpiForWindow(hwnd);
        GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi)
    }
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let point = || ((lp & 0xFFFF) as i16 as i32, (lp >> 16 & 0xFFFF) as i16 as i32);
    let redraw = || {
        InvalidateRect(hwnd, null(), 0);
    };
    match msg {
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let dc = BeginPaint(hwnd, &mut ps);
            let mut r: RECT = zeroed();
            GetClientRect(hwnd, &mut r);
            let mem = CreateCompatibleDC(dc);
            let bmp = CreateCompatibleBitmap(dc, r.right.max(1), r.bottom.max(1));
            let old = SelectObject(mem, bmp);
            with(|a| {
                a.u.dc = mem;
                a.paint(r.right, r.bottom);
            });
            BitBlt(dc, 0, 0, r.right, r.bottom, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            EndPaint(hwnd, &ps);
        }
        WM_ERASEBKGND => return 1,
        WM_TIMER => redraw(),
        WM_SIZE => {
            with(|a| a.zoomed = wp == SIZE_MAXIMIZED as usize);
            redraw();
        }
        // The window has no title bar of its own: the tabs sit there.
        WM_NCCALCSIZE if wp != 0 => {
            let p = &mut *(lp as *mut NCCALCSIZE_PARAMS);
            let top = p.rgrc[0].top;
            DefWindowProcW(hwnd, msg, wp, lp);
            p.rgrc[0].top = top;
            if IsZoomed(hwnd) != 0 {
                p.rgrc[0].top += border(hwnd);
                let mut mi: MONITORINFO = zeroed();
                mi.cbSize = size_of::<MONITORINFO>() as u32;
                GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut mi);
                // A taskbar that hides itself only comes back while one line of the screen is left free.
                if p.rgrc[0].bottom >= mi.rcMonitor.bottom {
                    p.rgrc[0].bottom = mi.rcMonitor.bottom - 1;
                }
            }
        }
        WM_NCACTIVATE => return DefWindowProcW(hwnd, msg, wp, -1),
        WM_NCHITTEST => {
            let d = DefWindowProcW(hwnd, msg, wp, lp);
            if d != HTCLIENT as isize {
                return d;
            }
            let mut p = POINT { x: point().0, y: point().1 };
            ScreenToClient(hwnd, &mut p);
            let mut r: RECT = zeroed();
            GetClientRect(hwnd, &mut r);
            let (bar, on) = with(|a| (a.u.px(TOP), a.u.hits.iter().any(|h| inside(&h.0, (p.x, p.y))))).unwrap_or((0, true));
            let edge = border(hwnd);
            return if p.y < edge / 2 && IsZoomed(hwnd) == 0 {
                (if p.x < edge { HTTOPLEFT } else if p.x >= r.right - edge { HTTOPRIGHT } else { HTTOP }) as isize
            } else if p.y < bar && !on {
                HTCAPTION as isize
            } else {
                d
            };
        }
        WM_DONE => {
            finish(hwnd);
            redraw();
        }
        WM_MOUSEMOVE => {
            let p = point();
            let changed = with(|a| {
                let before = a.under();
                a.u.mouse = p;
                a.drag_to(p.1);
                a.pick_to(p.0) || a.drag.is_some() || before != a.under() || a.u.scroll.iter().any(|s| inside(&s.view, p) && p.0 >= s.view.right - a.u.px(24))
            });
            let mut t = TRACKMOUSEEVENT { cbSize: size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE, hwndTrack: hwnd, dwHoverTime: 0 };
            TrackMouseEvent(&mut t);
            if changed == Some(true) {
                redraw();
            }
        }
        WM_MOUSELEAVE => {
            with(|a| a.u.mouse = (-1, -1));
            redraw();
        }
        WM_LBUTTONDOWN => {
            SetCapture(hwnd);
            with(|a| {
                a.u.mouse = point();
                a.press();
            });
            redraw();
        }
        WM_LBUTTONUP => {
            ReleaseCapture();
            let next = with(|a| {
                a.u.mouse = point();
                let act = a.down.take().filter(|d| a.drag.is_none() && a.under() == Some(*d));
                a.drag = None;
                a.picked();
                act.map_or(Later::Nothing, |x| a.act(x))
            });
            later(hwnd, next.unwrap_or(Later::Nothing));
            redraw();
        }
        WM_MOUSEWHEEL => {
            let mut p = POINT { x: point().0, y: point().1 };
            ScreenToClient(hwnd, &mut p);
            with(|a| {
                a.u.mouse = (p.x, p.y);
                a.wheel(-((wp >> 16) as i16 as i32) * a.u.px(84) / 120);
            });
            redraw();
        }
        WM_KEYDOWN => {
            let by = match wp as u16 {
                VK_DOWN => 60,
                VK_UP => -60,
                VK_NEXT => 500,
                VK_PRIOR => -500,
                _ => return 0,
            };
            with(|a| {
                a.u.scroll[0].pos += a.u.px(by);
                a.u.scroll[0].clamp();
            });
            redraw();
        }
        WM_SETCURSOR if lp & 0xFFFF == HTCLIENT as isize => {
            let hand = with(|a| a.under().is_some()).unwrap_or(false);
            SetCursor(LoadCursorW(null_mut(), if hand { IDC_HAND } else { IDC_ARROW }));
            return 1;
        }
        WM_GETMINMAXINFO => {
            let k = GetDpiForWindow(hwnd).max(96) as i32;
            (*(lp as *mut MINMAXINFO)).ptMinTrackSize = POINT { x: 860 * k / 96, y: 560 * k / 96 };
        }
        WM_DPICHANGED => {
            with(|a| {
                a.u.k = (wp & 0xFFFF) as f32 / 96.0;
                a.u.make_fonts();
                a.cols.1 = 0;
            });
            let r = &*(lp as *const RECT);
            SetWindowPos(hwnd, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
            redraw();
        }
        WM_DESTROY => PostQuitMessage(0),
        _ => return DefWindowProcW(hwnd, msg, wp, lp),
    }
    0
}

pub fn run(o: Options, start: bool) {
    unsafe {
        let mut token = 0usize;
        let input = GdiplusStartupInput { GdiplusVersion: 1, DebugEventCallback: 0, SuppressBackgroundThread: 0, SuppressExternalCodecs: 0 };
        GdiplusStartup(&mut token, &input, null_mut());
        let inst = GetModuleHandleW(null());
        let class = w("ss-rice-window");
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: inst,
            hIcon: LoadIconW(inst, 1 as *const u16),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class.as_ptr(),
            hIconSm: null_mut(),
        };
        RegisterClassExW(&wc);
        let title = w("ss-rice");
        let hwnd = CreateWindowExW(0, class.as_ptr(), title.as_ptr(), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1140, 780, null_mut(), null_mut(), inst, null());
        let k = GetDpiForWindow(hwnd).max(96) as f32 / 96.0;
        let mut u = Ui { dc: null_mut(), k, fonts: vec![], other: vec![], own: theme::load_fonts(), picture: Picture::load(), backdrop: (null_mut(), 0, 0), hits: vec![], mouse: (-1, -1), clip: zeroed(), scroll: Default::default() };
        u.make_fonts();
        let game = o.game;
        let app = App {
            u, o, admin: win::is_admin(), note: String::new(), scanning: false, shown: 0.0, progress: Arc::new(Mutex::new(Progress::new(game))), rep: None,
            tab: Tab::Summary, level: None, kind: "", open: HashSet::new(), section: 0, row: None, rows: vec![], cols: (usize::MAX, 0, vec![]), drag: None, down: None, span: None, anchor: None, strip: zeroed(), zoomed: false, begun: Instant::now(), copied: None,
        };
        APP.with(|a| *a.borrow_mut() = Some(app));
        // Small corners and a dim edge; Windows versions that do not know these settings ignore them.
        for (what, v) in [(20u32, 1u32), (33, 3), (34, 0x3A3A3A)] {
            DwmSetWindowAttribute(hwnd, what, &v as *const _ as *const _, 4);
        }
        // In the middle of the screen it opened on, and never larger than that.
        let mut mi: MONITORINFO = zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut mi);
        let work = mi.rcWork;
        let (sw, sh) = (work.right - work.left, work.bottom - work.top);
        let (ww, wh) = (((1140.0 * k) as i32).min(sw), ((780.0 * k) as i32).min(sh));
        SetWindowPos(hwnd, null_mut(), work.left + (sw - ww) / 2, work.top + (sh - wh) / 2, ww, wh, SWP_NOZORDER | SWP_FRAMECHANGED);
        SetTimer(hwnd, 2, 530, None);
        if start {
            begin_scan(hwnd);
        }
        ShowWindow(hwnd, SW_SHOWNORMAL);
        SetForegroundWindow(hwnd);
        let mut m: MSG = zeroed();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
}
