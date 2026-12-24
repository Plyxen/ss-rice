// Shared scan state, the list of steps, and the scheduler that runs independent steps side by side.
use crate::checks as c;
use crate::extra as x;
use crate::{browser, bypass, mc, more, texts};
use crate::sigs::{self, Game, Hit, Level};
use crate::sign::{Cache, Sig};
use crate::win::*;
use std::collections::{HashMap, HashSet};
use std::sync::{Condvar, Mutex};
use std::time::Instant;

#[derive(Clone)]
pub struct Finding {
    pub level: Level,
    pub check: String,
    pub title: String,
    pub detail: String,
    pub when: Ft,
}
pub struct Section {
    pub name: String,
    pub cols: Vec<&'static str>,
    pub rows: Vec<Vec<String>>,
}
#[derive(Default)]
pub struct Out {
    pub findings: Vec<Finding>,
    pub sections: Vec<Section>,
    pub skips: Vec<(String, String)>,
    /// Lines for the debug log only.
    pub notes: Vec<String>,
}
/// The report is made to be sent to somebody, so passwords and tokens in launch options and command lines are taken out:
/// "-netconpassword abc" becomes "-netconpassword (hidden)". Every finding and table cell goes through here.
fn hide_secrets(text: String) -> String {
    const WORDS: &[&str] = &["password", "passwd", "token", "secret", "apikey", "api-key", "api_key", "setsteamaccount"];
    let low = text.to_ascii_lowercase();
    if !WORDS.iter().any(|w| low.contains(w)) {
        return text;
    }
    let b = low.as_bytes();
    let (mut out, mut done, mut from) = (String::new(), 0, 0);
    while let Some(end) = WORDS.iter().filter_map(|w| low[from..].find(w).map(|i| from + i + w.len())).min() {
        from = end;
        // The rest of the name, like "_file" or a closing quote, then what stands between it and the value.
        let name = end + b[end..].iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'"' | b'\'')).count();
        let gap = b[name..].iter().take_while(|c| matches!(c, b' ' | b'=' | b':')).count();
        let start = low[..end].rfind([' ', '"', '\'', ';', '?', '&', '=', ',', '\t']).map_or(0, |i| i + 1);
        // Only options ("-password x", "+password x"), console lines ("password x") and "token=x" have a value; "password list.txt" in a path has none.
        let option = b[start..].first().is_some_and(|c| matches!(c, b'-' | b'+' | b'/')) || (low[start..name] == *"password" && low[..start].trim_end().ends_with(';'));
        if gap == 0 || !(option || b[name..name + gap].iter().any(|c| *c != b' ')) {
            continue;
        }
        let at = name + gap;
        let len = match b.get(at) {
            Some(q @ (b'"' | b'\'')) => b[at + 1..].iter().position(|c| c == q).map_or(b.len() - at, |i| i + 2),
            _ => b[at..].iter().take_while(|c| !matches!(c, b' ' | b'&' | b';' | b'"' | b'\'' | b',' | b'\r' | b'\n')).count(),
        };
        let value = &low[at..at + len];
        // Another option means there was no value, and a path is no password but may be worth reading.
        if len == 0 || value.starts_with(['-', '+']) || value.contains(":\\") || value == "(hidden)" {
            continue;
        }
        out.push_str(&text[done..at]);
        out.push_str("(hidden)");
        done = at + len;
        from = done;
    }
    out.push_str(&text[done..]);
    out
}
impl Out {
    pub fn add(&mut self, level: Level, check: &str, title: impl Into<String>, detail: impl Into<String>, when: Ft) {
        self.findings.push(Finding { level, check: check.into(), title: title.into(), detail: hide_secrets(detail.into()), when });
    }
    pub fn section(&mut self, name: impl Into<String>, cols: &[&'static str], mut rows: Vec<Vec<String>>) {
        for cell in rows.iter_mut().flatten() {
            *cell = hide_secrets(std::mem::take(cell));
        }
        self.sections.push(Section { name: name.into(), cols: cols.to_vec(), rows });
    }
    pub fn skip(&mut self, check: &str, why: impl Into<String>) {
        self.skips.push((check.into(), why.into()));
    }
    pub fn note(&mut self, text: impl Into<String>) {
        self.notes.push(text.into());
    }
}

/// A finding held back so that many in one folder become a single line.
pub struct Pending {
    pub title: &'static str,
    pub folder: String,
    pub name: String,
    pub detail: String,
    pub when: Ft,
}
pub struct Bin {
    pub drive: String,
    pub folder: String,
    pub items: usize,
    pub changed: Ft,
}
#[derive(Default)]
pub struct Bins {
    pub state: Vec<Bin>,
    pub purges: Vec<(String, Ft, String)>,
    pub journal: HashMap<String, Ft>,
    /// One line per drive for the overview: item, text, worth a warning.
    pub summary: Vec<(String, String, bool)>,
}
pub struct Ran {
    pub path: String,
    pub when: Ft,
    pub source: &'static str,
}

#[derive(Clone, Default)]
pub struct Options {
    pub game: Game,
    pub hours: u64,
    pub out_dir: std::path::PathBuf,
    pub from_sid: String,
}

pub struct Ctx {
    pub game: Game,
    /// Processes of the game that are running now.
    playing: Vec<Proc>,
    pub now: Ft,
    pub since: Ft,
    pub hours: u64,
    pub admin: bool,
    pub boot: Ft,
    pub installed: Ft,
    pub from_sid: String,
    pub windir: String,
    pub sysdrive: String,
    pub profile: String,
    pub roaming: String,
    pub localdata: String,
    pub progdata: String,
    pub temp: String,
    pub desktop: String,
    pub documents: String,
    pub downloads: String,
    pub program_dirs: Vec<String>,
    pub procs: Vec<Proc>,
    pub services: Vec<Svc>,
    pub drives: Vec<Drive>,
    pub sigs: Cache,
    pub ran: Mutex<HashMap<String, Ran>>,
    /// Every program path that a history check came across.
    pub traces: Mutex<HashSet<String>>,
    pub bins: Mutex<Bins>,
    pub game_starts: Mutex<Vec<Ft>>,
    /// Programs whose text was already judged.
    pub read: Mutex<HashSet<String>>,
    /// Folders already looked at: part of a software project or not.
    pub projects: Mutex<HashMap<String, bool>>,
}
pub fn starts(text: &str, dir: &str) -> bool {
    !dir.is_empty()
        && text.len() > dir.len()
        && text.is_char_boundary(dir.len())
        && text.as_bytes()[dir.len()] == b'\\'
        && text[..dir.len()].to_lowercase() == dir.to_lowercase()
}
pub fn rooted(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}
impl Ctx {
    pub fn new(o: &Options) -> Ctx {
        let admin = is_admin();
        if admin {
            enable_debug();
        }
        let now = now();
        let own = std::env::current_exe().map(|p| p.to_string_lossy().to_lowercase()).unwrap_or_default();
        let mut program_dirs: Vec<String> = vec![];
        for n in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
            let v = env(n);
            if !v.is_empty() && !program_dirs.contains(&v) {
                program_dirs.push(v);
            }
        }
        // TEMP may be written in the short 8.3 form.
        let temp = std::fs::canonicalize(env("TEMP")).map(|p| p.to_string_lossy().trim_start_matches("\\\\?\\").to_string()).unwrap_or(env("TEMP"));
        let procs = processes();
        let playing = procs.iter().filter(|p| match o.game {
            Game::Cs => ["csgo.exe", "cs2.exe"].contains(&p.name.to_lowercase().as_str()),
            Game::Minecraft => mc::is_game(p),
        }).cloned().collect();
        Ctx {
            game: o.game,
            playing,
            now,
            since: now.saturating_sub(o.hours * HOUR),
            hours: o.hours,
            admin,
            boot: boot_time(),
            installed: reg_num(HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate").map_or(0, from_unix),
            from_sid: o.from_sid.clone(),
            windir: env("WINDIR"),
            sysdrive: env("SystemDrive"),
            profile: env("USERPROFILE"),
            roaming: env("APPDATA"),
            localdata: env("LOCALAPPDATA"),
            progdata: env("ProgramData"),
            temp,
            desktop: known_folder(0xB4BFCC3A_DB2C_424C_B029_7FE99A87C641),
            documents: known_folder(0xFDD39AD0_238F_46AF_ADB4_6C85480369C7),
            downloads: known_folder(0x374DE290_123F_4565_9164_39C4925E467B),
            program_dirs,
            procs,
            services: services(),
            drives: drives(),
            sigs: Cache::new(own),
            ran: Default::default(),
            traces: Default::default(),
            bins: Default::default(),
            game_starts: Default::default(),
            read: Default::default(),
            projects: Default::default(),
        }
    }
    pub fn sig(&self, path: &str) -> Sig {
        self.sigs.get(path)
    }
    pub fn in_windows(&self, p: &str) -> bool {
        starts(p, &self.windir)
    }
    /// Folders normal users cannot write to.
    pub fn system_area(&self, p: &str) -> bool {
        self.in_windows(p) || self.program_dirs.iter().any(|d| starts(p, d))
    }
    /// Desktop, Downloads, Documents, or directly in a drive root.
    pub fn user_area(&self, p: &str) -> bool {
        [&self.desktop, &self.downloads, &self.documents].iter().any(|d| starts(p, d)) || (rooted(p) && !p[3..].contains('\\'))
    }
    pub fn gone(&self, p: &str) -> bool {
        rooted(p) && matches!(std::fs::metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    }
    pub fn drive_gone(&self, p: &str) -> bool {
        if p.starts_with("\\Device\\HarddiskVolume") {
            return true;
        }
        rooted(p) && !self.drives.iter().any(|d| d.letter.as_bytes()[0] == p.as_bytes()[0].to_ascii_uppercase())
    }
    /// \Device\HarddiskVolume3\x  ->  C:\x
    pub fn device_path(&self, p: &str) -> String {
        for d in &self.drives {
            if starts(p, &d.device) {
                return format!("{}{}", d.letter, &p[d.device.len()..]);
            }
        }
        p.to_string()
    }
    /// \VOLUME{...-serial}\x  ->  C:\x
    pub fn prefetch_path(&self, p: &str) -> String {
        if let Some(rest) = p.strip_prefix("\\VOLUME{") {
            if let Some((id, tail)) = rest.split_once('}') {
                let serial = id.rsplit('-').next().unwrap_or("");
                return match u32::from_str_radix(serial, 16).ok().and_then(|s| self.drives.iter().find(|d| d.ready && d.serial == s)) {
                    Some(d) => format!("{}{tail}", d.letter),
                    None => format!("(volume {}, not connected){tail}", serial.to_lowercase()),
                };
            }
        }
        self.device_path(p)
    }
    pub fn proc_by_pid(&self, pid: u32) -> Option<&Proc> {
        self.procs.iter().find(|p| p.pid == pid)
    }
    pub fn games(&self) -> Vec<&Proc> {
        self.playing.iter().collect()
    }
    /// Decides how much a name match on a path is worth. Returns the level and a note on the signature.
    /// Named cheats keep their level. Weak words need a program that is unsigned or gone, in a place where people put downloads.
    pub fn resolve(&self, hit: &Hit, path: &str) -> (Level, String) {
        if !rooted(path) || !sigs::is_program(path) {
            // A bare program name with an everyday word says too little.
            return (if hit.soft { Level::Info } else { hit.level }, String::new());
        }
        let here = std::path::Path::new(path).is_file();
        let (known, note) = if here {
            let s = self.sig(path);
            (s.known(), if s.known() { format!(" [signed: {}]", s.signer) } else { format!(" [signature: {}]", s.status) })
        } else {
            (false, String::new())
        };
        let lost = path.contains("\\(folder no longer exists)\\");
        let weak = hit.soft && (lost || self.dev(path) || self.ordinary(path) || (hit.word == "loader" && !self.loose(path)));
        (if hit.level == Level::Medium && (known || weak) { Level::Info } else { hit.level }, note)
    }
    /// Desktop, Downloads, Documents, a drive root, Temp, or directly in one of the AppData folders.
    pub fn loose(&self, p: &str) -> bool {
        let up = sigs::parent(p);
        self.user_area(p) || starts(p, &self.temp) || [&self.roaming, &self.localdata, &self.progdata].iter().any(|d| d.eq_ignore_ascii_case(up))
    }
    /// Part of a software project or a compiler: programs there come and go all day and are never signed.
    pub fn dev(&self, path: &str) -> bool {
        const PARTS: &[&str] = &["node_modules", "site-packages", ".cargo", ".rustup", ".nuget", ".gradle", ".m2", "msys64", "cmakefiles", "go-build"];
        const MARKS: &[&str] = &[".git", "Cargo.toml", "CMakeLists.txt", "CMakeCache.txt", "package.json", "build.ninja", "go.mod", "pyvenv.cfg", "Makefile", "pyproject.toml"];
        let low = path.to_lowercase();
        if low.split('\\').any(|p| PARTS.contains(&p) || p.starts_with("winlibs") || p.starts_with("mingw")) {
            return true;
        }
        let stop = [&self.profile, &self.desktop, &self.documents, &self.downloads, &self.temp, &self.roaming, &self.localdata, &self.progdata];
        let mut d = sigs::parent(path).to_string();
        let mut asked = vec![];
        let mut found = false;
        // The shared folders themselves never count, so a stray file in Downloads cannot excuse everything in it.
        while d.len() > 3 && !stop.iter().any(|s| s.eq_ignore_ascii_case(&d)) && !self.program_dirs.iter().any(|s| s.eq_ignore_ascii_case(&d)) {
            let key = d.to_lowercase();
            if let Some(x) = self.projects.lock().unwrap().get(&key) {
                found = *x;
                break;
            }
            asked.push(key);
            let marks = MARKS.iter().any(|m| std::path::Path::new(&d).join(m).exists());
            if marks {
                found = true;
                break;
            }
            d = sigs::parent(&d).to_string();
        }
        let mut m = self.projects.lock().unwrap();
        for k in asked {
            m.insert(k, found);
        }
        found
    }
    /// Installers, updaters, and what they unpack; also other copies of this scanner.
    pub fn ordinary(&self, path: &str) -> bool {
        let low = path.to_lowercase();
        let name = sigs::leaf(&low);
        let digits = name.as_bytes().windows(3).any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit());
        ["setup", "install", "update", "unins", "redist", "sscheck", "ss-rice"].iter().any(|w| name.contains(w))
            || (digits && ["x64", "x86", "win", "amd64", "arm64"].iter().any(|w| name.contains(w)))
            || low.split('\\').any(|p| p == "squirreltemp" || (p.ends_with(".tmp") && (p.starts_with("is-") || p.starts_with("ns"))) || (p.starts_with('{') && p.ends_with('}')))
            // Programs unpack helpers into their own folder below Temp; a file straight in Temp is a different matter.
            || (starts(path, &self.temp) && !sigs::parent(path).eq_ignore_ascii_case(&self.temp) && !sigs::from_archive(path))
    }
    pub fn add_ran(&self, path: &str, when: Ft, source: &'static str) {
        if !rooted(path) {
            return;
        }
        let mut m = self.ran.lock().unwrap();
        let e = m.entry(path.to_lowercase()).or_insert_with(|| Ran { path: path.into(), when, source });
        if when > e.when {
            *e = Ran { path: path.into(), when, source };
        }
    }
    /// Some history list says this program was started at some point.
    pub fn was_run(&self, path: &str) -> bool {
        self.traces.lock().unwrap().contains(&path.to_lowercase())
    }
    pub fn trace(&self, path: &str) {
        if rooted(path) && path.to_lowercase().ends_with(".exe") {
            self.traces.lock().unwrap().insert(path.to_lowercase());
        }
    }
    pub fn fixed_drives(&self) -> impl Iterator<Item = &Drive> {
        self.drives.iter().filter(|d| d.fixed && d.ready)
    }
}

/// One finding per item, or a single one per folder when more than three items share it.
pub fn grouped(out: &mut Out, check: &str, items: Vec<Pending>, cap: usize, hint: &str) -> usize {
    grouped_as(out, Level::Medium, check, items, cap, hint)
}
pub fn grouped_as(out: &mut Out, level: Level, check: &str, items: Vec<Pending>, cap: usize, hint: &str) -> usize {
    let mut order: Vec<Vec<Pending>> = vec![];
    let mut place: std::collections::HashMap<String, usize> = Default::default();
    for it in items {
        let at = *place.entry(format!("{}|{}", it.title, it.folder).to_lowercase()).or_insert(order.len());
        if at == order.len() {
            order.push(vec![]);
        }
        order[at].push(it);
    }
    let mut n = 0;
    for g in order {
        let swap = if g[0].title == "Program file was overwritten in place" { " Swapping a cheat for a clean file of the same name looks like this." } else { "" };
        if g.len() <= 3 {
            for it in g {
                if n < cap {
                    let dot = if swap.is_empty() { "" } else { "." };
                    out.add(level, check, it.title, format!("{}{dot}{swap}", it.detail), it.when);
                }
                n += 1;
            }
            continue;
        }
        if n < cap {
            let mut names: Vec<&str> = vec![];
            for it in &g {
                if !names.contains(&it.name.as_str()) {
                    names.push(&it.name);
                }
            }
            let more = if names.len() > 4 { format!(" and {} more", names.len() - 4) } else { String::new() };
            let last = g.iter().map(|x| x.when).max().unwrap_or(0);
            out.add(level, check, format!("{}: {} in one folder", g[0].title, g.len()),
                format!("{}: {}{more}.{swap} {hint} All of them are in the report section.", g[0].folder, names[..names.len().min(4)].join(", ")), last);
        }
        n += 1;
    }
    n
}
pub fn matches(what: &str, h: &Hit) -> String {
    format!("{what} matches '{}'", h.word)
}
pub fn gone_text(gone: bool) -> &'static str {
    if gone {
        " (file no longer exists)"
    } else {
        ""
    }
}

// ---------------------------------------------------------------- steps
pub struct Step {
    pub name: &'static str,
    pub admin: bool,
    /// Only makes sense for this game.
    pub only: Option<Game>,
    /// Rough share of the work, for the progress bar.
    pub weight: f64,
    pub after: &'static [&'static str],
    pub run: fn(&Ctx, &mut Out),
}
const fn step(name: &'static str, admin: bool, weight: f64, after: &'static [&'static str], run: fn(&Ctx, &mut Out)) -> Step {
    Step { name, admin, only: None, weight, after, run }
}
const fn only(g: Game, s: Step) -> Step {
    Step { only: Some(g), ..s }
}
/// The checks that are run for a game, in the order of the report.
pub fn steps(g: Game) -> Vec<&'static Step> {
    STEPS.iter().filter(|s| s.only.is_none_or(|x| x == g)).collect()
}
const HISTORY: &[&str] = &["Prefetch", "BAM", "UserAssist", "Program name caches", "PCA launch records", "Shimcache", "File dialogs and taskbar records", "Windows activity history"];
/// These go back weeks and only tell what the ones before them did not.
const LATER: &[&str] = &["Prefetch", "BAM", "UserAssist", "Program name caches", "PCA launch records", "Shimcache", "File dialogs and taskbar records", "Windows activity history", "Amcache"];
const LAST: &[&str] = &["SRUM"];
const STEPS: &[Step] = &[
    step("System", false, 0.2, &[], c::system),
    only(Game::Cs, step("Game process", false, 1.0, &[], c::game_process)),
    only(Game::Cs, step("Game memory", false, 1.5, &[], c::game_memory)),
    only(Game::Minecraft, step("Minecraft process", false, 1.0, &[], mc::process)),
    only(Game::Minecraft, step("Minecraft memory", false, 5.0, &[], mc::memory)),
    only(Game::Minecraft, step("Minecraft mods", false, 3.0, &[], mc::mods)),
    only(Game::Minecraft, step("Minecraft texture packs", false, 0.5, &[], mc::packs)),
    only(Game::Minecraft, step("Files Minecraft has open", false, 0.3, &[], mc::open)),
    only(Game::Minecraft, step("Network settings", false, 0.1, &[], more::network)),
    only(Game::Minecraft, step("Minecraft accounts", false, 0.1, &[], mc::accounts)),
    step("Handles to the game", false, 0.7, &[], c::game_handles),
    step("Running processes", false, 2.0, &[], c::running),
    step("Memory of unsigned programs", false, 1.5, &["Running processes"], x::program_memory),
    step("Overlay windows", false, 0.3, &[], c::overlay_windows),
    only(Game::Cs, step("Steam accounts", false, 0.3, &[], c::steam)),
    only(Game::Cs, step("Cheat folders and loaders", false, 0.5, &[], c::cheat_folders)),
    only(Game::Cs, step("ExLoader records", false, 0.4, &[], c::exloader)),
    step("Prefetch", true, 1.5, &[], c::prefetch),
    step("BAM", true, 0.3, &[], c::bam),
    step("UserAssist", false, 0.2, &[], c::user_assist),
    step("Program name caches", false, 0.4, &[], c::name_caches),
    step("PCA launch records", false, 0.4, &[], c::pca),
    step("Shimcache", false, 0.5, &[], c::shimcache),
    step("Amcache", true, 0.7, HISTORY, more::amcache),
    step("SRUM", true, 0.8, LATER, more::srum),
    step("AMD driver record", false, 0.1, LAST, more::amd),
    step("Programs that rename themselves", false, 0.4, HISTORY, c::renamers),
    step("Process memory", false, 3.0, &[], c::process_memory),
    step("Registry traces", false, 0.3, &[], c::registry_traces),
    step("Other execution traces", false, 0.3, &[], c::other_traces),
    step("File dialogs and taskbar records", false, 0.3, &[], x::dialogs),
    only(Game::Cs, step("Crash reports", false, 0.5, &[], x::crashes)),
    step("Program contents", false, 1.5, &["Prefetch", "PCA launch records", "Running processes"], c::contents),
    step("Cheat text in files", false, 3.0, &["Program contents", "File and folder names"], texts::files),
    step("Recycle Bin", false, 0.3, HISTORY, c::recycle_bin),
    step("USN journal", true, 5.0, HISTORY, c::usn),
    step("Recycle Bin (last emptied)", false, 0.1, &["Recycle Bin", "USN journal"], c::bin_emptied),
    step("File and folder names", false, 3.0, &[], c::file_names),
    step("Names left in folders", true, 0.5, &[], more::left),
    step("Opened archives and firewall questions", false, 0.1, &[], more::archives),
    step("Downloads and disguised programs", false, 1.5, &[], c::downloads),
    only(Game::Cs, step("Game folder files", false, 3.0, &[], c::game_files)),
    step("USB storage", false, 0.3, &[], c::usb),
    step("Defender detection history", false, 0.3, &[], c::defender_history),
    step("Startup programs and tasks", false, 1.0, &[], c::startup),
    step("Blocked tools and hidden drives", false, 0.5, &[], c::blocked),
    step("Blocked websites", false, 0.1, &[], more::sites),
    step("Service tampering", false, 0.4, &[], c::tampering),
    step("Input macros", false, 0.5, &[], c::macros),
    step("Event logs", false, 0.7, &[], c::event_logs),
    step("Tracking services", false, 0.2, &[], c::tracking),
    step("Kernel drivers", false, 0.3, &[], c::drivers),
    step("Driver installs", false, 0.3, &[], x::driver_installs),
    step("Cheat hardware", false, 0.2, &[], x::hardware),
    step("Microsoft Defender", false, 0.2, &[], c::defender),
    step("DNS cache", false, 0.2, &[], c::dns),
    step("Browser history", false, 0.8, &[], browser::check),
    step("Hidden data streams", false, 1.5, &[], bypass::streams),
    step("Injection settings and blocked folders", false, 0.5, &[], bypass::settings),
    step("Folders, searches and Run dialog", false, 0.4, &[], bypass::explorer),
    step("Windows activity history", false, 0.5, &[], bypass::activity),
    step("Script and task logs", false, 0.5, &[], bypass::logs),
];

#[derive(Clone, Copy, PartialEq)]
pub enum State {
    Waiting,
    Running,
    Done,
    Skipped,
    Failed,
}
#[derive(Clone)]
pub struct Status {
    pub state: State,
    pub secs: f64,
    pub started: Option<Instant>,
    pub worst: Option<Level>,
}
pub struct Progress {
    pub list: Vec<&'static Step>,
    pub begun: Instant,
    pub steps: Vec<Status>,
}
impl Progress {
    pub fn new(g: Game) -> Progress {
        let list = steps(g);
        Progress { begun: Instant::now(), steps: vec![Status { state: State::Waiting, secs: 0.0, started: None, worst: None }; list.len()], list }
    }
    pub fn fraction(&self) -> f64 {
        let (mut done, mut all) = (0.0, 0.0);
        for (s, p) in self.steps.iter().zip(&self.list) {
            all += p.weight;
            done += match s.state {
                State::Waiting => 0.0,
                // A running step fills up to 90% of its share, slower and slower.
                State::Running => {
                    let t = s.started.map_or(0.0, |x| x.elapsed().as_secs_f64());
                    p.weight * 0.9 * (1.0 - (-t / p.weight).exp())
                }
                _ => p.weight,
            };
        }
        done / all
    }
}

pub struct Timing {
    pub name: &'static str,
    pub secs: f64,
    pub result: String,
}
pub struct Scan {
    pub ctx: Ctx,
    pub out: Out,
    pub timings: Vec<Timing>,
    pub secs: f64,
    pub failed: usize,
}

/// Runs every step and returns the merged result in the fixed order of the list.
pub fn run(o: &Options, progress: &Mutex<Progress>, log: &(dyn Fn(&str) + Sync)) -> Scan {
    let begun = Instant::now();
    sigs::set_game(o.game);
    let list = steps(o.game);
    let ctx = Ctx::new(o);
    log(&format!("Game: {}", o.game.name()));
    log(&format!("Computer: {}, user: {}, administrator: {}", env("COMPUTERNAME"), env("USERNAME"), ctx.admin));
    log(&format!("Window: last {} h (since {}). Time zone: {}", ctx.hours, fmt(ctx.since), time_zone()));
    log(&format!("Processes: {}, services and drivers: {}, drives: {}", ctx.procs.len(), ctx.services.len(),
        ctx.drives.iter().map(|d| format!("{}{}", d.letter, if d.ntfs { " NTFS" } else { "" })).collect::<Vec<_>>().join(", ")));
    let n = list.len();
    // Per step: not started / running / finished with its result.
    let results: Mutex<Vec<Option<(Out, f64, String)>>> = Mutex::new((0..n).map(|_| None).collect());
    let taken = Mutex::new(vec![false; n]);
    let wake = Condvar::new();
    let deps: Vec<Vec<usize>> = list.iter().map(|s| s.after.iter().filter_map(|a| list.iter().position(|x| x.name == *a)).collect()).collect();
    let threads = std::thread::available_parallelism().map_or(4, |x| x.get()).clamp(3, 8);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let i = {
                    let mut t = taken.lock().unwrap();
                    loop {
                        if t.iter().all(|x| *x) {
                            return;
                        }
                        let r = results.lock().unwrap();
                        let next = (0..n)
                            .filter(|&i| !t[i] && deps[i].iter().all(|&d| r[d].is_some()))
                            .max_by(|&a, &b| list[a].weight.total_cmp(&list[b].weight));
                        drop(r);
                        if let Some(i) = next {
                            t[i] = true;
                            break i;
                        }
                        t = wake.wait(t).unwrap();
                    }
                };
                let st = &list[i];
                let mut out = Out::default();
                let t0 = Instant::now();
                let (result, state) = if st.admin && !ctx.admin {
                    out.skip(st.name, "Needs administrator rights.");
                    ("Skipped: needs administrator".to_string(), State::Skipped)
                } else {
                    log(&format!("START {}", st.name));
                    {
                        let mut p = progress.lock().unwrap();
                        p.steps[i].state = State::Running;
                        p.steps[i].started = Some(t0);
                    }
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (st.run)(&ctx, &mut out))) {
                        Ok(()) => ("Done".to_string(), State::Done),
                        Err(e) => {
                            let why = e.downcast_ref::<String>().cloned().or(e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
                            out.skip(st.name, format!("Failed: {why}"));
                            (format!("Failed: {why}"), State::Failed)
                        }
                    }
                };
                let secs = t0.elapsed().as_secs_f64();
                log(&format!("END   {}: {secs:.2} s, {} finding(s), {} section(s), {} skip note(s), result: {result}", st.name,
                    out.findings.len(), out.sections.len(), out.skips.len()));
                for x in &out.notes {
                    log(&format!("      {}: {x}", st.name));
                }
                {
                    let mut p = progress.lock().unwrap();
                    p.steps[i] = Status { state, secs, started: Some(t0), worst: out.findings.iter().map(|f| f.level).min() };
                }
                // The same lock the waiting threads hold while they look, so no wake-up is lost.
                let _t = taken.lock().unwrap();
                results.lock().unwrap()[i] = Some((out, secs, result));
                wake.notify_all();
            });
        }
    });
    let mut all = Out::default();
    let mut timings = vec![];
    let mut keys = HashSet::new();
    let mut failed = 0;
    for (i, r) in results.into_inner().unwrap().into_iter().enumerate() {
        let Some((out, secs, result)) = r else { continue };
        failed += result.starts_with("Failed") as usize;
        all.findings.extend(out.findings.into_iter().filter(|f| keys.insert(format!("{}|{}|{}", f.check, f.title, f.detail))));
        all.sections.extend(out.sections);
        all.skips.extend(out.skips);
        timings.push(Timing { name: list[i].name, secs, result });
    }
    one_per_package(&mut all.findings);
    Scan { ctx, out: all, timings, secs: begun.elapsed().as_secs_f64(), failed }
}

/// The Store app a text speaks of: "Maker.App_1.0_x64__abcdefghjkmnp" and "Maker.App_abcdefghjkmnp!App" are the same one.
fn package(text: &str) -> Option<String> {
    text.split(['\\', '/', '!', ' ', ';', ',']).find_map(|p| {
        let ((name, _), (_, id)) = (p.split_once('_')?, p.rsplit_once('_')?);
        let maker = id.len() == 13 && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        (maker && name.contains('.')).then(|| format!("{name}_{id}").to_lowercase())
    })
}
/// A Store app has several folders and shows up in many records. Its Medium findings become one, the one with the newest time.
fn one_per_package(all: &mut Vec<Finding>) {
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, f) in all.iter().enumerate().filter(|f| f.1.level == Level::Medium) {
        if let Some(p) = package(&f.detail) {
            groups.entry(p).or_default().push(i);
        }
    }
    let mut drop = HashSet::new();
    for g in groups.into_values().filter(|g| g.len() > 1) {
        let keep = *g.iter().rev().max_by_key(|i| all[**i].when).unwrap();
        let mut places: Vec<(String, usize)> = vec![];
        for i in g.into_iter().filter(|i| *i != keep) {
            match places.iter_mut().find(|p| p.0 == all[i].check) {
                Some(p) => p.1 += 1,
                None => places.push((all[i].check.clone(), 1)),
            }
            drop.insert(i);
        }
        let text: Vec<String> = places.into_iter().map(|(c, n)| if n > 1 { format!("{c} ({n})") } else { c }).collect();
        all[keep].detail += &format!(". The same app also shows up in: {}.", text.join(", "));
    }
    let mut i = 0;
    all.retain(|_| {
        i += 1;
        !drop.contains(&(i - 1))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_apps() {
        let mut o = Out::default();
        let app = "C:\\Program Files\\WindowsApps\\22GT.AutoClicker_1.0.10.0_x64__ye8x07ts55vhy";
        o.add(Level::Medium, "Names", "a", app, 5);
        o.add(Level::Medium, "Names", "a", "C:\\ProgramData\\Packages\\22GT.AutoClicker_ye8x07ts55vhy", 5);
        o.add(Level::Medium, "Launches", "b", format!("{app}\\GT Auto Clicker.exe"), 9);
        o.add(Level::Medium, "Taskbar", "c", "22GT.AutoClicker_ye8x07ts55vhy!App", 0);
        o.add(Level::Medium, "Names", "a", "C:\\my_files\\loader_v2.exe", 5);
        o.add(Level::High, "Names", "a", app, 5);
        one_per_package(&mut o.findings);
        assert_eq!(o.findings.len(), 3);
        assert!(o.findings[0].check == "Launches" && o.findings[0].detail.ends_with("also shows up in: Names (2), Taskbar."), "{}", o.findings[0].detail);
    }

    #[test]
    fn secrets() {
        for (a, b) in [
            ("App 730: -novid -netconport 27099 -netconpassword ab12 -high", "App 730: -novid -netconport 27099 -netconpassword (hidden) -high"),
            ("+rcon_password \"a b\" +map de_dust2", "+rcon_password (hidden) +map de_dust2"),
            ("connect 1.2.3.4; password abc", "connect 1.2.3.4; password (hidden)"),
            ("+sv_setsteamaccount ABC", "+sv_setsteamaccount (hidden)"),
            ("curl https://x.y/a?token=abc&b=2 -o z.exe", "curl https://x.y/a?token=(hidden)&b=2 -o z.exe"),
            ("$env:API_KEY='abc'; x", "$env:API_KEY=(hidden); x"),
            ("{\"accessToken\":\"abc\"}", "{\"accessToken\":(hidden)}"),
            ("--accessToken é1 --password", "--accessToken (hidden) --password"),
            // Nothing to hide.
            ("C:\\Users\\a\\password list.txt", "C:\\Users\\a\\password list.txt"),
            ("C:\\x\\token-grabber.exe | 2026", "C:\\x\\token-grabber.exe | 2026"),
            ("-password -insecure", "-password -insecure"),
            ("app.exe -tokenfile C:\\cheat.exe", "app.exe -tokenfile C:\\cheat.exe"),
            ("KeePassword.exe ran 2 time(s)", "KeePassword.exe ran 2 time(s)"),
        ] {
            assert_eq!(hide_secrets(a.into()), b);
        }
    }
}
