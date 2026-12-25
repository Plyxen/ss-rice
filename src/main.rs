#![windows_subsystem = "windows"]
// ss-rice: a read-only screenshare scanner for CS:GO legacy (app 4465480), CS2 (app 730) and Minecraft Java Edition.
// It changes nothing on the PC and sends nothing anywhere. It writes one report and one log.
mod browser;
mod bypass;
mod checks;
mod exl;
mod extra;
mod mc;
mod more;
mod native;
mod raw;
mod report;
mod scan;
mod sign;
mod sigs;
mod sqlite;
mod texts;
mod theme;
mod ui;
mod win;
mod zip;

use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

pub const VERSION: &str = "3.4";

/// The report folder: next to the app, or the desktop when that cannot be written to.
fn default_dir() -> PathBuf {
    let own = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())).unwrap_or_default();
    let probe = own.join(format!("ss-rice-{}.tmp", std::process::id()));
    if std::fs::write(&probe, b"").is_ok() {
        let _ = std::fs::remove_file(&probe);
        let temp = win::env("TEMP").to_lowercase();
        // Started from inside a zip: the folder is thrown away afterwards.
        if temp.is_empty() || !own.to_string_lossy().to_lowercase().starts_with(&temp) {
            return own;
        }
    }
    win::known_folder(0xB4BFCC3A_DB2C_424C_B029_7FE99A87C641).into()
}

static LOG: Mutex<PathBuf> = Mutex::new(PathBuf::new());

/// Anything that goes wrong is written to the log, or to a file of its own when no scan has started yet.
fn log_crashes(dir: PathBuf) {
    std::panic::set_hook(Box::new(move |info| {
        let path = LOG.lock().map(|p| p.clone()).unwrap_or_default();
        let path = if path.as_os_str().is_empty() { dir.join("ss-rice-error.log") } else { path };
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(path) {
            let _ = f.write_all(format!("{}  ERROR in ss-rice {VERSION}: {info}\r\n", win::fmt_clock(win::now())).as_bytes());
        }
    }));
}

/// Runs the scan and writes the report and the debug log. The log is written line by line, so it survives a crash.
pub fn scan_and_save(o: &scan::Options, progress: &Mutex<scan::Progress>) -> report::Report {
    let base = o.out_dir.join(format!("ss-rice-{}-{}", win::env("COMPUTERNAME"), win::fmt(win::now()).replace(['-', ':'], "").replace(' ', "-")));
    let _ = std::fs::create_dir_all(&o.out_dir);
    let _ = std::fs::write(base.with_extension("log"), b"");
    let file = Mutex::new(std::fs::OpenOptions::new().append(true).open(base.with_extension("log")).ok());
    *LOG.lock().unwrap() = base.with_extension("log");
    let log = |s: &str| {
        if let Some(f) = file.lock().unwrap().as_mut() {
            let _ = f.write_all(format!("{}  {s}\r\n", win::fmt_clock(win::now())).as_bytes());
        }
    };
    log(&format!("ss-rice {VERSION} debug log. Started {}.", win::fmt(win::now())));
    let s = scan::run(o, progress, &log);
    let mut r = report::Report::build(s);
    r.html = base.with_extension("html");
    r.log = base.with_extension("log");
    if let Err(e) = std::fs::write(&r.html, report::html(&r)) {
        log(&format!("The report could not be written: {e}"));
        r.error = format!("The report could not be written to {}: {e}", r.html.display());
    }
    for l in report::log_lines(&r) {
        log(&l);
    }
    r
}

fn main() {
    let mut o = scan::Options { hours: 24, ..Default::default() };
    let (mut yes, mut no_window) = (false, false);
    let (mut dir, mut game) = (None, None);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.to_lowercase().replace('-', "").as_str() {
            "yes" => yes = true,
            "nowindow" => no_window = true,
            "hours" => o.hours = args.next().and_then(|x| x.parse().ok()).unwrap_or(24).clamp(1, 720),
            "outdir" => dir = args.next(),
            "game" => game = args.next().and_then(|x| sigs::Game::from_code(&x)),
            "fromsid" => o.from_sid = args.next().unwrap_or_default(),
            _ => {}
        }
    }
    o.out_dir = dir.map_or_else(default_dir, PathBuf::from);
    // Without a choice on the command line, the game that is running is picked first; the start page can change it.
    o.game = game.unwrap_or_else(|| {
        let p = win::processes();
        let cs = p.iter().any(|p| ["csgo.exe", "cs2.exe"].contains(&p.name.to_lowercase().as_str()));
        if !cs && p.iter().any(mc::is_game) { sigs::Game::Minecraft } else { sigs::Game::Cs }
    });
    log_crashes(o.out_dir.clone());
    if no_window {
        // Without a window nobody could agree to the scan, so it has to be said on the command line.
        if !yes {
            std::process::exit(1);
        }
        let r = scan_and_save(&o, &Mutex::new(scan::Progress::new(o.game)));
        std::process::exit(if r.error.is_empty() { 0 } else { 2 });
    }
    ui::run(o, yes);
}
