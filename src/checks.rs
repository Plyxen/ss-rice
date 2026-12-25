// Every check of the scan. Each one only reads, and reports through `Out`.
use crate::native::*;
use crate::scan::*;
use crate::sigs::{self, ext_of, from_archive, invisible, leaf, parent, test_name, Hit, Level::*};
use crate::sign::Sig;
use crate::texts::{first, judge_file, Reader};
use crate::win::*;
use crate::exl;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

#[macro_export]
macro_rules! row { ($($x:expr),* $(,)?) => { vec![$(($x).to_string()),*] }; }

pub type Rows = Vec<Vec<String>>;
pub const ODD: &str = "Windows only does that when it is asked in an unusual way, which hides the program from most lists.";
const VER: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
pub const EXPLORER: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer";

pub fn yes(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}
pub fn has(list: &[&str], x: &str) -> bool {
    list.contains(&x)
}
/// Entries of a folder with their metadata (which costs nothing extra on Windows).
pub fn list(dir: impl AsRef<Path>) -> Vec<(String, PathBuf, fs::Metadata)> {
    let Ok(rd) = fs::read_dir(dir) else { return vec![] };
    rd.flatten().filter_map(|e| Some((e.file_name().to_string_lossy().into_owned(), e.path(), e.metadata().ok()?))).collect()
}
pub fn files_with(dir: impl AsRef<Path>, ext: &str) -> Vec<(String, PathBuf, fs::Metadata)> {
    list(dir).into_iter().filter(|x| x.2.is_file() && ext_of(&x.0) == ext).collect()
}
/// Goes through folders on several threads. `visit` sees every entry and says whether to go into a folder.
/// Returns false when the time ran out.
pub fn walk(roots: Vec<(PathBuf, u32)>, limit: Duration, visit: impl Fn(&str, &Path, &fs::Metadata) -> bool + Sync) -> bool {
    struct Work {
        queue: VecDeque<(PathBuf, u32)>,
        seen: HashSet<String>,
        busy: usize,
    }
    let end = Instant::now() + limit;
    let work = Mutex::new(Work { queue: roots.into_iter().filter(|r| !r.0.as_os_str().is_empty()).collect(), seen: HashSet::new(), busy: 0 });
    let wake = Condvar::new();
    let late = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| loop {
                let (dir, left) = {
                    let mut w = work.lock().unwrap();
                    loop {
                        if let Some(x) = w.queue.pop_front() {
                            if !w.seen.insert(x.0.to_string_lossy().trim_end_matches('\\').to_lowercase()) {
                                continue;
                            }
                            w.busy += 1;
                            break x;
                        }
                        if w.busy == 0 {
                            wake.notify_all();
                            return;
                        }
                        w = wake.wait(w).unwrap();
                    }
                };
                let mut more = vec![];
                if Instant::now() > end {
                    late.store(true, Relaxed);
                } else {
                    for (name, path, m) in list(&dir) {
                        if visit(&name, &path, &m) && m.is_dir() && left > 0 && !is_link(&m) {
                            more.push((path, left - 1));
                        }
                    }
                }
                let mut w = work.lock().unwrap();
                w.queue.extend(more);
                w.busy -= 1;
                wake.notify_all();
            });
        }
    });
    !late.load(Relaxed)
}
pub fn is_link(m: &fs::Metadata) -> bool {
    m.file_attributes() & 0x400 != 0
}
pub fn text_of(b: &[u8]) -> String {
    if b.starts_with(&[0xFF, 0xFE]) {
        utf16_bytes(&b[2..])
    } else {
        String::from_utf8_lossy(b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b)).into_owned()
    }
}
pub fn read_text(p: impl AsRef<Path>) -> String {
    fs::read(p).map(|b| text_of(&b)).unwrap_or_default()
}
/// Weak signs become one Info line with a few names, not a finding each.
pub fn quiet(o: &mut Out, check: &str, what: &str, mut paths: Vec<String>, why: &str) {
    let mut seen = HashSet::new();
    paths.retain(|p| seen.insert(p.to_lowercase()));
    if paths.is_empty() {
        return;
    }
    let more = if paths.len() > 5 { format!(" and {} more", paths.len() - 5) } else { String::new() };
    o.add(Info, check, format!("{} {what}", paths.len()), format!("{}{more}. {why}", paths.iter().take(5).map(|p| p.as_str()).collect::<Vec<_>>().join("; ")), 0);
}
pub fn newest_first(rows: &mut Rows) {
    rows.sort_by(|a, b| b[0].cmp(&a[0]));
}
pub fn cut(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        s.chars().take(n).collect::<String>() + " ..."
    } else {
        s.to_string()
    }
}
fn upper1(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| f.to_uppercase().collect::<String>() + c.as_str())
}

// ================================================================ the PC and the game
pub fn system(c: &Ctx, o: &mut Out) {
    let k = Key::open(HKLM, VER);
    let t = |n: &str| k.as_ref().and_then(|k| k.text(n)).unwrap_or_default();
    let build = t("CurrentBuild");
    let mut name = t("ProductName");
    if build.parse::<u32>().unwrap_or(0) >= 22000 {
        name = name.replace("Windows 10", "Windows 11");
    }
    let explorer = c.procs.iter().filter(|p| p.name.eq_ignore_ascii_case("explorer.exe") && p.started > 0).map(|p| p.started).min().unwrap_or(0);
    let boot_opts = reg_str(HKLM, "SYSTEM\\CurrentControlSet\\Control", "SystemStartOptions").trim().to_string();
    let secure = reg_num(HKLM, "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", "UEFISecureBootEnabled");
    let hvci = reg_num(HKLM, "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", "Enabled");
    if boot_opts.contains("TESTSIGNING") {
        o.add(Medium, "System", "Windows is in test-signing mode", format!("Test signing lets unsigned kernel drivers load. Boot options: {boot_opts}"), 0);
    }
    if boot_opts.contains("DEBUG") {
        o.add(Medium, "System", "Kernel debugging is enabled in the boot options", &boot_opts[..], 0);
    }
    if secure == Some(0) {
        o.add(Info, "System", "Secure Boot is off", "Not a cheat by itself, but some kernel cheats require it off.", 0);
    }
    if reg_num(HKLM, "SYSTEM\\CurrentControlSet\\Control\\CI\\Config", "VulnerableDriverBlocklistEnable") == Some(0) {
        o.add(Info, "System", "Vulnerable driver blocklist is turned off", "Driver mappers need this off on current Windows 11.", 0);
    }
    if !c.from_sid.is_empty() && c.from_sid != my_sid() {
        o.skip("System", "The administrator account used for the scan is not the account the player is signed in with. Checks of the player's own settings, history and folders looked at the administrator's account instead.");
    }
    o.section("System", &["Item", "Value"], vec![
        row!["Checked for", c.game.name()],
        row!["Computer", env("COMPUTERNAME")],
        row!["User", env("USERNAME")],
        row!["Windows", format!("{name} {} (build {build}.{})", t("DisplayVersion"), t("UBR")).replace("  ", " ")],
        row!["Windows installed", fmt(c.installed)],
        row!["Last boot", fmt(c.boot)],
        row!["Scan time", fmt(c.now)],
        row!["Time zone", time_zone()],
        row!["Administrator", yes(c.admin)],
        row!["explorer.exe started", fmt(explorer)],
        row!["Boot options", boot_opts],
        row!["Secure Boot", match secure { Some(1) => "on", Some(_) => "off", None => "not available (legacy BIOS?)" }],
        row!["Memory integrity (HVCI)", if hvci == Some(1) { "on" } else { "off" }],
    ]);
}

const NOT_RUNNING: &str = "The game is not running.";

pub fn game_process(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Game process";
    let games = c.games();
    if games.is_empty() {
        o.add(Info, CHECK, "CS is not running", "Start the game and scan again to check what is loaded into it. Looked for: csgo.exe, cs2.exe.", 0);
    }
    let reader = Reader::new();
    let shell = c.procs.iter().filter(|p| p.name.eq_ignore_ascii_case("explorer.exe") && p.started > 0).map(|p| p.started).min().unwrap_or(0);
    let mut rows = vec![];
    for g in games {
        c.game_starts.lock().unwrap().push(g.started);
        o.add(Info, CHECK, format!("{} is running (PID {})", g.name, g.pid), &g.path[..], g.started);
        if g.started > 0 && shell > g.started {
            o.add(Medium, CHECK, "explorer.exe was restarted after the game started", "Restarting Explorer wipes the program traces it holds in memory.", shell);
        }
        if command_line(g.pid).split_whitespace().any(|a| a.eq_ignore_ascii_case("-insecure")) {
            o.add(Medium, CHECK, "Game was started with -insecure", "VAC is disabled for this game session.", g.started);
        }
        // Game folder = ...\steamapps\common\<install dir>
        let low = g.path.to_ascii_lowercase();
        let (mut root, mut steam) = (parent(&g.path).to_string(), String::new());
        if let Some(i) = low.find("\\steamapps\\common\\") {
            steam = g.path[..i].to_string();
            let rest = i + "\\steamapps\\common\\".len();
            root = g.path[..rest + g.path[rest..].find('\\').unwrap_or(0)].to_string();
        } else if !g.path.is_empty() {
            o.add(Medium, CHECK, format!("{} is not running from a Steam library folder", g.name), &g.path[..], g.started);
        }
        let mods = match modules(g.pid) {
            Ok(m) => m,
            Err(e) => {
                o.skip("Game modules", format!("Could not read the module list of {}: {e}", g.name));
                continue;
            }
        };
        if mods.len() <= 8 {
            o.skip("Game modules", format!("Only {} modules of {} were readable.", mods.len(), g.name));
        }
        let mods: Vec<String> = mods.into_iter().filter(|m| !c.in_windows(m)).collect();
        c.sigs.warm(&mods);
        for m in &mods {
            let inside = starts(m, &root) || starts(m, &steam);
            let s = c.sig(m);
            if !inside || !s.ok() {
                rows.push(row![g.name, m, s.status, s.signer, yes(inside)]);
            }
            // What an unsigned module says in the game's memory, where a packed one is unpacked, and else in its file.
            let text = if s.known() { None } else {
                let mut b = module_image(g.pid, m, 60 << 20);
                b.make_ascii_lowercase();
                reader.read(&b).judge().filter(|x| x.0 == High).or_else(|| judge_file(&reader, m))
            };
            match test_name(m) {
                _ if text.as_ref().is_some_and(|t| t.0 == High) => {
                    let gone = gone_text(c.gone(m));
                    o.add(High, "Game modules", format!("A cheat is loaded in {}", g.name), format!("{m}{gone} (signature: {}) {}.", s.status, text.map_or(String::new(), |t| t.1)), 0)
                }
                Some(h) if h.level == High => o.add(High, "Game modules", matches("Module name", &h), &m[..], 0),
                _ if !s.known() => {
                    let place = if inside { " It sits inside the game or Steam folder, where every original file is signed." } else { "" };
                    o.add(Medium, "Game modules", format!("Unsigned module loaded in {}", g.name), format!("{m} (signature: {}).{place}", s.status), 0)
                }
                _ => {}
            }
        }
    }
    o.section("Game modules outside Windows (third-party or unsigned)", &["Process", "Module", "Signature", "Signer", "InGameFolder"], rows);
}

pub fn game_memory(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Game memory";
    let games = c.games();
    if games.is_empty() {
        return o.skip(CHECK, NOT_RUNNING);
    }
    let mut words: Vec<&str> = sigs::strong_words();
    let markers = words.len();
    words.extend(sigs::MEM_MARKERS);
    let stub = words.len();
    words.push(sigs::DOS_STUB);
    let generic = words.len();
    words.extend(sigs::MEM_GENERIC);
    let finder = Words::new(&words);
    let (mut rows, mut images) = (vec![], vec![]);
    for g in games {
        let tag = format!("{} (PID {})", g.name, g.pid);
        let rep = match scan_memory(g.pid, &finder, Duration::from_secs(60)) {
            Ok(r) => r,
            Err(e) => {
                o.skip(CHECK, format!("{tag}: {e}"));
                continue;
            }
        };
        if rep.timed_out {
            o.skip(CHECK, format!("{tag}: stopped after 60 seconds; the scan is incomplete."));
        }
        let total: usize = rep.allocs.iter().map(|a| a.exec).sum();
        o.add(Info, CHECK, format!("{tag}: {} executable block(s) outside modules, {:.1} MB in total", rep.allocs.len(), total as f64 / 1048576.0),
            "Some is normal: overlay hooks and the game UI script engine allocate executable memory too.", 0);
        for a in &rep.allocs {
            let pick = |lo: usize, hi: usize| -> Vec<&str> { a.found.iter().filter(|i| (lo..hi).contains(*i)).map(|i| words[*i]).collect() };
            let (names, imgui, feats) = (pick(0, markers), pick(markers, stub), pick(generic, words.len()));
            let mut pe = a.pe.clone();
            if pe.is_empty() && a.found.contains(&stub) {
                pe = "PE header text (DOS stub) present".into();
            }
            let place = format!("{tag} at 0x{:X}: {} KB executable, protection {}", a.base, a.exec / 1024, a.prot);
            let before = o.findings.len();
            if !pe.is_empty() {
                o.add(High, CHECK, "A program image sits in game memory outside the module list (manual map)", format!("{place}. {pe}"), 0);
            }
            if !names.is_empty() {
                o.add(High, CHECK, "Cheat name found in executable game memory outside any module", format!("{place}. Text: {}", names.join(", ")), 0);
            }
            if !imgui.is_empty() {
                o.add(High, CHECK, "Menu framework (ImGui) text found in executable game memory outside any module", format!("{place}. Text: {}", imgui.join(", ")), 0);
            }
            if feats.len() >= 2 {
                o.add(High, CHECK, "Cheat feature words found in executable game memory outside any module", format!("{place}. Text: {}", feats.join(", ")), 0);
            } else if feats.len() == 1 {
                o.add(Medium, CHECK, "A cheat feature word was found in executable game memory outside any module", format!("{place}. Text: {}", feats[0]), 0);
            }
            if o.findings.len() == before && a.exec >= 4 << 20 {
                o.add(Medium, CHECK, "Large block of executable memory outside any module", format!("{place}. A packed, header-erased cheat looks like this, and so does a script engine. Compare with a scan of a clean PC running the same game."), 0);
            }
            if o.findings.len() > before || a.exec >= 64 << 10 {
                let text: Vec<&str> = a.found.iter().map(|i| words[*i]).collect();
                rows.push(row![tag, format!("0x{:X}", a.base), a.kind, a.committed / 1024, a.exec / 1024, a.prot, pe, text.join(", ")]);
            }
        }
        if !rep.modules_known {
            o.skip(CHECK, format!("{tag}: the module list could not be read, so hidden images were not checked."));
        }
        for (base, size, file) in rep.unlisted {
            let p = c.device_path(&file);
            if p.is_empty() {
                o.add(Medium, CHECK, "An image without a file name is mapped into the game", format!("{tag} at 0x{base:X}, {} KB", size / 1024), 0);
                continue;
            }
            if c.in_windows(&p) {
                continue;
            }
            let (s, gone) = (c.sig(&p), c.gone(&p));
            images.push(row![tag, format!("0x{base:X}"), p, yes(!gone), s.status, s.signer]);
            match test_name(&p) {
                Some(h) if h.level == High => o.add(High, CHECK, matches("Image hidden from the module list", &h), format!("{tag}: {p}"), 0),
                _ if gone || !s.known() => o.add(Medium, CHECK, "An unsigned or deleted file is mapped into the game but missing from its module list", format!("{tag}: {p} (signature: {}){}", s.status, gone_text(gone)), 0),
                _ => {}
            }
        }
    }
    o.section("Game memory: executable memory outside modules", &["Process", "Address", "Type", "CommittedKB", "ExecutableKB", "Protection", "Image", "Text"], rows);
    o.section("Game memory: images missing from the module list (outside Windows)", &["Process", "Address", "File", "FileExists", "Signature", "Signer"], images);
}

fn access_text(m: u32) -> String {
    if m & 0x1F0FFF == 0x1F0FFF {
        return "ALL_ACCESS".into();
    }
    let names: Vec<&str> = [(0x10, "VM_READ"), (0x20, "VM_WRITE"), (0x8, "VM_OPERATION"), (0x2, "CREATE_THREAD"), (0x40, "DUP_HANDLE"), (0x1, "TERMINATE"),
        (0x400, "QUERY_INFORMATION"), (0x1000, "QUERY_LIMITED"), (0x100000, "SYNCHRONIZE")]
        .iter().filter(|x| m & x.0 != 0).map(|x| x.1).collect();
    if names.is_empty() {
        format!("0x{m:X}")
    } else {
        names.join(" | ")
    }
}
pub fn game_handles(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Handles to the game";
    let games = c.games();
    if games.is_empty() {
        return o.skip(CHECK, NOT_RUNNING);
    }
    let me = std::process::id();
    let mut rows = vec![];
    for g in games {
        let tag = format!("{} (PID {})", g.name, g.pid);
        let (holders, closed) = match handle_holders(g.pid) {
            Ok(x) => x,
            Err(e) => {
                o.skip(CHECK, format!("{tag}: {e}"));
                continue;
            }
        };
        if closed > 0 {
            o.skip(CHECK, format!("{tag}: {closed} process(es) could not be inspected{}.", if c.admin { " (protected system processes)" } else { "; run as administrator to cover them" }));
        }
        for (pid, mask) in holders {
            if pid == me {
                continue;
            }
            let p = c.proc_by_pid(pid).cloned().unwrap_or_default();
            let s = if p.path.is_empty() { Sig { status: "Unknown", ..Default::default() } } else { c.sig(&p.path) };
            let access = access_text(mask);
            let memory = mask & 0x3A != 0;
            let shown = if p.path.is_empty() { format!("{} (PID {pid})", p.name) } else { p.path.clone() };
            rows.push(row![tag, shown, access, yes(memory), s.status, s.signer, fmt(p.started)]);
            if let Some(h) = test_name(&shown) {
                let (l, note) = c.resolve(&h, &p.path);
                // A tool with memory access to the running game is worth a question, whoever signed it.
                let l = if memory { l.min(Medium) } else { l };
                o.add(l, CHECK, matches("Process holding a handle to the game", &h), format!("{shown}{note}, access: {access}"), p.started);
            } else if memory && !p.path.is_empty() && !s.known() && pid == g.parent {
                o.add(Info, CHECK, "The unsigned program that started the game has access to its memory", format!("{shown}. Windows gives this access to whatever starts a program; launchers look like this."), p.started);
            } else if memory && !p.path.is_empty() && !s.known() {
                o.add(Medium, CHECK, "Unsigned process holds a memory-access handle to the game", format!("{shown} (signature: {}), access: {access}", s.status), p.started);
            } else if memory && p.path.is_empty() {
                o.add(Info, CHECK, "A process with memory access to the game could not be identified", format!("{shown}, access: {access}"), p.started);
            }
        }
    }
    o.section("Processes holding a handle to the game", &["Game", "Holder", "Access", "MemoryAccess", "Signature", "Signer", "Started"], rows);
}

pub fn running(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Running processes";
    let mut seen = HashSet::new();
    let list: Vec<&Proc> = c.procs.iter().filter(|p| !p.path.is_empty() && !c.in_windows(&p.path) && seen.insert(p.path.to_lowercase())).collect();
    c.sigs.warm(&list.iter().map(|p| p.path.clone()).collect::<Vec<_>>());
    let (mut rows, mut plain) = (vec![], vec![]);
    for p in list {
        if crate::bypass::from_stream(&p.path) {
            o.add(High, CHECK, "A program is running out of a hidden data stream", &p.path[..], p.started);
        }
        let s = c.sig(&p.path);
        if !s.known() && !c.dev(&p.path) {
            // What it holds is looked at later, whatever it is called.
            c.add_ran(&p.path, p.started.max(c.since), "Running now");
        }
        if let Some(h) = test_name(&p.path) {
            let (l, note) = c.resolve(&h, &p.path);
            o.add(l, CHECK, matches("Running program", &h), format!("{}{note}", p.path), p.started);
            rows.push(row![p.path, s.status, s.signer, fmt(p.started), h.word]);
        } else if !s.ok() {
            rows.push(row![p.path, s.status, s.signer, fmt(p.started), ""]);
            if s.known() || !c.loose(&p.path) || c.dev(&p.path) || c.ordinary(&p.path) {
                continue;
            }
            // Unsigned alone is common. Unsigned, in a download folder and new since the scan window began is not.
            let made = fs::metadata(&p.path).map_or(0, |m| m.creation_time());
            if made >= c.since {
                o.add(Medium, CHECK, "A new unsigned program is running from a user or temp folder", format!("{} (signature: {}, on this PC since {})", p.path, s.status, fmt(made)), p.started);
            } else {
                plain.push(p.path.clone());
            }
        }
    }
    quiet(o, CHECK, "unsigned program(s) are running from a user folder", plain, "They have been here since before the scan window and nothing else about them stands out.");
    o.section("Running programs: unsigned or name matches (outside Windows)", &["Program", "Signature", "Signer", "Started", "Match"], rows);
}

pub fn overlay_windows(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Overlay windows";
    let mut rows = vec![];
    for v in overlays() {
        let p = c.proc_by_pid(v.pid).cloned().unwrap_or_default();
        let s = if p.path.is_empty() { Sig { status: "Unknown", ..Default::default() } } else { c.sig(&p.path) };
        let shown = if p.path.is_empty() { format!("{} (PID {})", p.name, v.pid) } else { p.path.clone() };
        let text = format!("{shown} - \"{}\" ({}x{})", v.title, v.w, v.h);
        rows.push(row![p.name, p.path, v.title, v.class, format!("{}x{}", v.w, v.h), yes(v.overlay), yes(v.hidden), s.status, s.signer]);
        // A signed browser or player shows whatever title the page has, so the title only counts for other programs.
        if let Some(h) = test_name(&shown).or_else(|| test_name(&v.title).filter(|h| !s.known() && !h.soft)) {
            let (l, _) = c.resolve(&h, &p.path);
            o.add(l, CHECK, matches("Window", &h), text, 0);
        } else if s.known() {
            continue;
        } else if v.overlay && v.hidden {
            o.add(High, CHECK, "An unsigned overlay hides itself from screen sharing", format!("{text}. It lies over the game, lets clicks through, and asks Windows to leave it out of recordings. Stream-proof cheat menus are built like this."), 0);
        } else if v.hidden {
            o.add(Medium, CHECK, "A window of an unsigned program hides itself from screen sharing", format!("{text}. It does not show up on a screen share or recording."), 0);
        } else {
            o.add(Medium, CHECK, "Click-through always-on-top overlay from an unsigned or unreadable process", text, 0);
        }
    }
    o.section("Overlay windows and windows hidden from screen sharing", &["Process", "Path", "Title", "Class", "Size", "Overlay", "HiddenFromSharing", "Signature", "Signer"], rows);
}

// ================================================================ Steam
/// Value of "key" "value" in Valve's text format, whatever the case of the key.
fn vdf(text: &str, key: &str) -> Option<String> {
    let low = text.to_ascii_lowercase();
    let k = format!("\"{}\"", key.to_ascii_lowercase());
    for (i, _) in low.match_indices(&k) {
        let rest = text[i + k.len()..].trim_start();
        if let Some(v) = rest.strip_prefix('"') {
            return v.find('"').map(|z| v[..z].to_string());
        }
    }
    None
}
/// Text inside every "key" { ... } block.
fn vdf_blocks<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    let k = format!("\"{key}\"");
    let mut out = vec![];
    for (i, _) in text.match_indices(&k) {
        let after = &text[i + k.len()..];
        let Some(body) = after.trim_start().strip_prefix('{') else { continue };
        let mut depth = 1;
        for (j, b) in body.bytes().enumerate() {
            match b {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                out.push(&body[..j]);
                break;
            }
        }
    }
    out
}
pub fn steam_dir() -> String {
    let mut s = reg_str(HKCU, "Software\\Valve\\Steam", "SteamPath");
    if s.is_empty() {
        s = reg_str(HKLM, "SOFTWARE\\WOW6432Node\\Valve\\Steam", "InstallPath");
    }
    s.replace('/', "\\").trim_end_matches('\\').to_string()
}
#[derive(Default)]
struct Account {
    id: String,
    name: String,
    login: Ft,
    recent: bool,
    played: Ft,
    note: String,
}
pub fn steam(_c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Steam accounts";
    let dir = steam_dir();
    if dir.is_empty() || !Path::new(&dir).is_dir() {
        return o.add(Info, CHECK, "Steam installation not found", "", 0);
    }
    let link = |id: &str| format!("https://steamcommunity.com/profiles/{id}");
    let stamp = |s: Option<String>| s.and_then(|x| x.parse::<u64>().ok()).filter(|x| *x > 100_000_000).map_or(0, from_unix);
    let mut acc: Vec<Account> = vec![];
    let logins = read_text(format!("{dir}\\config\\loginusers.vdf"));
    for (i, _) in logins.match_indices("\"7656") {
        let Some(id) = logins.get(i + 1..i + 18).filter(|s| s.bytes().all(|b| b.is_ascii_digit())) else { continue };
        for b in vdf_blocks(&logins, id) {
            acc.push(Account { id: id.into(), name: vdf(b, "PersonaName").unwrap_or_default(), login: stamp(vdf(b, "Timestamp")), recent: vdf(b, "MostRecent").as_deref() == Some("1"), ..Default::default() });
        }
    }
    // Newer Steam versions no longer mark the most recent account, so the latest login stands in for it.
    if !acc.iter().any(|a| a.recent) {
        if let Some(a) = acc.iter_mut().max_by_key(|a| a.login).filter(|a| a.login > 0) {
            a.recent = true;
        }
    }
    for (name, path, m) in list(format!("{dir}\\userdata")) {
        let Some(num) = name.parse::<u64>().ok().filter(|n| *n > 0 && m.is_dir()) else { continue };
        // The folder name is the account number; adding a fixed offset gives the profile ID.
        let id = (76561197960265728 + num).to_string();
        let file = path.join("config\\localconfig.vdf");
        let text = read_text(&file);
        let at = match acc.iter().position(|a| a.id == id) {
            Some(i) => i,
            None => {
                // Taking an account off the Steam login list leaves its data folder behind.
                let mut note = "not in the Steam login list; only its data folder is still here".to_string();
                if let Ok(m) = fs::metadata(&file) {
                    note += &format!(", last saved {}", fmt(m.last_write_time()));
                }
                let persona = vdf(&text, "PersonaName").unwrap_or_default();
                o.add(Info, CHECK, "An account was used here but is not in the Steam login list", format!("{persona} {}", link(&id)).trim(), 0);
                acc.push(Account { id: id.clone(), name: persona, note, ..Default::default() });
                acc.len() - 1
            }
        };
        for app in sigs::GAME_IDS {
            for b in vdf_blocks(&text, app) {
                acc[at].played = acc[at].played.max(stamp(vdf(b, "LastPlayed")));
                let opts = vdf(b, "LaunchOptions").unwrap_or_default().trim().to_string();
                if opts.is_empty() {
                    continue;
                }
                let low = opts.to_lowercase();
                let detail = format!("App {app}, account {} {}: {opts}", acc[at].name, link(&id));
                if low.split_whitespace().any(|x| x == "-insecure") {
                    o.add(Medium, "Steam launch options", "CS launch options contain -insecure", detail, 0);
                } else if low.contains("-untrusted") || low.contains("-allow_third_party_software") {
                    o.add(Info, "Steam launch options", "CS launch options allow third-party software", detail, 0);
                } else {
                    o.add(Info, "Steam launch options", "CS launch options", detail, 0);
                }
            }
        }
    }
    if !acc.is_empty() {
        o.add(Info, CHECK, format!("{} Steam account(s) have been used on this PC", acc.len()), "Open the profile links in the report to check each one for bans.", 0);
    }
    o.section("Steam accounts used on this PC", &["SteamID64", "PersonaName", "LastLogin", "MostRecent", "CsLastPlayed", "Profile", "Note"],
        acc.iter().map(|a| row![a.id, a.name, fmt(a.login), if a.recent { "yes" } else { "" }, fmt(a.played), link(&a.id), a.note]).collect());
}

// ================================================================ cheat loaders and their folders
/// Number of files, the newest one and its time, for a folder and everything in it.
fn folder_facts(dir: &Path) -> (usize, String, Ft, Vec<String>) {
    let (mut n, mut newest, mut when, mut kinds) = (0, String::new(), 0, vec![]);
    let mut q = VecDeque::from([dir.to_path_buf()]);
    while let Some(d) = q.pop_front() {
        for (name, path, m) in list(&d) {
            if m.is_dir() {
                if !is_link(&m) {
                    q.push_back(path);
                }
                continue;
            }
            n += 1;
            if m.last_write_time() > when {
                when = m.last_write_time();
                newest = name.clone();
            }
            let e = ext_of(&name);
            if !kinds.contains(&e) {
                kinds.push(e);
            }
        }
        if n > 4000 {
            break;
        }
    }
    (n, newest, when, kinds)
}
pub fn game_roots(o: &mut Out) -> Vec<String> {
    let steam = steam_dir();
    if steam.is_empty() {
        o.note("Steam folder not found");
        return vec![];
    }
    let mut libs = vec![steam.clone()];
    let text = read_text(format!("{steam}\\steamapps\\libraryfolders.vdf"));
    for (i, _) in text.match_indices("\"path\"") {
        if let Some(p) = vdf(&text[i..], "path") {
            libs.push(p.replace("\\\\", "\\").trim_end_matches('\\').to_string());
        }
    }
    let mut out: Vec<String> = vec![];
    for l in libs {
        for g in ["csgo legacy", "Counter-Strike Global Offensive"] {
            let r = format!("{l}\\steamapps\\common\\{g}");
            if Path::new(&r).is_dir() && !out.iter().any(|x| x.eq_ignore_ascii_case(&r)) {
                out.push(r);
            }
        }
    }
    out
}
pub fn cheat_folders(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Cheat folders";
    let mut rows = vec![];
    let report = |o: &mut Out, rows: &mut Rows, level, cheat: &str, game: &str, path: &str, why: &str| {
        let (n, newest, when, _) = folder_facts(Path::new(path));
        let made = fs::metadata(path).map_or(0, |m| m.creation_time());
        let used = if n == 0 { "It is empty now".to_string() } else { format!("{n} file(s), the newest one is {newest}, changed {}", fmt(when)) };
        o.add(level, CHECK, format!("Folder of the cheat {cheat} ({game})"), format!("{path}. Created {}. {used}.{why}", fmt(made)), when.max(made));
        rows.push(row![fmt(when), cheat, game, path, n, newest, fmt(made)]);
    };
    // 1. Folders cheats are known to create for their settings and scripts.
    for d in sigs::CHEAT_DIRS {
        let path = expand(&d.path.replace("%DOCUMENTS%", &c.documents));
        if !Path::new(&path).is_dir() {
            continue;
        }
        let sure = d.needs.is_empty() || d.needs.iter().any(|x| !x.contains('\0') && Path::new(&path).join(x).exists());
        let why = if sure { "" } else { " The folder name alone is not proof: something harmless could use it too." };
        report(o, &mut rows, if sure { High } else { Medium }, d.cheat, d.game, &path, why);
    }
    // 2. Folders and scripts inside the game folder that the game does not ship.
    let mut odd = vec![];
    for root in game_roots(o) {
        let cs2 = Path::new(&root).join("game").is_dir();
        let game = if cs2 && !Path::new(&root).join("csgo.exe").is_file() { "CS2" } else { "CS:GO legacy" };
        for sub in ["", "\\csgo", "\\game", "\\game\\csgo", "\\game\\bin\\win64", "\\bin"] {
            let base = format!("{root}{sub}");
            for (name, path, m) in list(&base) {
                let low = name.to_lowercase();
                let full = path.to_string_lossy().into_owned();
                if m.is_file() {
                    // The game's own bin folder holds a script Valve left there.
                    if ext_of(&low) == ".lua" && !sub.contains("bin") {
                        o.add(High, CHECK, "A Lua script lies next to the game", format!("{full}. The game ships no such files there; cheats like gamesense load their scripts from this place."), m.last_write_time());
                        rows.push(row![fmt(m.last_write_time()), "Lua script", game, full, 1, name, fmt(m.creation_time())]);
                    }
                    continue;
                }
                if let Some((_, cheat)) = sigs::GAME_SUBDIRS.iter().find(|x| x.0 == low) {
                    let scripts = low.len() > 3 || path.join("scripts").is_dir() || folder_facts(&path).3.iter().any(|e| has(&[".lua", ".js"], e));
                    let why = if scripts { "" } else { " The short name alone is not proof." };
                    report(o, &mut rows, if scripts { High } else { Medium }, cheat, game, &full, why);
                } else if !sub.contains("bin") && !sigs::GAME_NORMAL.contains(&low.as_str()) && !is_link(&m) {
                    let (n, _, when, kinds) = folder_facts(&path);
                    let code: Vec<&str> = kinds.iter().map(|s| s.as_str()).filter(|e| has(&[".lua", ".dll", ".exe", ".sys"], e)).collect();
                    odd.push(row![full, n, fmt(when), code.join(" ")]);
                    if !code.is_empty() {
                        o.add(Medium, CHECK, "A folder the game does not ship holds scripts or program files", format!("{full}: {n} file(s), with {}. Cheats keep their scripts and settings in the game folder; so do some mods.", code.join(" ")), when);
                    }
                }
            }
        }
    }
    // 3. ExLoader under another folder name: its data files keep their names.
    let mut places: Vec<PathBuf> = vec![];
    for a in [&c.roaming, &c.localdata, &c.desktop, &c.downloads, &c.documents] {
        for (_, p, m) in list(a) {
            if m.is_dir() && !is_link(&m) {
                places.extend(list(&p).into_iter().filter(|x| x.2.is_dir()).map(|x| x.1));
                places.push(p);
            }
        }
    }
    for p in &places {
        let shown = p.to_string_lossy();
        if p.join("hive\\ServerPacketId_Modifications.hive").is_file() && !shown.to_lowercase().ends_with("com.swiftsoft\\exloader") {
            report(o, &mut rows, High, "ExLoader, under another folder name", "several games", &shown, " Its cheat list file gives it away.");
        }
    }
    newest_first(&mut rows);
    o.section("Cheat folders: when they were last used", &["LastChanged", "Cheat", "Game", "Folder", "Files", "NewestFile", "Created"], rows);
    o.section("Folders in the game folder that the game does not ship", &["Folder", "Files", "LastChanged", "CodeFiles"], odd);
}

pub fn exloader(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "ExLoader records";
    let root = format!("{}\\com.swiftsoft\\ExLoader", c.roaming);
    if !Path::new(&root).is_dir() {
        return;
    }
    // Each downloaded cheat is a file called <name>_<number>.dat.
    let mut dl = vec![];
    for (name, path, m) in files_with(format!("{root}\\modifications"), ".dat") {
        let stem = &name[..name.len() - 4];
        let words: Vec<&str> = stem.split('_').filter(|w| !(w.is_empty() || (9..=11).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_digit()))).collect();
        dl.push(row![fmt(m.last_write_time()), words.join(" "), path.to_string_lossy()]);
    }
    newest_first(&mut dl);
    if !dl.is_empty() {
        let mut names: Vec<&str> = dl.iter().map(|r| r[1].as_str()).collect();
        names.sort();
        names.dedup();
        o.add(Medium, CHECK, format!("ExLoader has {} downloaded cheat file(s)", dl.len()), format!("{}. They can be for any game.", names.join(", ")), 0);
    }
    o.section("ExLoader: cheats downloaded", &["Downloaded", "Cheat", "File"], dl);

    let mut from = String::new();
    let mut played = vec![];
    for f in ["shared_preferences.json", "shared_preferences_backup.json"] {
        from = format!("{root}\\{f}");
        played = exl::played(&read_text(&from));
        if !played.is_empty() {
            break;
        }
    }
    if played.is_empty() {
        o.skip(CHECK, "ExLoader is on this PC, but its list of played games is missing or empty.");
    }
    let hive = format!("{root}\\hive");
    let mut runs = exl::launches(Path::new(&hive));
    runs.sort_by_key(|l| std::cmp::Reverse(l.when));
    played.sort_by_key(|p| std::cmp::Reverse(p.1));
    let near = |a: Ft, b: Ft| a.abs_diff(b) <= 2 * SEC;
    let title = |l: &exl::Launch| if l.name.is_empty() { format!("Cheat number {}", l.id) } else { l.name.clone() };
    let mut rows = vec![];
    for l in &runs {
        let mut ids: Vec<String> = l.games.iter().map(|g| g.to_string()).collect();
        // Without a name entry, a game saved with the same time is the game it was started for.
        if ids.is_empty() {
            ids = played.iter().filter(|p| near(p.1, l.when)).map(|p| p.0.clone()).collect();
        }
        let mut game = ids.iter().map(|g| exl::game_name(g)).collect::<Vec<_>>().join(", ");
        if game.is_empty() {
            game = "unknown game".into();
        }
        let cs = ids.iter().any(|g| has(sigs::GAME_IDS, g));
        o.add(if cs { High } else { Info }, CHECK, format!("ExLoader launched the cheat {} ({game})", title(l)),
            format!("Last launch: {}. Only the last launch of each cheat is saved. From {hive}\\ServerPacketId_ModificationsLocalData.hive", fmt(l.when)), l.when);
        rows.push(row![fmt(l.when), title(l), game, l.id]);
    }
    o.section("ExLoader: cheats launched", &["LastLaunch", "Cheat", "Game", "Number"], rows);
    let mut rows = vec![];
    for (id, when) in &played {
        let with = runs.iter().find(|l| near(l.when, *when)).map(title).unwrap_or_default();
        let game = exl::game_name(id);
        rows.push(row![fmt(*when), game, with, id, from]);
        let note = if with.is_empty() { "No single cheat has the same time saved.".into() } else { format!("The cheat launched at that same time: {with}.") };
        let cs = has(sigs::GAME_IDS, id);
        o.add(if cs { High } else { Info }, CHECK, format!("ExLoader lists {game} as a game it was used with"),
            if cs { format!("Time saved for it: {}. {note} From kAlreadyPlayedGames in {from}", fmt(*when)) } else { format!("Time saved for it: {}.", fmt(*when)) }, *when);
    }
    o.section("ExLoader: games it was used with", &["When", "Game", "Cheat", "AppId", "ReadFrom"], rows);
}

/// Loaders such as ExLoader start themselves as a copy with a new random name each time.
pub fn renamers(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Programs that rename themselves";
    let mut rows = vec![];
    // 1. Folders where many programs ran that are gone, while an unsigned one is still there.
    let mut gone: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in c.traces.lock().unwrap().iter() {
        let d = parent(p).to_string();
        let build = d.split('\\').any(|x| has(&["target", "deps", "debug", "release", "build", "obj", "node_modules", "installer"], x));
        if c.in_windows(p) || build || starts(p, &c.temp) || p.contains("\\temp\\") || d.len() <= 3 || c.ordinary(p) || c.dev(p) {
            continue;
        }
        if c.gone(p) && Path::new(&d).is_dir() {
            gone.entry(d).or_default().push(leaf(p).to_string());
        }
    }
    let mut flagged: Vec<String> = vec![];
    for (d, mut names) in gone {
        names.sort();
        names.dedup();
        if names.len() < 4 || c.desktop.eq_ignore_ascii_case(&d) || c.downloads.eq_ignore_ascii_case(&d) {
            continue;
        }
        let left: Vec<String> = files_with(&d, ".exe").into_iter().map(|x| x.1.to_string_lossy().into_owned()).filter(|p| !c.sig(p).known()).collect();
        rows.push(row![d, "programs gone", names.len(), names.join(", "), left.iter().map(|p| leaf(p)).collect::<Vec<_>>().join(", ")]);
        if left.is_empty() {
            continue;
        }
        o.add(Medium, CHECK, "The programs in this folder keep changing their names", format!("{d}: {} programs that ran from here are gone ({}), and an unsigned one is still there ({}). Cheat loaders give themselves a new name at every start. A game or tool that was updated or cleaned up can look the same.",
            names.len(), names[..names.len().min(5)].join(", "), leaf(&left[0])), 0);
        flagged.push(d);
    }
    // 2. The same unsigned program twice in one folder, under two names.
    let mut dirs: Vec<PathBuf> = c.program_dirs.iter().map(PathBuf::from).collect();
    dirs.extend([&c.localdata, &c.roaming, &c.desktop, &c.downloads].map(PathBuf::from));
    for (_, d, m) in dirs.iter().flat_map(list) {
        if !m.is_dir() || is_link(&m) {
            continue;
        }
        let exes = files_with(&d, ".exe");
        let mut told: HashSet<&str> = HashSet::new();
        for (i, a) in exes.iter().enumerate() {
            let n = a.2.len();
            let twins: Vec<_> = exes[i + 1..].iter().filter(|b| b.2.len() == n).collect();
            if twins.is_empty() || told.contains(a.0.as_str()) || !(20_000..80_000_000).contains(&n) || c.sig(&a.1.to_string_lossy()).known() {
                continue;
            }
            let own = fs::read(&a.1).unwrap_or_default();
            let same: Vec<_> = twins.into_iter().filter(|b| !own.is_empty() && fs::read(&b.1).is_ok_and(|x| x == own)).collect();
            if same.is_empty() {
                continue;
            }
            told.extend(same.iter().map(|b| b.0.as_str()));
            let names = std::iter::once(a.0.as_str()).chain(same.iter().map(|b| b.0.as_str())).collect::<Vec<_>>().join(", ");
            let made = same.iter().map(|b| b.2.creation_time()).max().unwrap_or(0).max(a.2.creation_time());
            let shown = d.to_string_lossy();
            rows.push(row![shown, "same program under several names", same.len() + 1, names, ""]);
            // "App.exe" and "App-Tray.exe" belong together. A loader's copies have nothing in common.
            let stem = |n: &str| n.to_lowercase().chars().take(4).collect::<String>();
            let related = same.iter().all(|b| stem(&b.0) == stem(&a.0));
            let l = if related || c.dev(&a.1.to_string_lossy()) || c.ordinary(&a.1.to_string_lossy()) { Info } else { Medium };
            o.add(l, CHECK, "An unsigned program keeps a copy of itself under another name", format!("{shown}: {names} are the same file. Cheat loaders do this to hide their real name; some ordinary programs do it too."), made);
        }
    }
    o.section("Programs that rename themselves", &["Folder", "Sign", "Count", "Names", "StillThere"], rows);
}

// ================================================================ what ran
fn game_folder(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    l.contains("\\steamapps\\common\\csgo legacy\\") || l.contains("\\steamapps\\common\\counter-strike global offensive\\")
}
pub fn prefetch(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Prefetch";
    struct Entry {
        exe: String,
        path: String,
        times: Vec<Ft>,
        runs: u32,
        opened: Vec<String>,
        first: Ft,
    }
    let enabled = reg_num(HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters", "EnablePrefetcher");
    if enabled == Some(0) {
        o.add(Medium, CHECK, "Prefetch is disabled in the registry", "With prefetch off, Windows keeps no record of which programs ran.", 0);
    }
    let files = files_with(format!("{}\\Prefetch", c.windir), ".pf");
    if files.len() < 20 && enabled != Some(0) {
        o.add(Medium, CHECK, format!("Prefetch folder holds only {} entries", files.len()), "A nearly empty folder usually means it was cleared.", 0);
    }
    let mut bad = 0;
    let mut all: Vec<Entry> = vec![];
    for (name, path, m) in &files {
        // NAME.EXE-0123ABCD.pf
        let base = &name[..name.len() - 3];
        let exe = base.rsplit_once('-').filter(|x| x.1.len() == 8).map_or(base, |x| x.0).to_string();
        let mut e = Entry { exe, path: String::new(), times: vec![], runs: 0, opened: vec![], first: m.creation_time() };
        match read_prefetch(path) {
            Err(why) => {
                bad += 1;
                o.note(format!("{name}: {why}"));
            }
            Ok(p) => {
                let want = p.exe.to_lowercase();
                // The name inside the file is cut at 29 characters, so long names are matched by their start.
                let own = p.files.iter().find(|f| {
                    let l = leaf(f).to_lowercase();
                    l == want || (want.chars().count() >= 29 && l.starts_with(&want))
                });
                if let Some(f) = own {
                    e.path = c.prefetch_path(f);
                    e.exe = leaf(f).to_string();
                }
                e.times = p.times;
                e.runs = p.runs;
                e.opened = p.files;
            }
        }
        if e.times.is_empty() {
            e.times.push(m.last_write_time());
        }
        c.trace(&e.path);
        all.push(e);
    }
    if bad > 0 {
        o.skip(CHECK, format!("{bad} of {} entries could not be parsed; only their names were used.", files.len()));
    }
    all.sort_by(|a, b| b.times[0].cmp(&a.times[0]));

    // When the game was started, from its own entries (works after the game was closed too).
    let mc = c.game == sigs::Game::Minecraft;
    let is_game = |e: &Entry| if mc { e.exe.eq_ignore_ascii_case("javaw.exe") } else { has(&["CSGO.EXE", "CS2.EXE"], &e.exe.to_uppercase()) };
    let mut starts_: Vec<Ft> = all.iter().filter(|e| is_game(e)).flat_map(|e| e.times.clone()).collect();
    starts_.sort_unstable_by(|a, b| b.cmp(a));
    let recent: Vec<Ft> = starts_.iter().copied().filter(|t| *t >= c.since).collect();
    c.game_starts.lock().unwrap().extend(&recent);
    let mut focus = Ft::MAX;
    if let Some(first) = recent.last() {
        // Loaders are usually started shortly before the game, so the session window opens 30 minutes early.
        focus = first - 30 * MIN;
        o.add(Info, CHECK, format!("{} {} time(s) in the scan window", if mc { "Java, which runs the game, was started" } else { "The game was started" }, recent.len()),
            format!("At {}. Programs that ran from {} on are checked more strictly.", recent.iter().map(|t| fmt_clock(*t)).collect::<Vec<_>>().join(", "), fmt(focus)), recent[0]);
    } else if let Some(t) = starts_.first() {
        o.add(Info, CHECK, "The game was not started in the scan window", format!("Last start on record: {}.", fmt(*t)), *t);
    }

    // Signatures are the slow part, so they are worked out first, on several threads.
    let mut need: Vec<String> = all.iter().filter(|e| e.times[0] >= c.since && rooted(&e.path) && !c.system_area(&e.path) && !c.gone(&e.path)).map(|e| e.path.clone()).collect();
    for e in all.iter().filter(|e| is_game(e)) {
        need.extend(e.opened.iter().filter(|p| has(&[".dll", ".exe", ".sys", ".asi", ".ocx", ".scr", ".cpl"], &ext_of(p))).map(|p| c.prefetch_path(p)).filter(|p| rooted(p) && !c.in_windows(p) && !c.gone(p)));
    }
    c.sigs.warm(&need);

    let (mut rows, mut opened_rows, mut loaded, mut pending, mut tools) = (vec![], vec![], vec![], vec![], vec![]);
    let (mut quiet_gone, mut quiet_ran) = (vec![], vec![]);
    for e in &all {
        let last = e.times[0];
        let (in_window, in_focus, game) = (last >= c.since, last >= focus, is_game(e));
        let known = rooted(&e.path);
        let gone = known && c.gone(&e.path);
        let shown = if e.path.is_empty() { e.exe.clone() } else { e.path.clone() };
        let (mut sig_text, mut note) = (String::new(), String::new());
        // The folder rule knows the folders of CS only.
        let touched: Vec<&String> = if mc || game || game_folder(&e.path) { vec![] } else { e.opened.iter().filter(|p| game_folder(p)).collect() };
        // New on this PC, or kept in a place where downloads land; not a compiler's output or an installer.
        let usual = c.dev(&e.path) || c.ordinary(&e.path);
        let fresh = e.first >= c.since && c.loose(&e.path);
        if let Some(h) = test_name(&shown) {
            let (l, s) = c.resolve(&h, &e.path);
            o.add(l, CHECK, matches("Program that ran", &h), format!("{shown}{s} (ran {} time(s), first seen {}){}", e.runs, fmt(e.first), gone_text(gone)), last);
            note = format!("name match: {}", h.word);
        }
        // Windows' own tools can start code from any file; the file they opened gives it away.
        if in_window && c.in_windows(&e.path) && has(&["RUNDLL32.EXE", "REGSVR32.EXE", "MSBUILD.EXE", "INSTALLUTIL.EXE", "REGASM.EXE", "REGSVCS.EXE", "MSHTA.EXE"], &e.exe.to_uppercase()) {
            for p in e.opened.iter().map(|p| c.prefetch_path(p)) {
                let lib = has(&[".dll", ".cpl", ".ocx", ".hta", ".dat", ".tmp"], &ext_of(&p));
                if lib && rooted(&p) && c.loose(&p) && !c.ordinary(&p) && !c.dev(&p) && (c.gone(&p) || !c.sig(&p).known()) {
                    o.add(Medium, CHECK, "A Windows tool loaded a file from a user folder", format!("{} opened {p}{}. Starting a DLL this way leaves no record under its own name.", e.exe, gone_text(c.gone(&p))), last);
                }
            }
        }
        if in_window && crate::bypass::from_stream(&e.path) {
            o.add(High, CHECK, "A program was started out of a hidden data stream", &e.path[..], last);
        } else if in_window && known && crate::more::odd_ending(&e.path) {
            o.add(if usual { Info } else { Medium }, CHECK, "A program ran from a file that does not end in .exe", format!("{}{}. {ODD}", e.path, gone_text(gone)), last);
        }
        if in_window && !game {
            // One toolchain is one line: grouped by install folder, at most seven parts deep.
            let folder = parent(&e.path).split('\\').take(7).collect::<Vec<_>>().join("\\");
            if e.path.starts_with("(volume ") {
                o.add(Medium, CHECK, "Program ran from a drive that is no longer connected", &shown[..], last);
                note = "drive not connected".into();
            } else if from_archive(&shown) {
                o.add(if c.ordinary(&shown) { Info } else { Medium }, CHECK, "Program was run straight out of an archive", &shown[..], last);
                note = "run from an archive".into();
            } else if known && !c.system_area(&e.path) {
                if gone {
                    note = "file no longer exists".into();
                    if in_focus && (usual || !c.loose(&e.path)) {
                        quiet_gone.push(e.path.clone());
                    } else if in_focus && touched.is_empty() {
                        pending.push(Pending { title: "Program ran around the game session and its file no longer exists", folder, name: e.exe.clone(), detail: format!("{} (ran {} time(s))", e.path, e.runs), when: last });
                    }
                } else {
                    let s = c.sig(&e.path);
                    sig_text = s.status.into();
                    c.add_ran(&e.path, last, CHECK);
                    // The file that ran cannot be younger than its last start.
                    let made = fs::metadata(&e.path).map_or(0, |m| m.creation_time());
                    if made > last + 2 * MIN && !usual && c.loose(&e.path) {
                        pending.push(Pending { title: "The program that ran was replaced by another file afterwards", folder: folder.clone(), name: e.exe.clone(), detail: format!("{} (last start {}, this file is from {})", e.path, fmt(last), fmt(made)), when: made });
                    }
                    if !s.known() {
                        note = "unsigned".into();
                        if in_focus && (usual || !fresh) {
                            quiet_ran.push(e.path.clone());
                        } else if in_focus && touched.is_empty() {
                            pending.push(Pending { title: "New unsigned program ran around the game session", folder, name: e.exe.clone(), detail: format!("{} (signature: {}, ran {} time(s))", e.path, s.status, e.runs), when: last });
                        }
                    }
                }
            }
            let tool = e.exe.to_uppercase();
            if has(&["FSUTIL.EXE", "WEVTUTIL.EXE"], &tool) {
                o.add(Medium, CHECK, format!("{tool} ran in the scan window"), "This tool can delete the file change journal or clear event logs, and rarely runs by itself.", last);
            } else if has(&["NET.EXE", "NET1.EXE", "SC.EXE", "TASKKILL.EXE", "WMIC.EXE"], &tool) {
                tools.push(format!("{tool} at {}", fmt(last)));
            }
        }
        // Programs other than the game and Steam that opened files inside the game folder.
        if !touched.is_empty() {
            let mut trusted = false;
            let status = if gone {
                "file no longer exists".into()
            } else if known {
                let s = c.sig(&e.path);
                trusted = s.known();
                if trusted {
                    format!("Valid ({})", s.signer)
                } else {
                    c.add_ran(&e.path, last, "Prefetch (opened game files)");
                    s.status.into()
                }
            } else {
                "path not recorded".into()
            };
            let sample = touched.iter().take(3).map(|p| leaf(p)).collect::<Vec<_>>().join(", ");
            // Reading the console log, a map or a skin is what chat tools and mod managers do; a cheat needs the game's program files.
            let code = touched.iter().any(|p| has(&[".dll", ".exe"], &ext_of(p)));
            if !trusted {
                // An earlier run of this scanner reads the game files too. A copy that is still there is told by its contents, not by its name.
                let own = if known && !gone { own_copy(&e.path) } else { own_name(&e.exe.to_lowercase()) };
                let l = if code && !own && !c.dev(&e.path) { Medium } else { Info };
                let hint = if own { " It looks like an earlier run of ss-rice; if nobody ran it here before, look at this program." } else { "" };
                o.add(l, CHECK, "A program that is unsigned or gone opened files in the game folder", format!("{shown} ({status}) opened {} game file(s), for example {sample}. It ran {} time(s){}.{hint}", touched.len(), e.runs, if in_focus { ", the last one around the game session" } else { "" }), last);
            }
            opened_rows.push(row![fmt(last), shown, status, touched.len(), sample]);
        }
        // What the game itself loaded while starting: anything unsigned, or gone since, outside Windows.
        // Java unpacks unsigned libraries of the game and its mods, so only odd places count there.
        if game && mc {
            for p in e.opened.iter().map(|p| c.prefetch_path(p)).filter(|p| ext_of(p) == ".dll") {
                let low = leaf(&p).to_lowercase();
                let odd = rooted(&p) && c.loose(&p) && !c.ordinary(&p) && !["jansi", "jna", "sqlite", "lwjgl", "netty", "lib"].iter().any(|n| low.starts_with(n)) && (c.gone(&p) || !c.sig(&p).known());
                if odd || test_name(&p).is_some_and(|h| h.level == High) {
                    o.add(if test_name(&p).is_some_and(|h| h.level == High) { High } else { Medium }, CHECK, "Java loaded a DLL from a user folder while starting", format!("{p}{}", gone_text(c.gone(&p))), last);
                    loaded.push(row![e.exe, p, if c.gone(&p) { "file no longer exists" } else { "not signed" }]);
                }
            }
        } else if game {
            for p in &e.opened {
                if !has(&[".dll", ".exe", ".sys", ".asi", ".ocx", ".scr", ".cpl"], &ext_of(p)) {
                    continue;
                }
                let full = c.prefetch_path(p);
                if !rooted(&full) {
                    o.add(Medium, CHECK, "The game loaded a program file from a drive that is no longer connected", &full[..], last);
                    loaded.push(row![e.exe, full, "drive not connected"]);
                } else if c.in_windows(&full) {
                    continue;
                } else if c.gone(&full) {
                    o.add(Medium, CHECK, "The game loaded a program file at startup that no longer exists", format!("{full}. Loaded at one of the last starts of {}.", e.exe), last);
                    loaded.push(row![e.exe, full, "file no longer exists"]);
                } else {
                    let s = c.sig(&full);
                    let low = full.to_lowercase();
                    if !s.known() {
                        o.add(Medium, CHECK, "The game loaded an unsigned program file at startup", format!("{full} (signature: {}). Loaded at one of the last starts of {}.", s.status, e.exe), last);
                        loaded.push(row![e.exe, full, format!("signature: {}", s.status)]);
                    } else if !low.contains("\\steam\\") && !low.contains("\\steamapps\\") {
                        loaded.push(row![e.exe, full, format!("signed: {}", s.signer)]);
                    }
                }
            }
        }
        if in_window {
            let n = e.times.iter().filter(|t| **t >= c.since).count();
            rows.push(row![fmt(last), if n >= 8 { "8 or more".to_string() } else { n.to_string() }, e.runs, shown, sig_text, note, fmt(e.first)]);
        }
    }
    let n = grouped(o, CHECK, pending, 30, "");
    quiet(o, CHECK, "other unsigned program(s) ran around the game session", quiet_ran, "They were on this PC before, or belong to an installer or a software project. All are marked in the report section.");
    quiet(o, CHECK, "other program(s) ran around the game session and are gone now", quiet_gone, "Installers, updaters and compiler output come and go like this. All are marked in the report section.");
    if n > 30 {
        o.skip(CHECK, format!("{n} session findings qualified; only the first 30 are listed. The rest are marked in the report section."));
    }
    if !tools.is_empty() {
        tools.truncate(12);
        o.add(Info, CHECK, "Service and process control tools ran in the scan window", tools.join("; "), 0);
    }
    o.section(format!("Prefetch: programs run in the last {} h", c.hours), &["LastRun", "RunsInWindow", "TotalRuns", "Program", "Signature", "Note", "FirstSeen"], rows);
    o.section("Prefetch: programs that opened files in the game folder", &["LastRun", "Program", "Signature", "GameFiles", "Examples"], opened_rows);
    o.section("Prefetch: program files the game loaded from outside its own folder, or unsigned", &["Game", "File", "State"], loaded);
}

pub fn bam(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "BAM";
    let (mut rows, mut seen, mut plain) = (vec![], false, vec![]);
    // The account the player is signed in with. Its record is the one somebody would wipe.
    let player = if c.from_sid.is_empty() { my_sid() } else { c.from_sid.clone() };
    let (mut own, mut blocked) = (0, false);
    for root in ["SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings", "SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings"] {
        for key in [root.to_string(), format!("{root}\\{player}")] {
            let rules = crate::bypass::denied(&format!("MACHINE\\{key}"));
            if rules > 0 {
                blocked = true;
                o.add(Medium, CHECK, "Access to Windows' record of started programs is refused by an extra rule", format!("HKLM\\{key} has {rules} rule(s) that deny access. Windows sets none. Without access it cannot record which programs run."), 0);
            }
        }
        let Some(k) = Key::open(HKLM, root) else { continue };
        for sid in k.subkeys() {
            seen = true;
            if sid.eq_ignore_ascii_case(&player) {
                own += k.sub(&sid).map_or(0, |s| s.values().iter().filter(|v| v.1 == 3).count());
            }
            for (name, kind, data) in k.sub(&sid).map(|s| s.values()).unwrap_or_default() {
                let when = sane(u64_at(&data, 0));
                if kind != 3 || when == 0 {
                    continue;
                }
                let p = c.device_path(&name);
                c.trace(&p);
                let gone = c.gone(&p);
                let recent = when >= c.since;
                if recent && crate::bypass::from_stream(&p) {
                    o.add(High, CHECK, "A program was started out of a hidden data stream", &p[..], when);
                } else if recent && p.contains('\\') && crate::more::odd_ending(&p) {
                    o.add(if c.dev(&p) || c.ordinary(&p) { Info } else { Medium }, CHECK, "A program ran from a file that does not end in .exe", format!("{p}{}. {ODD}", gone_text(gone)), when);
                }
                if let Some(h) = test_name(&p) {
                    let (l, s) = c.resolve(&h, &p);
                    o.add(l, CHECK, matches("Program that ran", &h), format!("{p}{s}{}", gone_text(gone)), when);
                } else if recent && c.drive_gone(&p) {
                    o.add(Medium, CHECK, "Program ran from a drive that is no longer connected", &p[..], when);
                } else if recent && from_archive(&p) {
                    o.add(if c.ordinary(&p) { Info } else { Medium }, CHECK, "Program was run straight out of an archive", &p[..], when);
                } else if recent && gone && (c.dev(&p) || c.ordinary(&p) || !c.loose(&p)) {
                    plain.push(p.clone());
                } else if recent && gone {
                    o.add(Medium, CHECK, "Program ran recently and its file no longer exists", &p[..], when);
                }
                if recent {
                    rows.push(row![fmt(when), p, if rooted(&p) { yes(!gone) } else { "" }]);
                }
            }
        }
    }
    if !seen {
        o.skip(CHECK, "No BAM data found (key missing or not readable).");
    }
    // Every program somebody uses lands here, so half an hour after a start the record of the player cannot be empty.
    if seen && !blocked && own < 3 && c.boot > 0 && c.boot + 30 * MIN < c.now {
        o.add(Medium, CHECK, "Windows' record of started programs is empty for this account", format!("{own} program(s) on record although the PC has been on since {}. The record was deleted, or the account was used for the first time just now.", fmt(c.boot)), 0);
    }
    o.note(format!("{own} programs on record for the player's account"));
    quiet(o, CHECK, "other program(s) ran recently and are gone now", plain, "Installers, updaters and compiler output come and go like this.");
    newest_first(&mut rows);
    o.section(format!("BAM: programs run in the last {} h", c.hours), &["LastRun", "Program", "FileExists"], rows);
}

fn rot13(s: &str) -> String {
    s.chars().map(|c| match c {
        'A'..='Z' => ((c as u8 - b'A' + 13) % 26 + b'A') as char,
        'a'..='z' => ((c as u8 - b'a' + 13) % 26 + b'a') as char,
        _ => c,
    }).collect()
}
/// UserAssist writes well-known folders as an ID; this turns the ID back into the real path.
pub fn known_path(p: &str) -> String {
    let Some((id, rest)) = p.strip_prefix('{').and_then(|x| x.split_once('}')) else { return p.into() };
    let Ok(n) = u128::from_str_radix(&id.replace('-', ""), 16) else { return p.into() };
    let base = known_folder(n);
    if base.is_empty() {
        p.into()
    } else {
        base + rest
    }
}
pub fn user_assist(c: &Ctx, o: &mut Out) {
    let Some(root) = Key::open(HKCU, &format!("{EXPLORER}\\UserAssist")) else { return o.skip("UserAssist", "The UserAssist key could not be opened.") };
    let mut rows = vec![];
    for g in root.subkeys() {
        for (name, _, d) in root.sub(&format!("{g}\\Count")).map(|k| k.values()).unwrap_or_default() {
            if d.len() < 68 {
                continue;
            }
            let p = known_path(&rot13(&name));
            let (runs, when) = (i32_at(&d, 4), sane(u64_at(&d, 60)));
            c.trace(&p);
            if let Some(h) = test_name(&p) {
                let note = if runs > 0 { format!(" (started {runs} time(s) by this record)") } else if when == 0 { " (this record holds no date or count)".into() } else { String::new() };
                let (l, s) = c.resolve(&h, &p);
                o.add(l, "UserAssist", matches("Program started from Explorer", &h), format!("{p}{s}{note}"), when);
            }
            if when >= c.since {
                rows.push(row![fmt(when), runs, p]);
            }
        }
    }
    newest_first(&mut rows);
    o.section(format!("UserAssist: programs started in the last {} h", c.hours), &["LastRun", "Runs", "Program"], rows);
}

pub fn name_caches(c: &Ctx, o: &mut Out) {
    let mut paths = HashSet::new();
    for (n, _, _) in Key::open(HKCU, "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache").map(|k| k.values()).unwrap_or_default() {
        if let Some(p) = n.strip_suffix(".FriendlyAppName").or_else(|| n.strip_suffix(".ApplicationCompany")) {
            paths.insert(p.to_string());
        }
    }
    for (n, _, _) in Key::open(HKCU, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store").map(|k| k.values()).unwrap_or_default() {
        paths.insert(n);
    }
    let mut rows = vec![];
    let mut paths: Vec<String> = paths.into_iter().collect();
    paths.sort();
    for p in paths {
        c.trace(&p);
        let Some(h) = test_name(&p) else { continue };
        let gone = c.gone(&p);
        let (l, s) = c.resolve(&h, &p);
        o.add(l, "Program name caches", matches("Program seen by Windows", &h), format!("{p}{s}{}", gone_text(gone)), 0);
        rows.push(row![l.name(), p, yes(!gone), h.word, s.trim()]);
    }
    o.section("Program name caches: matches", &["Level", "Program", "FileExists", "Match", "Signature"], rows);
}

pub fn pca(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "PCA launch records";
    for (root, name) in [(HKLM, "HKLM"), (HKCU, "HKCU")] {
        if reg_num(root, "SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat", "DisablePCA") == Some(1) {
            o.add(Medium, CHECK, "The Program Compatibility Assistant is switched off by policy (DisablePCA)", format!("Set in {name}\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat. Windows then stops recording programs started from Explorer."), 0);
        }
    }
    let dir = format!("{}\\appcompat\\pca", c.windir);
    let dic = format!("{dir}\\PcaAppLaunchDic.txt");
    let Ok(bytes) = fs::read(&dic) else {
        return o.skip(CHECK, "This Windows version keeps no PCA launch file (Windows 11 22H2 and later do).");
    };
    if fs::metadata(&dic).is_ok_and(|m| m.permissions().readonly()) {
        o.add(Medium, CHECK, "The PCA launch file is set to read-only", format!("{dic}. Windows cannot add new entries to it in this state."), 0);
    }
    let (mut rows, mut pending, mut total, mut newest) = (vec![], vec![], 0, 0);
    for line in text_of(&bytes).lines() {
        let Some((p, t)) = line.rsplit_once('|') else { continue };
        let when = parse_utc(t);
        if when == 0 {
            continue;
        }
        total += 1;
        newest = newest.max(when);
        c.trace(p);
        let (recent, gone) = (when >= c.since, c.gone(p));
        let (mut note, mut sig_text) = (String::new(), "");
        let hit = test_name(p);
        if let Some(h) = &hit {
            let (l, s) = c.resolve(h, p);
            o.add(l, CHECK, matches("Program started from Explorer", h), format!("{p}{s}{}", gone_text(gone)), when);
            note = format!("name match: {}", h.word);
        }
        if recent {
            if c.drive_gone(p) {
                o.add(Medium, CHECK, "Program was started from a drive that is no longer connected", p, when);
                note = "drive not connected".into();
            } else if from_archive(p) {
                o.add(if c.ordinary(p) { Info } else { Medium }, CHECK, "Program was started straight out of an archive", p, when);
                note = "run from an archive".into();
            } else if !c.system_area(p) {
                if gone && (c.dev(p) || c.ordinary(p) || !c.loose(p)) {
                    note = "file no longer exists".into();
                } else if gone {
                    note = "file no longer exists".into();
                    pending.push(Pending { title: "Program started in the scan window no longer exists", folder: parent(p).into(), name: leaf(p).into(), detail: p.into(), when });
                } else {
                    let s = c.sig(p);
                    sig_text = s.status;
                    c.add_ran(p, when, "PCA launch file");
                    if !s.ok() {
                        note = "unsigned".into();
                    }
                }
            }
        }
        if recent || hit.is_some() {
            rows.push(row![fmt(when), p, sig_text, note]);
        }
    }
    let n = grouped(o, CHECK, pending, 15, "");
    if n > 15 {
        o.skip(CHECK, format!("{n} deleted programs qualified; only the first 15 are listed. The rest are in the report section."));
    }
    if total == 0 {
        o.add(Medium, CHECK, "The PCA launch file is empty", format!("{dic} normally lists every program started from Explorer."), 0);
    } else {
        o.add(Info, CHECK, format!("Windows has {total} program launches on record here"), format!("Newest entry: {}. This list survives the deletion of the program itself.", fmt(newest)), newest);
    }
    newest_first(&mut rows);
    o.section(format!("PCA: programs started from Explorer in the last {} h, plus name matches", c.hours), &["Started", "Program", "Signature", "Note"], rows);

    // The second PCA file: programs Windows had something to note about (crashes, compatibility fixes).
    struct Noted {
        hit: Hit,
        about: String,
        count: usize,
        last: Ft,
        event: String,
    }
    let mut rows = vec![];
    let mut hits: BTreeMap<String, Noted> = BTreeMap::new();
    for f in ["PcaGeneralDb0.txt", "PcaGeneralDb1.txt"] {
        let text = fs::read(format!("{dir}\\{f}")).map(|b| b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).filter(|c| *c != 0).collect::<Vec<_>>()).unwrap_or_default();
        // Zero characters stand in the middle of this file, so it is read as a whole.
        let text = String::from_utf16_lossy(&text);
        for line in text.lines() {
            let p: Vec<&str> = line.split('|').collect();
            let when = parse_utc(p[0]);
            if p.len() < 8 || when == 0 {
                continue;
            }
            let plain = |s: &str| s.chars().filter(|c| (' '..='~').contains(c)).collect::<String>().trim().to_string();
            let (prog, product, company) = (expand(p[2]), plain(p[3]), plain(p[4]));
            let hit = test_name(&prog).or_else(|| test_name(&product));
            if hit.is_some() || when >= c.since {
                rows.push(row![fmt(when), prog, product, company, p[7]]);
            }
            if let Some(hit) = hit {
                let about = if product.is_empty() && company.is_empty() { " (no product or company name in the file)".into() } else { format!(" (product: {product}, company: {company})") };
                let e = hits.entry(prog).or_insert(Noted { hit, about, count: 0, last: 0, event: String::new() });
                e.count += 1;
                if when >= e.last {
                    e.last = when;
                    e.event = p[7].into();
                }
            }
        }
    }
    for (prog, n) in hits {
        let (l, s) = c.resolve(&n.hit, &prog);
        o.add(l, CHECK, matches("Program noted by the compatibility assistant", &n.hit), format!("{prog}{s}{}{}. {} note(s), the last one: {}", n.about, gone_text(c.gone(&prog)), n.count, n.event), n.last);
    }
    newest_first(&mut rows);
    o.section(format!("PCA: programs Windows noted in the last {} h, plus name matches", c.hours), &["When", "Program", "Product", "Company", "Event"], rows);
}

pub fn shimcache(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Shimcache";
    let data = Key::open(HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache").and_then(|k| k.raw("AppCompatCache")).map(|x| x.1).unwrap_or_default();
    if data.len() < 64 {
        return o.skip(CHECK, "The compatibility cache is empty or could not be read.");
    }
    let mut at = u32_at(&data, 0) as usize;
    let tag = |at: usize| data.get(at..at + 4) == Some(b"10ts");
    if !tag(at) {
        return o.skip(CHECK, "The compatibility cache is in a format this tool does not read (older than Windows 10).");
    }
    let (mut rows, mut total, mut gone_n, mut gone_user, mut offline) = (vec![], 0, 0, 0, 0);
    while tag(at) && at + 14 <= data.len() {
        let (size, len) = (u32_at(&data, at + 8) as usize, u16_at(&data, at + 12) as usize);
        if size == 0 || at + 12 + size > data.len() || len + 2 > size {
            break;
        }
        let p = utf16_bytes(&data[at + 14..at + 14 + len]);
        let changed = if len + 10 <= size { sane(u64_at(&data, at + 14 + len)) } else { 0 };
        at += 12 + size;
        if !rooted(&p) {
            continue;
        }
        total += 1;
        c.trace(&p);
        let mut state = "";
        if c.drive_gone(&p) {
            state = "drive not connected";
            offline += 1;
        } else if c.gone(&p) {
            state = "file no longer exists";
            gone_n += 1;
            gone_user += (c.user_area(&p) || from_archive(&p)) as usize;
        }
        let hit = test_name(&p);
        if let Some(h) = &hit {
            let (l, s) = c.resolve(h, &p);
            let st = if state.is_empty() { String::new() } else { format!(" ({state})") };
            o.add(l, CHECK, matches("Program in the compatibility cache", h), format!("{p}{s}{st}"), changed);
        }
        let program = has(&[".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".msi"], &ext_of(&p));
        if (hit.is_some() || (!state.is_empty() && program && !c.system_area(&p))) && rows.len() < 250 {
            rows.push(row![total, p, fmt(changed), state, hit.map_or(String::new(), |h| h.word)]);
        }
    }
    if total < 20 {
        o.add(Medium, CHECK, format!("The compatibility cache holds only {total} programs"), "It normally holds several hundred. A nearly empty cache was cleared.", 0);
    } else {
        o.add(Info, CHECK, format!("{gone_n} of {total} programs in the compatibility cache no longer exist"), format!("{gone_user} of them were in Desktop, Downloads, Documents, a drive root or an archive; {offline} were on a drive that is not connected now. The cache is saved at shutdown, so it covers the time up to the last boot, and position 1 is the most recent entry."), 0);
    }
    o.section("Shimcache: programs that are gone or on a missing drive, plus name matches", &["Position", "Program", "FileLastChanged", "State", "Match"], rows);
}

pub fn process_memory(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Process memory";
    let mut targets: Vec<(String, u32)> = c.procs.iter().filter(|p| p.name.eq_ignore_ascii_case("explorer.exe")).map(|p| ("explorer.exe".into(), p.pid)).collect();
    if c.admin {
        // Appinfo starts what is run as administrator.
        for n in ["DPS", "PcaSvc", "DiagTrack", "Appinfo"] {
            if let Some(s) = c.services.iter().find(|s| s.name.eq_ignore_ascii_case(n) && s.pid > 0) {
                targets.push((format!("the {n} service"), s.pid));
            }
        }
    } else {
        o.skip(CHECK, "The DPS, PcaSvc, DiagTrack and Appinfo services need administrator rights; only explorer.exe was read.");
    }
    let reports: Vec<_> = std::thread::scope(|s| {
        let hs: Vec<_> = targets.iter().map(|(l, pid)| (l, s.spawn(|| program_paths(*pid, Duration::from_secs(45))))).collect();
        hs.into_iter().map(|(l, h)| (l, h.join().unwrap_or(Err("reading failed".into())))).collect()
    });
    let (mut rows, mut seen, mut flagged, mut gone_n) = (vec![], HashSet::new(), 0, 0);
    let mut builds: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut elevated = vec![];
    for (label, rep) in reports {
        let rep = match rep {
            Ok(r) => r,
            Err(e) => {
                o.skip(CHECK, format!("{label}: {e}"));
                continue;
            }
        };
        if rep.timed_out {
            o.skip(CHECK, format!("{label}: stopped after 45 seconds; results are partial."));
        }
        for t in &rep.edited {
            o.add(Medium, CHECK, "The memory of a running program was opened in a memory editor", format!("{t}, a window title still held by {label}. The number in brackets is the program's process id, the rest the place in its memory. Traces are wiped by hand this way."), 0);
            rows.push(row![label, t, "memory editor window"]);
        }
        for t in rep.wmi.iter().filter(|t| seen.insert(t.to_lowercase())) {
            o.add(Medium, CHECK, "A program was started through WMI", format!("{t}, still held by {label}. Started like this, a program is missing from Explorer's own records."), 0);
            rows.push(row![label, t, "started through WMI"]);
        }
        let mut paths: Vec<String> = rep.paths.iter().map(|p| c.device_path(p)).collect();
        paths.sort();
        if label.contains("Appinfo") {
            elevated.extend(paths.iter().filter(|p| p.to_lowercase().ends_with(".exe") && !c.system_area(p)).cloned());
        }
        for p in paths {
            if !seen.insert(p.to_lowercase()) {
                continue;
            }
            let mut note = String::new();
            let mut flag = |o: &mut Out, what: &str| {
                if flagged < 40 {
                    o.add(if c.ordinary(&p) || c.dev(&p) { Info } else { Medium }, CHECK, format!("{what} was seen by {label}"), &p[..], 0);
                }
                flagged += 1;
            };
            if let Some(h) = test_name(&p) {
                let (l, s) = c.resolve(&h, &p);
                o.add(l, CHECK, matches(&format!("Program path held by {label}"), &h), format!("{p}{s}{}", gone_text(c.gone(&p))), 0);
                note = format!("name match: {}", h.word);
            } else if c.drive_gone(&p) {
                flag(o, "Program on a drive that is no longer connected");
                note = "drive not connected".into();
            } else if from_archive(&p) {
                flag(o, "Program run straight out of an archive");
                note = "run from an archive".into();
            } else if invisible(&p) {
                flag(o, "Program path with invisible characters");
                note = "invisible characters".into();
            } else if c.user_area(&p) && c.gone(&p) {
                // No time is attached to these, and old installers look the same, so they are only counted.
                gone_n += 1;
                note = "file no longer exists".into();
            }
            if !note.is_empty() && rows.len() < 600 {
                rows.push(row![label, p, note]);
            }
        }
        for (name, stamp) in rep.dps {
            let v = builds.entry(name).or_default();
            if !v.contains(&stamp) {
                v.push(stamp);
            }
        }
    }
    if flagged > 40 {
        o.skip(CHECK, format!("{flagged} paths qualified; only the first 40 are listed as findings. The rest are in the report section."));
    }
    if gone_n > 0 {
        o.add(Info, CHECK, format!("{gone_n} program(s) seen since sign-in no longer exist"), "Listed in the report section \"Process memory: program paths worth a look\". Old installers look the same; compare the names with the deleted-file times from the USN journal.", 0);
    }
    let (mut build_rows, mut doubles, mut odd) = (vec![], vec![], vec![]);
    for (name, mut stamps) in builds {
        stamps.sort();
        let hit = test_name(&name);
        if crate::more::odd_ending(&name) {
            odd.push(name.clone());
            build_rows.push(row![name, stamps.join(", "), "does not end in .exe"]);
            if hit.is_none() {
                continue;
            }
        }
        if let Some(h) = &hit {
            o.add(c.resolve(h, &name).0, CHECK, matches("Program recorded by the DPS service", h), &name[..], 0);
        }
        let mut note = "";
        if stamps.len() >= 2 {
            // Windows ships cmd, powershell and others in a 64-bit and a 32-bit copy.
            let twin = ["", "WindowsPowerShell\\v1.0\\", "wbem\\"].iter().any(|s| {
                Path::new(&format!("{}\\System32\\{s}{name}", c.windir)).is_file() && Path::new(&format!("{}\\SysWOW64\\{s}{name}", c.windir)).is_file()
            });
            if twin {
                note = "Windows has a 64-bit and a 32-bit copy";
            } else {
                doubles.push((name.clone(), stamps.join(", ")));
            }
        }
        if hit.is_some() || stamps.len() >= 2 {
            build_rows.push(row![name, stamps.join(", "), note]);
        }
    }
    for n in odd.iter().take(10) {
        o.add(Medium, CHECK, "A program ran from a file that does not end in .exe", format!("{n}, recorded by the DPS service since the last boot. {ODD}"), 0);
    }
    const SWAP: &str = "A cheat swapped for a clean file of the same name looks like this; so do updates, a compiler rebuilding its output, or two installed copies.";
    if doubles.len() > 6 {
        let sample = doubles.iter().take(6).map(|d| d.0.as_str()).collect::<Vec<_>>().join(", ");
        o.add(Info, CHECK, format!("{} program names ran in two different builds since boot", doubles.len()), format!("{sample} and {} more, all in the report section. {SWAP}", doubles.len() - 6), 0);
    } else {
        for (n, s) in doubles {
            o.add(Info, CHECK, "Two different builds of the same program name ran since boot", format!("{n}: build times {s}. {SWAP}"), 0);
        }
    }
    o.section("Process memory: program paths worth a look", &["SeenBy", "Path", "Note"], rows);
    elevated.sort_by_key(|p| p.to_lowercase());
    elevated.dedup_by_key(|p| p.to_lowercase());
    o.section("Process memory: programs that asked for administrator rights since boot", &["Program", "FileExists"], elevated.into_iter().take(200).map(|p| row![p, yes(!c.gone(&p))]).collect());
    o.section("Process memory: DPS program records (name matches and double builds)", &["Program", "BuildTimes", "Note"], build_rows);
}

pub fn registry_traces(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Registry traces";
    let mut names: Rows = vec![];
    for (root, hive) in [(HKCU, "HKCU"), (HKLM, "HKLM")] {
        for (_, kind, d) in Key::open(root, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\DisallowRun").map(|k| k.values()).unwrap_or_default() {
            let blocked = reg_text(kind, &d);
            o.add(Medium, CHECK, "A program is blocked from starting by policy (DisallowRun)", format!("{blocked}, set in {hive}. Screenshare tools get blocked this way."), 0);
            names.push(row!["DisallowRun", blocked]);
        }
    }
    for (root, hive, p) in [(HKLM, "HKLM", "SOFTWARE\\Microsoft\\Command Processor"), (HKLM, "HKLM", "SOFTWARE\\WOW6432Node\\Microsoft\\Command Processor"), (HKCU, "HKCU", "Software\\Microsoft\\Command Processor")] {
        let auto = reg_str(root, p, "AutoRun");
        if !auto.is_empty() {
            o.add(Medium, CHECK, "A command runs automatically every time cmd.exe starts (AutoRun)", format!("{hive}\\{p}: {auto}"), 0);
            names.push(row!["cmd AutoRun", auto]);
        }
    }
    if reg_num(HKCU, &format!("{EXPLORER}\\UserAssist\\Settings"), "NoLog") == Some(1) {
        o.add(Medium, CHECK, "UserAssist logging is switched off (NoLog)", "Windows stops recording programs started from Explorer.", 0);
    }
    if reg_num(HKCU, &format!("{EXPLORER}\\Advanced"), "Start_TrackProgs") == Some(0) {
        o.add(Info, CHECK, "App-launch tracking is switched off (Start_TrackProgs)", "UserAssist records nothing while this is off. It is also an ordinary privacy setting.", 0);
    }
    // Program names Windows remembers in a few less obvious places.
    let mut found: Vec<(&str, String)> = vec![];
    if let Some(k) = Key::open(HKCU, "Software\\Microsoft\\DirectInput") {
        for s in k.subkeys() {
            let n = k.sub(&s).and_then(|x| x.text("Name")).filter(|n| !n.is_empty()).unwrap_or(s);
            found.push(("DirectInput (programs that read input devices)", n));
        }
    }
    for p in ["SOFTWARE\\Microsoft\\Tracing", "SOFTWARE\\WOW6432Node\\Microsoft\\Tracing"] {
        for s in Key::open(HKLM, p).map(|k| k.subkeys()).unwrap_or_default() {
            if let Some(n) = s.strip_suffix("_RASAPI32") {
                found.push(("Tracing (programs that opened network connections)", n.into()));
            }
        }
    }
    for (n, kind, d) in Key::open(HKCU, &format!("{EXPLORER}\\FileExts\\.dll\\OpenWithList")).map(|k| k.values()).unwrap_or_default() {
        if n != "MRUList" {
            found.push(("Programs used to open .dll files", reg_text(kind, &d)));
        }
    }
    for e in [".exe", ".dll", ".sys", ".zip", ".rar", ".7z"] {
        for (n, _, d) in Key::open(HKCU, &format!("{EXPLORER}\\RecentDocs\\{e}")).map(|k| k.values()).unwrap_or_default() {
            if n != "MRUListEx" {
                found.push(("RecentDocs (recently opened files)", utf16_bytes(&d)));
            }
        }
    }
    let mut seen = HashSet::new();
    for (src, n) in found {
        if n.is_empty() || !seen.insert(format!("{src}|{n}").to_lowercase()) {
            continue;
        }
        if let Some(h) = test_name(&n) {
            o.add(c.resolve(&h, &n).0, CHECK, matches("Program name kept by Windows", &h), format!("{n} - {src}"), 0);
        }
        if names.len() < 500 {
            names.push(row![src, n]);
        }
    }
    // The free CS2 cheat Catalyst keeps its settings here. The word is common, so this alone is no proof.
    if c.game == sigs::Game::Cs && Key::open(HKCU, "Software\\catalyst\\configs").is_some() {
        o.add(Info, CHECK, "Settings like those of the cheat Catalyst (CS2)", "HKCU\\Software\\catalyst\\configs. Another program may use that name.", 0);
        names.push(row!["Settings", "HKCU\\Software\\catalyst\\configs"]);
    }
    o.section("Registry traces: program names", &["Source", "Name"], names);
}

/// Commands that wipe traces.
pub fn wipes(line: &str) -> bool {
    let l = line.to_lowercase();
    let any = |v: &[&str]| v.iter().any(|x| l.contains(x));
    let svc = any(&["sysmain", "dps", "pcasvc", "eventlog", "diagtrack", "bam"]);
    let words: Vec<&str> = l.split_whitespace().collect();
    let pair = |a: &[&str], b: &str| words.windows(2).any(|p| a.contains(&p[0].trim_end_matches(".exe")) && p[1] == b);
    pair(&["usn"], "deletejournal")
        || pair(&["wevtutil"], "cl")
        || pair(&["wevtutil"], "clear-log")
        || any(&["clear-eventlog"])
        || (l.contains("prefetch") && words.iter().any(|w| has(&["remove-item", "del", "erase", "rd", "rmdir", "rm"], w)))
        || (svc && (pair(&["sc", "net"], "stop") || l.contains("stop-service")))
        || pair(&["vssadmin"], "delete")
        || pair(&["cipher"], "/w")
        || l.contains("cipher /w")
}
/// Commands that start a program in a roundabout way, so that Explorer does not note it.
pub fn roundabout(line: &str) -> bool {
    let l = line.to_lowercase();
    wmi_start(line).is_some() || (l.contains("win32_process") && l.contains("create") && l.len() < 600)
}
pub fn other_traces(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Other execution traces";
    let mut rows = vec![];
    let mut each = |o: &mut Out, src: &str, title: &str, name: &str, when: Ft, strict: bool| {
        let hit = test_name(name);
        let e = ext_of(name);
        if let Some(h) = &hit {
            if !strict || h.level == High || e.is_empty() || has(sigs::exts(), &e) {
                o.add(c.resolve(h, name).0, CHECK, matches(title, h), name, when);
            }
        }
        if (!strict && hit.is_some()) || (when >= c.since && (!strict || has(sigs::exts(), &e))) {
            rows.push(row![fmt(when), src, name]);
        }
    };
    // .NET programs leave one usage log per program name.
    for d in ["CLR_v4.0", "CLR_v4.0_32"] {
        for (n, _, m) in files_with(format!("{}\\Microsoft\\{d}\\UsageLogs", c.localdata), ".log") {
            each(o, ".NET usage log", "A .NET program that ran", &n[..n.len() - 4], m.last_write_time(), false);
        }
    }
    for (n, _, m) in files_with(format!("{}\\CrashDumps", c.localdata), ".dmp") {
        let base = &n[..n.len() - 4];
        let base = base.rsplit_once('.').filter(|x| x.1.bytes().all(|b| b.is_ascii_digit())).map_or(base, |x| x.0);
        each(o, "Crash dump", "A program that crashed", base, m.last_write_time(), false);
    }
    for (n, _, m) in files_with(format!("{}\\Microsoft\\Windows\\Recent", c.roaming), ".lnk") {
        each(o, "Recent items", "A recently opened item", &n[..n.len() - 4], m.last_write_time(), true);
    }
    // Trace-wiping commands typed into PowerShell (only matching lines are read out).
    let history = read_text(format!("{}\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt", c.roaming));
    for line in history.lines().filter(|l| wipes(l)).take(15) {
        o.add(Medium, CHECK, "A trace-wiping command is in the PowerShell history", cut(line.trim(), 200), 0);
    }
    for line in history.lines().filter(|l| roundabout(l)).take(10) {
        o.add(Medium, CHECK, "A command in the PowerShell history starts a program through WMI", cut(line.trim(), 200), 0);
    }
    newest_first(&mut rows);
    o.section(format!("Other execution traces in the last {} h, plus name matches", c.hours), &["When", "Source", "Name"], rows);
}

pub fn contents(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Program contents";
    let mut list: Vec<(String, Ft, &str)> = c.ran.lock().unwrap().values().map(|r| (r.path.clone(), r.when, r.source)).collect();
    // Compiler output last, so it cannot push the rest out of the list.
    list.sort_by_cached_key(|x| (c.dev(&x.0), std::cmp::Reverse(x.1)));
    if list.is_empty() {
        o.skip(CHECK, "No program outside Windows and Program Files is on record as run in the scan window, so there was nothing to read.");
    }
    let own = std::env::current_exe().ok().and_then(|p| fs::read(p).ok()).unwrap_or_default();
    let reader = Reader::new();
    let end = Instant::now() + Duration::from_secs(40);
    let (mut rows, mut scanned, mut big) = (vec![], 0, 0);
    let all = list.len();
    for (path, when, source) in list {
        if Instant::now() > end || scanned >= 100 {
            o.skip(CHECK, format!("Stopped after {scanned} of {all} programs to keep the scan short; the most recently run ones were read first."));
            break;
        }
        let Ok(m) = fs::metadata(&path) else { continue };
        if c.system_area(&path) || !m.is_file() || c.sig(&path).ok() {
            continue;
        }
        if m.len() > 60 << 20 {
            big += 1;
            continue;
        }
        let Ok(mut b) = fs::read(&path) else { continue };
        // Another copy of this scanner carries the same word lists.
        if b == own {
            continue;
        }
        scanned += 1;
        let (built, packer) = pe_file(&b);
        let names = file_labels(&b);
        b.make_ascii_lowercase();
        if scanner_copy(&b) {
            o.add(Info, CHECK, "Another version of this scanner is on this PC", format!("{path}. It holds ss-rice's own word lists, so its text was not judged. If nobody ran ss-rice here before, look at this file."), when);
            continue;
        }
        // What the maker called it, whatever the file is called now: version details and the path of the project.
        let label = names.iter().find_map(|(what, text)| {
            let parts: Vec<&str> = if *what == "project path" { text.split(['\\', '/']).collect() } else { vec![text] };
            parts.into_iter().filter_map(test_name).filter(|h| h.level == High || (h.level == Medium && !h.soft)).min_by_key(|h| h.level).map(|h| (h, what, text))
        });
        if let Some((h, what, text)) = &label {
            if !test_name(&path).is_some_and(|x| x.level == High) {
                o.add(h.level, CHECK, matches("The maker's own name inside a program that ran", h), format!("{path}: {what} \"{text}\". The file name was changed or says nothing about it."), when);
            }
        }
        let t = reader.read(&b);
        c.read.lock().unwrap().insert(path.to_lowercase());
        let (off, inter, feat, targ, mem) = (&t.off, &t.inter, &t.feat, &t.targ, &t.mem);
        let (level, why) = if let Some(why) = t.offsets().filter(|_| !t.lists_cheats()) {
            (Some(High), why)
        } else if inter.len() >= 3 && !feat.is_empty() {
            (Some(High), format!("asks the game engine for its internal interfaces ({}) and names cheat features ({})", first(inter, 4), first(feat, 5)))
        } else if let Some(why) = t.injects() {
            (Some(High), why)
        } else if let Some(why) = t.reads_game() {
            (Some(High), why)
        } else if t.lists_cheats() && feat.len() >= 3 {
            (Some(Medium), format!("names cheat features ({}) and many cheats ({}); a scanner like this one does that too", first(feat, 6), first(&t.names, 6)))
        } else if !targ.is_empty() && feat.len() >= 3 {
            (Some(High), format!("names the game ({}) and cheat features ({})", first(targ, 9), first(feat, 6)))
        } else if feat.len() >= 3 {
            (Some(Medium), format!("names cheat features ({})", first(feat, 6)))
        } else if inter.len() >= 2 {
            (Some(Medium), format!("asks the game engine for its internal interfaces ({})", first(inter, 4)))
        } else if !targ.is_empty() && !mem.is_empty() {
            (Some(Medium), format!("names the game ({}) and can read or write another program's memory ({})", first(targ, 9), first(mem, 9)))
        } else if !off.is_empty() || !feat.is_empty() {
            (None, format!("single word only: {}", first(&[off.clone(), feat.clone()].concat(), 9)))
        } else {
            (None, String::new())
        };
        let made = if built > 0 { format!(", built {}", fmt(built)) } else { String::new() };
        if let Some(l) = level {
            o.add(l, CHECK, "An unsigned program that ran holds cheat-related text", format!("{path} {why}{made}. Seen in: {source}."), when);
        }
        if !packer.is_empty() && packer != "UPX" {
            o.add(Medium, CHECK, format!("An unsigned program that ran is protected with {packer}"), format!("{path}{made}. The protector hides what the program contains; paid cheat loaders are shipped this way, ordinary unsigned tools rarely are."), when);
        }
        rows.push(row![fmt(when), path, m.len() / 1024, fmt(built), packer, level.map_or(why.clone(), |l| format!("{}: {why}", l.name()))]);
    }
    if big > 0 {
        o.skip(CHECK, format!("{big} program(s) larger than 60 MB were not read."));
    }
    o.section("Program contents: unsigned programs that ran in the scan window", &["LastRun", "Program", "SizeKB", "Built", "Protector", "Result"], rows);
}

// ================================================================ files
pub fn recycle_bin(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Recycle Bin";
    let sid = my_sid();
    let (mut rows, mut plain) = (vec![], vec![]);
    for d in c.fixed_drives() {
        for (name, path, m) in list(format!("{}\\$Recycle.Bin", d.letter)) {
            if !m.is_dir() {
                continue;
            }
            let items: Vec<_> = list(&path).into_iter().filter(|x| x.2.is_file() && x.0.starts_with("$I")).collect();
            if name == sid {
                // Kept for the "last emptied" check, which runs after the change journal was read.
                c.bins.lock().unwrap().state.push(Bin { drive: d.letter.clone(), folder: path.to_string_lossy().into_owned(), items: items.len(), changed: m.last_write_time() });
            }
            for (_, p, _) in items {
                let Ok(b) = fs::read(p) else { continue };
                if b.len() < 28 {
                    continue;
                }
                let orig = utf16_bytes(&b[if u64_at(&b, 0) >= 2 { 28 } else { 24 }..]);
                let (size, when) = (u64_at(&b, 8), sane(u64_at(&b, 16)));
                if orig.is_empty() {
                    continue;
                }
                let hit = test_name(&orig);
                let recent = when >= c.since;
                if let Some(h) = &hit {
                    o.add(c.resolve(h, &orig).0, CHECK, matches("Deleted item", h), &orig[..], when);
                } else if recent && sigs::is_program(&orig) && c.was_run(&orig) && !c.dev(&orig) && !c.ordinary(&orig) {
                    o.add(Medium, CHECK, "A program that had been started was deleted in the scan window", &orig[..], when);
                } else if recent && has(sigs::exts(), &ext_of(&orig)) {
                    plain.push(orig.clone());
                }
                if recent || hit.is_some() {
                    rows.push(row![fmt(when), orig, size]);
                }
            }
        }
    }
    quiet(o, CHECK, "program(s) or archive(s) were put into the bin in the scan window", plain, "None of them is on record as started.");
    newest_first(&mut rows);
    o.section(format!("Recycle Bin: items deleted in the last {} h, plus name matches", c.hours), &["Deleted", "OriginalPath", "SizeBytes"], rows);
}

pub fn usn(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "USN journal";
    let (mut rows, mut journals, mut pf, mut pending, mut plain) = (vec![], vec![], vec![], vec![], vec![]);
    let mut seen = HashSet::new();
    let (mut fetched, mut random, mc) = (vec![], vec![], c.game == sigs::Game::Minecraft);
    let playing = if mc { c.games().iter().map(|g| g.started).filter(|t| *t > 0).min().unwrap_or(0) } else { 0 };
    let list: Vec<&Drive> = c.fixed_drives().filter(|d| d.ntfs).collect();
    let reports: Vec<_> = std::thread::scope(|s| {
        let hs: Vec<_> = list.iter().map(|d| (d.letter.clone(), s.spawn(|| read_usn(&d.letter, c.since, Duration::from_secs(90))))).collect();
        hs.into_iter().filter_map(|(l, h)| Some((l, h.join().ok()?))).collect()
    });
    for (letter, rep) in reports {
        let system = letter.eq_ignore_ascii_case(&c.sysdrive);
        if rep.no_journal {
            if system {
                o.add(Medium, CHECK, format!("No change journal on {letter}"), "The journal is missing or was deleted. It normally always exists on the system drive.", 0);
            } else {
                o.skip(CHECK, format!("Windows keeps no change journal on drive {letter}, so files deleted there cannot be listed. That is common on drives other than the Windows one."));
            }
            continue;
        }
        if rep.unprivileged {
            o.skip(CHECK, format!("Drive {letter} could only be read without privileges, which hides file names."));
            continue;
        }
        if !rep.error.is_empty() {
            o.skip(CHECK, format!("Drive {letter}: {}; results are partial.", rep.error));
        }
        if rep.cut_recent {
            o.skip(CHECK, format!("Drive {letter} is too slow or too busy: the last {} hours could not be read to the end. Scan again.", c.hours));
        }
        if rep.cut_old {
            o.skip(CHECK, format!("Drive {letter}: the last {} hours were read in full. Time ran out in the older part, which is only searched for cheat names.", c.hours));
        }
        if rep.dropped > 0 {
            o.skip(CHECK, format!("Drive {letter} had {} more deleted or changed program files than the list holds. The newest ones and all name matches were kept.", rep.dropped));
        }
        if rep.skipped > 0 {
            o.skip(CHECK, format!("{} KB of the journal on {letter} is damaged on disk and was stepped over. Events stored there are missing; everything else was read.", rep.skipped / 1024));
        }
        // The journal is a fixed-size ring: once full, the oldest records are overwritten.
        let oldest = sane(rep.first);
        if oldest >= c.since {
            // An hour or two is what flooding on purpose leaves; half a day is an ordinary busy PC.
            let short = c.now.saturating_sub(oldest) < 3 * HOUR;
            o.add(if system && short { Medium } else { Info }, CHECK, format!("The change journal on {letter} only goes back {:.1} hours", c.now.saturating_sub(oldest) as f64 / HOUR as f64), "Older records were overwritten, so deletions before this time cannot be seen. Heavy disk activity does this (builds, installs, updates); so does flooding the journal on purpose.", oldest);
        }
        {
            let mut b = c.bins.lock().unwrap();
            b.journal.insert(letter.clone(), oldest);
            b.purges.extend(rep.purges.iter().map(|p| (letter.clone(), p.0, p.1.clone())));
        }
        journals.push(row![letter, fmt(rep.created), rep.records, rep.bytes >> 20, format!("{:.1}", rep.seconds)]);
        if system && rep.created >= c.now - 3 * DAY && rep.created > c.installed + DAY {
            o.add(Medium, CHECK, "The file change journal was recreated recently", "Deleting the journal wipes the record of deleted files. It is a common step before a screenshare.", rep.created);
        }
        // An update deletes the old copy of a vendor's program and writes a new one. When the new one is signed, the old one is no riddle.
        let vendor: HashSet<String> = rep.items.iter().filter(|it| it.change != Change::Deleted && !it.is_dir && !it.parent.is_empty() && sigs::is_program(&it.name))
            .filter(|it| test_name(&it.name).is_some_and(|h| h.level == Medium) && c.sig(&format!("{}\\{}", it.parent, it.name)).known())
            .map(|it| it.name.to_lowercase()).collect();
        for it in rep.items {
            let kind = match (it.change, it.is_dir) {
                (Change::Deleted, true) => "folder deleted",
                (Change::Deleted, false) => "file deleted",
                (Change::Renamed, _) => "renamed",
                (Change::Replaced, _) => "content replaced",
                (Change::Downloaded, _) => "downloaded",
            };
            // Windows rewrites its own memory files all the time.
            if it.change == Change::Replaced && it.parent.len() == 2 && has(&["pagefile.sys", "hiberfil.sys", "swapfile.sys"], &it.name.to_lowercase()) {
                continue;
            }
            let known = !it.parent.is_empty();
            let full = if known { format!("{}\\{}", it.parent, it.name) } else { format!("{letter}\\(folder no longer exists)\\{}", it.name) };
            if !seen.insert((kind, it.when / SEC, full.clone())) {
                continue;
            }
            let (recent, e) = (it.when >= c.since, ext_of(&it.name));
            let mut hit = test_name(&full);
            let mut detail = full.clone();
            if it.change == Change::Renamed {
                detail = format!("{full}  (was: {})", it.old);
                hit = hit.or_else(|| test_name(&it.old));
            }
            let mut matched = false;
            let mut listed = recent && !it.is_dir;
            if it.change == Change::Downloaded {
                // A file that is still there is looked at by the name checks.
                let gone = !known || c.gone(&full);
                if let Some(h) = hit.filter(|_| gone) {
                    o.add(c.resolve(&h, &full).0, CHECK, matches("Downloaded file that is gone now", &h), &full[..], it.when);
                    matched = true;
                } else if gone && !c.ordinary(&full) && !c.dev(&full) {
                    fetched.push(full.clone());
                }
                rows.push((matched, row![fmt(it.when), if gone { "downloaded, gone now" } else { kind }, full]));
                continue;
            }
            // Doomsday, a Minecraft cheat, unpacks itself into a DLL with ten random letters.
            if mc && e == ".dll" && recent && it.name.len() == 14 && it.parent.eq_ignore_ascii_case(&c.temp) && it.name[..10].bytes().all(|b| b.is_ascii_alphanumeric()) && it.name[..10].bytes().any(|b| b.is_ascii_uppercase()) {
                random.push(it.name.clone());
            }
            if it.change == Change::Deleted && e == ".pf" && it.parent.to_lowercase().ends_with("\\windows\\prefetch") {
                if recent {
                    pf.push((it.when, it.name.clone()));
                }
                if let Some(h) = &hit {
                    let exe = it.name.rsplit_once('-').map_or(it.name.as_str(), |x| x.0);
                    o.add(c.resolve(h, exe).0, CHECK, matches("Deleted Prefetch entry", h), &it.name[..], it.when);
                }
                listed = recent;
            } else if let Some(h) = hit.filter(|h| h.level == High || it.is_dir || it.change == Change::Renamed || has(sigs::exts(), &e)) {
                // A clip or picture named after a cheat is a recording, not a program.
                let media = !it.is_dir && has(sigs::MEDIA, &e);
                // Replaced files still exist, so their signature counts; a folder with an everyday word says nothing.
                let l = if it.is_dir && h.level != High && (h.soft || h.context) { Info } else { c.resolve(&h, &full).0 };
                let l = if it.change == Change::Renamed && !h.soft { h.level } else { l };
                let l = if l == Medium && vendor.contains(&it.name.to_lowercase()) { Info } else { l };
                o.add(if media { Info } else { l }, CHECK, format!("{}: name matches '{}'", upper1(kind), h.word), format!("{detail}{}", if media { "  (media file)" } else { "" }), it.when);
                (listed, matched) = (true, true);
            } else if invisible(&it.name) && (it.is_dir || e.is_empty() || has(sigs::exts(), &e)) && !c.dev(&full) {
                o.add(Medium, CHECK, format!("{}: the name contains invisible characters", upper1(kind)), &detail[..], it.when);
                listed = true;
            } else if e == ".jar" && playing > 0 && it.when > playing && it.parent.to_lowercase().split('\\').any(|p| p == "mods") {
                let title = match it.change {
                    Change::Deleted => "A mod was deleted while Minecraft was running",
                    Change::Replaced => "A mod was overwritten while Minecraft was running",
                    Change::Renamed | Change::Downloaded => "A mod was renamed while Minecraft was running",
                };
                pending.push(Pending { title, folder: it.parent.clone(), name: it.name.clone(), detail: detail.clone(), when: it.when });
            } else if recent && !it.is_dir && known && c.user_area(&full) {
                let title = match it.change {
                    Change::Deleted => "A program that had been started was deleted",
                    Change::Replaced => "Program file was overwritten in place",
                    Change::Renamed | Change::Downloaded => "Program renamed to a different file type",
                };
                let usual = c.dev(&full) || c.ordinary(&full);
                let worth = !usual && match it.change {
                    Change::Deleted => (sigs::is_program(&full) && c.was_run(&full)) || e == ".sys"
                        // A lone DLL thrown away on the desktop or in Downloads was no part of an installed program.
                        || (e == ".dll" && [&c.desktop, &c.downloads, &c.documents].iter().any(|d| d.eq_ignore_ascii_case(&it.parent))),
                    // Swapping leaves an unsigned file that has been started; an update of a signed program does not.
                    Change::Replaced => sigs::is_program(&full) && c.was_run(&full) && !c.gone(&full) && !c.sig(&full).known(),
                    Change::Renamed | Change::Downloaded => ext_of(&it.old) != ".tmp" && !has(UNFINISHED, &ext_of(&it.old)),
                };
                if worth {
                    pending.push(Pending { title, folder: it.parent.clone(), name: it.name.clone(), detail: detail.clone(), when: it.when });
                } else {
                    plain.push(full.clone());
                }
            }
            if listed {
                rows.push((matched, row![fmt(it.when), kind, detail]));
            }
        }
    }
    let n = grouped(o, CHECK, pending, 40, "");
    quiet(o, CHECK, "other program(s) or archive(s) in user folders were deleted, renamed or rewritten", plain, "None is on record as started, or it belongs to an installer or a software project. The report section lists them.");
    quiet(o, CHECK, "program(s) or archive(s) were downloaded in the scan window and are gone from that place", fetched, "Deleted, moved or renamed since. The names come from the browser's last step of a download.");
    quiet(o, CHECK, "DLL(s) with ten random letters were in the Temp folder", random, "The Minecraft cheat Doomsday unpacks itself like this; so do some installers and Java libraries.");
    if n > 40 {
        o.skip(CHECK, format!("{n} deletion or rename findings in user folders; only the first 40 are listed as findings. The rest are in the report section."));
    }
    // Windows drops old entries by itself when the folder is full, down to a few hundred, and keeps the ones used most.
    // After a wipe nothing from before it is left.
    let kept = files_with(format!("{}\\Prefetch", c.windir), ".pf");
    let last = pf.iter().map(|x| x.0).max().unwrap_or(0);
    let (left, older) = (kept.len(), kept.iter().filter(|f| f.2.creation_time() + MIN < last).count());
    if pf.len() > 40 || (left >= 700 && !pf.is_empty()) {
        let l = if older >= 100 { Info } else { Medium };
        o.add(l, CHECK, format!("{} Prefetch entries were deleted in the scan window", pf.len()), format!("{left} entries are left, {older} of them from before the last deletion. {}", if l == Info { "Windows trims the folder like this when it is full." } else { "Windows keeps the ones used most when it trims the folder, so this looks like a wipe by a person or a cleaning tool." }), pf.iter().map(|x| x.0).max().unwrap_or(0));
    } else {
        for (when, name) in pf.iter().take(15) {
            o.add(Medium, CHECK, "A Prefetch entry was deleted", name.rsplit_once('-').map_or(name.as_str(), |x| x.0), *when);
        }
    }
    // The newest changes, and every name match however old.
    rows.sort_by(|a, b| b.1[0].cmp(&a.1[0]));
    let all = rows.len();
    let mut n = 0;
    rows.retain(|r| {
        n += 1;
        r.0 || n <= 3000
    });
    if rows.len() < all {
        o.skip(CHECK, format!("{all} deleted or changed files were found; the report section lists the newest 3000 and every name match."));
    }
    let rows: Rows = rows.into_iter().map(|r| r.1).collect();
    o.section("USN journal", &["Drive", "JournalCreated", "DeleteAndRenameRecords", "SizeMB", "SecondsToRead"], journals);
    o.section(format!("USN journal: files deleted or renamed in the last {} h, plus name matches", c.hours), &["When", "Event", "Path"], rows);
}

pub fn bin_emptied(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Recycle Bin";
    let mut rows = vec![];
    let mut b = c.bins.lock().unwrap();
    let mut lines = vec![];
    for s in &b.state {
        let l = &s.drive;
        let mut p: Vec<Ft> = b.purges.iter().filter(|x| x.0 == *l && x.2.eq_ignore_ascii_case(s.folder.trim_end_matches('\\'))).map(|x| x.1).collect();
        p.sort_unstable_by(|a, b| b.cmp(a));
        let journal = b.journal.get(l).copied();
        // Walk back through the removals; ones no more than 5 s apart left the bin together.
        let mut groups: Vec<(Ft, usize)> = vec![];
        for (i, t) in p.iter().enumerate() {
            if i > 0 && p[i - 1] - t <= 5 * SEC {
                groups.last_mut().unwrap().1 += 1;
            } else {
                groups.push((*t, 1));
            }
        }
        let last = groups.first().copied();
        let bulk = groups.iter().copied().find(|g| g.1 >= 2);
        let holds = format!("{} item(s) in the bin now", s.items);
        let hint = if c.admin { " This drive has no readable change journal, so there is no exact record." } else { " Run as administrator for the exact record from the change journal." };
        let recent = |t: Ft| t >= c.since;
        let (short, warn);
        if let Some((when, n)) = last {
            // Several items at once, or nothing left afterwards, is what emptying looks like.
            if n >= 2 || s.items == 0 {
                let title = if recent(when) { format!("Recycle Bin on {l} was emptied in the scan window") } else { format!("Recycle Bin on {l} was last emptied") };
                o.add(if recent(when) { Medium } else { Info }, CHECK, title, format!("{n} item(s) left the bin at once; {holds}. From the change journal."), when);
                short = format!("emptied {} ({n} item(s) left at once)", fmt(when));
                warn = recent(when);
            } else {
                let extra = bulk.map_or(" The journal holds no earlier emptying.".into(), |b| format!(" The last time several items left at once ({}) was {}.", b.1, fmt(b.0)));
                o.add(Info, CHECK, format!("One item last left the Recycle Bin on {l}"), format!("Restored or deleted for good; {holds}.{extra} From the change journal."), when);
                short = bulk.map_or(format!("no emptying on record; one item left {}", fmt(when)), |b| format!("emptied {} ({} items); one item left {}", fmt(b.0), b.1, fmt(when)));
                warn = bulk.is_some_and(|b| recent(b.0));
            }
        } else if let Some(from) = journal {
            let from = if from > 0 { fmt(from) } else { "its start".into() };
            o.add(Info, CHECK, format!("No emptying on record for the Recycle Bin on {l}"), format!("Nothing has left this bin since the change journal begins ({from}); {holds}. The bin folder itself last changed {} (an item added, restored or removed).", fmt(s.changed)), 0);
            short = format!("not emptied since {from}, where the record begins");
            warn = false;
        } else if s.items == 0 {
            let title = if recent(s.changed) { format!("Recycle Bin on {l} is empty and changed in the scan window") } else { format!("Recycle Bin on {l} is empty; it last changed") };
            o.add(if recent(s.changed) { Medium } else { Info }, CHECK, title, format!("The bin folder last changed at this time: it was emptied then, or its last item was restored.{hint}"), s.changed);
            short = format!("empty; emptied or last item restored {}", fmt(s.changed));
            warn = recent(s.changed);
        } else {
            o.add(Info, CHECK, format!("Recycle Bin on {l} last changed"), format!("{holds}. An item was added, restored or removed at this time.{hint}"), s.changed);
            short = format!("time of last emptying unknown; bin last changed {}", fmt(s.changed));
            warn = false;
        }
        lines.push((format!("Recycle Bin {l}"), format!("{short}; {} item(s) in it now", s.items), warn));
        rows.push(row![l, s.items, fmt(s.changed), last.map_or(String::new(), |x| fmt(x.0)), last.map_or(String::new(), |x| x.1.to_string()),
            bulk.map_or(String::new(), |x| format!("{} ({} items)", fmt(x.0), x.1)), fmt(journal.unwrap_or(0))]);
    }
    b.summary = lines;
    o.section("Recycle Bin: when it was last emptied", &["Drive", "ItemsNow", "FolderLastChanged", "LastRemoval", "ItemsRemovedThen", "LastBulkRemoval", "JournalBegins"], rows);
}

pub fn file_names(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "File and folder names";
    let mut roots: Vec<(String, u32)> = vec![(c.desktop.clone(), 4), (c.downloads.clone(), 4), (c.documents.clone(), 4), (c.temp.clone(), 2), (c.roaming.clone(), 3), (c.localdata.clone(), 3), (c.progdata.clone(), 2), (c.profile.clone(), 1)];
    roots.extend(c.program_dirs.iter().map(|p| (p.clone(), 1)));
    roots.extend(c.fixed_drives().map(|d| (format!("{}\\", d.letter), 1)));
    let found = Mutex::new(vec![]);
    let done = walk(roots.into_iter().map(|r| (r.0.into(), r.1)).collect(), Duration::from_secs(90), |name, path, m| {
        if m.is_dir() {
            if is_link(m) || has(&["node_modules", ".git", "WinSxS", "$Recycle.Bin", "System Volume Information"], name) {
                return false;
            }
        } else if !has(sigs::exts(), &ext_of(name)) {
            return false;
        }
        if let Some(h) = test_name(name).or_else(|| invisible(name).then(|| Hit { level: Medium, word: "invisible characters".into(), soft: false, context: false })) {
            let full = path.to_string_lossy().into_owned();
            let (l, s) = if !m.is_dir() {
                c.resolve(&h, &full)
            } else if h.level == High || !(h.soft || h.context) {
                (h.level, String::new())
            } else {
                // "CS GO cheats" with programs or archives in it is a lead; a folder of notes or clips is not.
                let holds = h.context && !c.dev(&format!("{full}\\x")) && folder_facts(path).3.iter().any(|e| has(sigs::exts(), e));
                (if holds { Medium } else { Info }, String::new())
            };
            found.lock().unwrap().push((l, full, h.word, m.is_dir(), s.trim().to_string(), m.creation_time(), m.last_write_time()));
        }
        true
    });
    if !done {
        o.skip(CHECK, "Stopped after 90 seconds; the scan is incomplete.");
    }
    let mut found = found.into_inner().unwrap();
    found.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    // Everyday words on folders, archives and signed programs go on one line; the report section lists each.
    let plain: Vec<String> = found.iter().filter(|f| f.0 == Info).map(|f| f.1.clone()).collect();
    quiet(o, CHECK, "other name(s) hold a word that is mostly harmless", plain, "Signed tools, folders and archives with words like 'cheat', 'loader' or 'injector'. The report section lists them.");
    for f in found.iter().filter(|f| f.0 != Info).take(80) {
        o.add(f.0, CHECK, format!("{} name matches '{}'", if f.3 { "Folder" } else { "File" }, f.2), format!("{} {}", f.1, f.4).trim(), f.5);
    }
    if found.iter().filter(|f| f.0 != Info).count() > 80 {
        o.skip(CHECK, "More than 80 name matches found; only the first 80 are listed as findings. The full list is in the report section.");
    }
    // What is inside those folders: the names often tell which game a cheat is for.
    let mut inside = vec![];
    let mut seen = HashSet::new();
    let mut q: VecDeque<PathBuf> = found.iter().filter(|f| f.0 == High && f.3).map(|f| f.1.clone().into()).collect();
    let end = Instant::now() + Duration::from_secs(10);
    let mut more = false;
    while let Some(d) = q.pop_front() {
        if inside.len() > 5000 || Instant::now() > end {
            more = true;
            break;
        }
        if !seen.insert(d.clone()) {
            continue;
        }
        for (_, path, m) in list(&d) {
            if m.is_dir() {
                if !is_link(&m) {
                    q.push_back(path);
                }
            } else {
                inside.push(row![fmt(m.last_write_time()), path.to_string_lossy(), m.len().div_ceil(1024), fmt(m.creation_time())]);
            }
        }
    }
    newest_first(&mut inside);
    if inside.len() > 400 || more {
        o.skip(CHECK, format!("Folders named after a cheat hold {}{} files; the report lists the 400 changed last.", if more { "more than " } else { "" }, inside.len()));
        inside.truncate(400);
    }
    o.section("File and folder name matches", &["Level", "Match", "Type", "Path", "Signature", "Created", "Modified"],
        found.iter().map(|f| row![f.0.name(), f.2, if f.3 { "Folder" } else { "File" }, f.1, f.4, fmt(f.5), fmt(f.6)]).collect());
    o.section("Files inside folders named after a cheat", &["Modified", "File", "SizeKB", "Created"], inside);
}

pub fn downloads(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Downloads and disguised programs";
    // Extensions that normally hold program code, and ones people rename a cheat to.
    const CODE: &[&str] = &[".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi", ".mui", ".node", ".pyd", ".ax", ".tlb", ".winmd", ".acm", ".com",
        ".bin", ".dat", ".tmp", ".old", ".bak", ".vst3", ".aax", ".8bf", ".asi", ".flt", ".x64", ".x86", ".xll", ".rll", ".tsp", ".ime", ".msi", ".msp",
        ".part", ".crdownload", ".download", ".partial"];
    const COVER: &[&str] = &["", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".webp", ".txt", ".log", ".cfg", ".ini", ".json", ".xml", ".pdf", ".doc",
        ".docx", ".mp3", ".mp4", ".wav", ".avi", ".mkv", ".html", ".csv", ".db", ".zip", ".rar", ".7z"];
    // First every file is looked at on several threads; the findings are made afterwards, in a fixed order.
    enum Seen {
        Zone(String),
        Program,
    }
    let seen = Mutex::new(vec![]);
    let roots = [(&c.desktop, 3), (&c.downloads, 3), (&c.documents, 3), (&c.temp, 1)].into_iter().map(|r| (r.0.into(), r.1)).collect();
    let done = walk(roots, Duration::from_secs(60), |name, path, m| {
        if m.is_dir() {
            return name != "node_modules" && name != ".git";
        }
        let (e, full) = (ext_of(name), path.to_string_lossy().into_owned());
        if has(sigs::exts(), &e) {
            if starts(&full, &c.desktop) || starts(&full, &c.downloads) {
                if let Ok(b) = fs::read(format!("{full}:Zone.Identifier")) {
                    seen.lock().unwrap().push((full, e, m.clone(), Seen::Zone(text_of(&b))));
                }
            }
        } else if !has(CODE, &e) && m.len() >= 4096 {
            // A file that starts like a Windows program but carries another extension.
            let mut b = [0u8; 1024];
            let n = fs::File::open(path).and_then(|mut f| std::io::Read::read(&mut f, &mut b)).unwrap_or(0);
            let pe = u32_at(&b, 0x3C) as usize;
            if n >= 256 && &b[..2] == b"MZ" && b[..n].get(pe..pe + 4) == Some(b"PE\0\0") {
                seen.lock().unwrap().push((full, e, m.clone(), Seen::Program));
            }
        }
        false
    });
    if !done {
        o.skip(CHECK, "Stopped after 60 seconds; the scan is incomplete.");
    }
    let mut seen = seen.into_inner().unwrap();
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    let (mut origin, mut disguised, mut covers, mut others) = (vec![], vec![], 0, 0);
    {
        for (full, e, m, what) in seen {
            if let Seen::Zone(zone) = what {
                // Where a download came from (the browser records it on the file).
                let mut hosts: Vec<&str> = vec![];
                for l in zone.lines() {
                    let Some(url) = l.strip_prefix("HostUrl=").or_else(|| l.strip_prefix("ReferrerUrl=")) else { continue };
                    let host = url.split_once("://").map_or("", |x| x.1).split(['/', '?', '#']).next().unwrap_or("");
                    let host = host.rsplit('@').next().unwrap_or(host);
                    if !host.is_empty() && !hosts.contains(&host) {
                        hosts.push(host);
                    }
                }
                if hosts.is_empty() {
                    continue;
                }
                let (from, made) = (hosts.join(", "), m.creation_time());
                let (cheat, forum) = (sigs::domain_hit(&from), sigs::domain_info(&from));
                if let Some(w) = &cheat {
                    o.add(High, "Download origin", format!("File was downloaded from a site matching '{w}'"), format!("{full} (from {from})"), made);
                } else if forum.is_some() {
                    o.add(Medium, "Download origin", "File was downloaded from a cheat forum or shop", format!("{full} (from {from})"), made);
                }
                if cheat.is_some() || forum.is_some() || made >= c.since {
                    origin.push(row![fmt(made), full, from]);
                }
                continue;
            }
            let cover = has(COVER, &e);
            if cover {
                covers += 1;
                // Files without an extension in Temp are leftovers of installers; signed or project files are no disguise either.
                let harmless = (e.is_empty() && !c.user_area(&full)) || c.dev(&full) || c.sig(&full).known();
                if covers <= 40 {
                    o.add(if harmless { Info } else { Medium }, "Disguised programs", format!("A program is stored with a '{}' extension", if e.is_empty() { "(none)" } else { &e }), &full[..], m.last_write_time());
                }
            } else {
                others += 1;
                if others > 60 {
                    continue;
                }
            }
            disguised.push(row![fmt(m.creation_time()), full, m.len() / 1024, if cover { "yes" } else { "" }, fmt(m.last_write_time())]);
        }
    }
    if covers > 40 {
        o.skip(CHECK, format!("{covers} programs under a cover extension were found; only the first 40 are listed as findings."));
    }
    if others > 60 {
        o.skip(CHECK, format!("{others} programs under other unusual extensions were found; only the first 60 are in the report section."));
    }
    newest_first(&mut origin);
    o.section("Download origins (name matches and recent downloads)", &["Downloaded", "File", "From"], origin);
    o.section("Programs stored under a different file extension", &["Created", "File", "SizeKB", "Flagged", "Modified"], disguised);
}

pub fn game_files(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Game folder files";
    let roots = game_roots(o);
    if roots.is_empty() {
        return o.skip(CHECK, "No CS install folder was found in the Steam libraries.");
    }
    // Windows DLL names that load into the game by themselves when a copy sits next to the executable.
    const PROXY: &[&str] = &["version.dll", "winmm.dll", "dinput8.dll", "dinput.dll", "d3d9.dll", "d3d11.dll", "dxgi.dll", "dsound.dll", "winhttp.dll", "wininet.dll",
        "msimg32.dll", "opengl32.dll", "xinput1_3.dll", "xinput9_1_0.dll", "dwmapi.dll", "uxtheme.dll", "cryptbase.dll", "profapi.dll"];
    let mut files = vec![];
    for r in &roots {
        let mut q = VecDeque::from([PathBuf::from(r)]);
        while let Some(d) = q.pop_front() {
            for (name, path, m) in list(&d) {
                if m.is_dir() {
                    if !is_link(&m) {
                        q.push_back(path);
                    }
                } else if has(&[".dll", ".exe", ".asi", ".sys"], &ext_of(&name)) && files.len() < 3000 {
                    files.push((path.to_string_lossy().into_owned(), m));
                }
            }
        }
    }
    c.sigs.warm(&files.iter().map(|f| f.0.clone()).collect::<Vec<_>>());
    let exe_dirs: HashSet<String> = files.iter().filter(|f| has(&["csgo.exe", "cs2.exe"], &leaf(&f.0).to_lowercase())).map(|f| parent(&f.0).to_lowercase()).collect();
    let (mut rows, mut pending) = (vec![], vec![]);
    for (p, m) in &files {
        let s = c.sig(p);
        let (low, when) = (p.to_lowercase(), m.last_write_time());
        // Valve ships these without a signature. They are still listed, because a replaced copy would carry the same name.
        let ships = has(&["telemetry32.dll", "telemetry32c.dll", "telemetry64.dll", "telemetry64c.dll", "serverbrowser.dll", "qtadvanceddocking-qt5.dll"], leaf(&low)) || low.contains("\\qt5_plugins\\");
        let mut state = String::new();
        if let Some(h) = test_name(p).filter(|h| h.level == High) {
            o.add(High, CHECK, matches("Program file in the game folder", &h), &p[..], when);
            state = format!("name match: {}", h.word);
        } else if has(PROXY, leaf(&low)) && exe_dirs.contains(parent(&low)) {
            o.add(Medium, CHECK, "A copy of a Windows DLL sits next to the game executable", format!("{p} (signature: {}). The game loads it instead of the Windows one at every start; injectors are installed this way, and the game does not ship this file.", s.status), when);
            state = "Windows DLL name next to the game executable".into();
        } else if !s.ok() {
            state = if ships { "unsigned (Valve ships this file unsigned)" } else { "unsigned" }.into();
            if !ships {
                pending.push(Pending { title: "Unsigned program file in the game folder", folder: parent(p).into(), name: leaf(p).into(), detail: format!("{p} (signature: {}, changed {}). The game's own program files are signed by Valve.", s.status, fmt(when)), when });
            }
        }
        if state.is_empty() && (when >= c.since || m.creation_time() >= c.since) {
            state = "changed in the scan window".into();
        }
        if !state.is_empty() {
            rows.push(row![fmt(when), p, s.status, m.len() / 1024, fmt(m.creation_time()), state]);
        }
    }
    grouped(o, CHECK, pending, 20, "");
    o.add(Info, CHECK, format!("{} program files in {} game folder(s) were checked", files.len(), roots.len()), roots.join("; "), 0);
    o.section("Game folder: program files that are unsigned, new or out of place", &["Changed", "File", "Signature", "SizeKB", "Created", "State"], rows);
}

// ================================================================ Windows itself
pub fn usb(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "USB storage";
    let ev = match events("Microsoft-Windows-Kernel-PnP/Configuration", &format!("EventID=410 and {}", newer_than(c.now - c.since)), 2000, false) {
        Ok(e) => e,
        Err(e) => return o.skip(CHECK, format!("The device log could not be read. ({e})")),
    };
    let (mut rows, mut seen) = (vec![], HashSet::new());
    for e in ev {
        let id = e.at(0).to_string();
        if !id.to_uppercase().starts_with("USBSTOR\\") || !seen.insert(id.to_uppercase()) {
            continue;
        }
        let here = device_present(&id);
        rows.push(row![fmt(e.when), id, yes(here)]);
        if here {
            o.add(Info, CHECK, "A USB storage device was connected in the scan window", id, e.when);
        } else {
            o.add(Info, CHECK, "A USB storage device was connected in the scan window and is no longer plugged in", format!("{id}. Normal by itself. If a program ran from it, that is a separate finding."), e.when);
        }
    }
    o.section(format!("USB storage connected in the last {} h", c.hours), &["LastConnected", "Device", "StillPluggedIn"], rows);
}

pub fn defender_history(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Defender detection history";
    let ev = match events("Microsoft-Windows-Windows Defender/Operational", "EventID=1116 or EventID=1117", 400, false) {
        Ok(e) => e,
        Err(e) => return o.skip(CHECK, format!("The Defender log could not be read. ({e})")),
    };
    let (mut rows, mut seen, mut older) = (vec![], HashSet::new(), 0);
    for e in ev {
        let (threat, place) = (e.get("Threat Name"), e.get("Path"));
        if !seen.insert(format!("{threat}|{place}").to_lowercase()) {
            continue;
        }
        let mut files: Vec<String> = vec![];
        for part in format!("{place};{}", e.get("Process Name")).split([';', ',', '|']) {
            let Some(i) = part.find(":\\").filter(|i| *i > 0) else { continue };
            let p = part[i - 1..].trim();
            // The process that touched the file is usually Explorer or a browser; only the flagged file matters.
            if rooted(p) && !c.in_windows(p) && !files.iter().any(|f| f == p) {
                files.push(p.into());
            }
        }
        let shown = cut(&if files.is_empty() { place.to_string() } else { files.join(" ; ") }, 300);
        let hit = files.iter().find_map(|f| test_name(f));
        let low = threat.to_lowercase();
        // "HackTool" alone also covers activators and Defender switches, so the word must be about games or injecting.
        let hack = ["gamehack", "game hack", "cheat", "inject", "aimbot"].iter().any(|w| low.contains(w)) && !low.contains("cheatengine") && !low.contains("cheat engine");
        let detail = format!("{threat}: {shown}");
        match hit {
            Some(h) if h.level == High => o.add(High, CHECK, matches("Defender caught a file that", &h).replace("that matches", "matching"), detail, e.when),
            _ if hit.as_ref().is_some_and(|h| h.level == Medium && !h.soft) || hack => o.add(Medium, CHECK, "Defender caught a hack tool on this PC", detail, e.when),
            _ if e.when >= c.since => o.add(Medium, CHECK, "Defender caught something in the scan window", detail, e.when),
            _ => older += 1,
        }
        if rows.len() < 200 {
            rows.push(row![fmt(e.when), threat, e.get("Severity Name"), shown, e.get("Action Name")]);
        }
    }
    if older > 0 {
        o.add(Info, CHECK, format!("Defender has {older} older detection(s) on record"), "They are listed in the report section. The record stays after the file itself is deleted.", 0);
    }
    o.section("Defender detection history", &["When", "Threat", "Severity", "Where", "Action"], rows);
}

/// The program a command line starts: the quoted part, or everything up to the first program extension.
fn command_target(cmd: &str) -> String {
    let c = expand(cmd.trim());
    if let Some((p, _)) = c.strip_prefix('"').and_then(|x| x.split_once('"')) {
        return p.to_string();
    }
    let low = c.to_ascii_lowercase();
    let mut best = usize::MAX;
    for e in [".exe", ".com", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".ps1", ".scr", ".lnk", ".hta"] {
        for (i, _) in low.match_indices(e) {
            let z = i + e.len();
            if low[z..].chars().next().is_none_or(char::is_whitespace) {
                best = best.min(z);
            }
        }
    }
    if best < usize::MAX {
        c[..best].to_string()
    } else {
        c.split_whitespace().next().unwrap_or("").to_string()
    }
}
/// An autostart entry with the name of a company that always signs its programs.
fn fake_vendor(name: &str, target: &str, sig: &str) -> bool {
    if sig != "NotSigned" && sig != "HashMismatch" {
        return false;
    }
    let (n, t) = (leaf(name).to_lowercase(), target.to_lowercase());
    ["googleupdate", "microsoftedge", "microsoft edge", "onedrive", "nvidia", "nvtm", "windowsdefender", "windows defender", "windowsupdate"].iter().any(|x| n.starts_with(x))
        || ["\\google\\", "\\mozilla firefox\\", "\\nvidia corporation\\", "\\microsoft\\edge\\", "\\microsoft\\edgeupdate\\", "\\microsoft\\onedrive\\", "\\microsoft\\teams\\"].iter().any(|x| t.contains(x))
}
fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let a = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let z = xml[a..].find("</")?;
    Some(unescape(&xml[a..a + z]))
}
pub fn startup(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Startup programs and scheduled tasks";
    struct Entry {
        source: String,
        name: String,
        cmd: String,
        made: Ft,
        vendor: bool,
    }
    fn read_task(all: &mut Vec<Entry>, name: String, xml: &str) {
        let made = tag_text(xml, "Date").map_or(0, |d| parse_local(&d));
        for ex in xml.split("<Exec").skip(1).filter(|x| x.starts_with(['>', ' '])) {
            let body = &ex[..ex.find("</Exec>").unwrap_or(ex.len())];
            let cmd = format!("{} {}", tag_text(body, "Command").unwrap_or_default(), tag_text(body, "Arguments").unwrap_or_default());
            all.push(Entry { source: "Scheduled task".into(), vendor: name.starts_with("\\Microsoft\\"), name: name.clone(), cmd: cmd.trim().into(), made });
        }
    }
    let mut all: Vec<Entry> = vec![];
    for (root, hive, wow) in [(HKCU, "HKCU", ""), (HKLM, "HKLM", ""), (HKLM, "HKLM", "WOW6432Node\\")] {
        for run in ["Run", "RunOnce"] {
            for (name, kind, d) in Key::open(root, &format!("SOFTWARE\\{wow}Microsoft\\Windows\\CurrentVersion\\{run}")).map(|k| k.values()).unwrap_or_default() {
                all.push(Entry { source: format!("{hive} {run}"), name, cmd: reg_text(kind, &d), made: 0, vendor: false });
            }
        }
    }
    for id in [0xB97D20BB_F46A_4C97_BA10_5E3608430854, 0x82A5EA35_D9CD_47C5_9629_E15D2F714E6E] {
        let dir = known_folder(id);
        for (name, path, m) in if dir.is_empty() { vec![] } else { list(dir) } {
            if name.eq_ignore_ascii_case("desktop.ini") || m.is_dir() {
                continue;
            }
            let cmd = Some(&path).filter(|_| ext_of(&name) == ".lnk").and_then(|p| read_lnk(p)).unwrap_or(format!("\"{}\"", path.to_string_lossy()));
            all.push(Entry { source: "Startup folder".into(), name, cmd, made: m.creation_time(), vendor: false });
        }
    }
    let base = format!("{}\\System32\\Tasks", c.windir);
    let mut q = VecDeque::from([PathBuf::from(&base)]);
    let mut tasks = 0;
    while let Some(d) = q.pop_front() {
        for (_, path, m) in list(&d) {
            if m.is_dir() {
                q.push_back(path);
                continue;
            }
            let xml = read_text(&path);
            if xml.is_empty() {
                continue;
            }
            tasks += 1;
            let name = path.to_string_lossy()[base.len()..].to_string();
            read_task(&mut all, name, &xml);
        }
    }
    if tasks == 0 {
        // The task files are closed to normal users, but Windows' own tool lists the tasks they may see.
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new(format!("{}\\System32\\schtasks.exe", c.windir)).args(["/query", "/xml"]).creation_flags(0x0800_0000).output();
        let text = out.map(|x| text_of(&x.stdout)).unwrap_or_default();
        for part in text.split("<!-- ").skip(1) {
            let Some((name, xml)) = part.split_once(" -->") else { continue };
            tasks += 1;
            read_task(&mut all, unescape(name), xml);
        }
        if tasks == 0 {
            o.skip(CHECK, "Scheduled tasks could not be listed.");
        } else {
            o.skip(CHECK, "Without administrator rights only the scheduled tasks this account may see were read.");
        }
    }
    let programs: Vec<String> = all.iter().map(|e| command_target(&e.cmd)).filter(|t| rooted(t) && has(&[".exe", ".dll", ".scr", ".com"], &ext_of(t))).collect();
    c.sigs.warm(&programs);
    let (mut rows, mut unsigned) = (vec![], 0);
    for e in all {
        let t = command_target(&e.cmd);
        let low = t.to_lowercase();
        let root = rooted(&t);
        let system = root && c.system_area(&t);
        // Windows re-registers its own tasks all the time; those only count when they start something outside Windows.
        if e.vendor && (system || !root) {
            continue;
        }
        let gone = root && c.gone(&t);
        let host = leaf(&low).trim_end_matches(".exe").to_string();
        let script = has(&["powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32"], &host)
            || has(&[".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".ps1", ".hta"], &ext_of(&low));
        let recent = e.made >= c.since && e.made > 0;
        let sig = if root && !gone && has(&[".exe", ".dll", ".scr", ".com"], &ext_of(&low)) { c.sig(&t) } else { Sig::default() };
        let cl = e.cmd.to_lowercase();
        let shady = ["-enc", "hidden", "http://", "https://", "\\appdata\\", "\\temp\\", "\\users\\public\\"].iter().any(|x| cl.contains(x))
            || cl.split_once("-e ").is_some_and(|x| x.1.trim().split(' ').next().is_some_and(|b| b.len() >= 20 && b.bytes().all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c))));
        let line = format!("{} \"{}\": {}", e.source, e.name, e.cmd);
        let note: String;
        if let Some(h) = test_name(&t).or_else(|| test_name(leaf(&e.name))) {
            let (l, s) = c.resolve(&h, &t);
            // The word may stand in the entry's name only; then a harmless program behind it decides.
            let l = if h.level != High && (sig.known() || h.soft && test_name(&t).is_none()) { Info } else { l };
            o.add(l, CHECK, matches("Autostart entry", &h), format!("{line}{s}"), e.made);
            note = format!("name match: {}", h.word);
        } else if fake_vendor(&e.name, &t, sig.status) {
            o.add(Info, CHECK, "Autostart entry uses a known company name but its program is not signed", format!("{line}. That company signs its programs, so this may be malware such as a hidden miner. It is not a sign of a CS cheat by itself."), e.made);
            note = "company name, but not signed".into();
        } else if recent && system && sig.ok() {
            // Installed, signed software re-registers its own tasks (some at every boot).
            note = "registered in the scan window (signed program in Windows or Program Files)".into();
        } else if recent {
            // New is only odd when the thing it starts is unsigned or gone and sits where downloads land.
            let odd = root && c.loose(&t) && !sig.known() && !c.dev(&t) && !c.ordinary(&t) && !script;
            o.add(if odd { Medium } else { Info }, CHECK, format!("{} was added in the scan window", e.source), format!("\"{}\": {}", e.name, e.cmd), e.made);
            note = "added in the scan window".into();
        } else if script && !system && shady {
            o.add(Info, CHECK, "Autostart entry runs a hidden or downloaded script", format!("{line}. Small tools and malware both start like this; it is not a sign of a cheat by itself."), e.made);
            note = "script".into();
        } else if gone {
            note = "target no longer exists".into();
        } else if !sig.status.is_empty() && !sig.ok() && !system {
            note = "unsigned, outside Windows and Program Files".into();
            unsigned += 1;
        } else {
            note = if script { "script".into() } else { String::new() };
        }
        rows.push(row![e.source, e.name, e.cmd, sig.status, fmt(e.made), note]);
    }
    if unsigned > 0 {
        o.add(Info, CHECK, format!("{unsigned} autostart entr(ies) start an unsigned program outside Windows and Program Files"), "They are marked in the report section.", 0);
    }
    for e in events("Microsoft-Windows-TaskScheduler/Operational", &format!("EventID=141 and {}", newer_than(c.now - c.since)), 100, false).unwrap_or_default() {
        if !e.at(0).starts_with("\\Microsoft\\") {
            o.add(Info, CHECK, "A scheduled task was deleted in the scan window", e.at(0), e.when);
        }
    }
    rows.sort();
    o.section("Startup programs and scheduled tasks (Windows own tasks left out)", &["Source", "Name", "Command", "Signature", "Added", "Note"], rows);
}

pub fn blocked(c: &Ctx, o: &mut Out) {
    let mut rows = vec![];
    const POL: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies";
    for (root, hive) in [(HKCU, "HKCU"), (HKLM, "HKLM")] {
        for (key, value, title) in [
            ("Software\\Policies\\Microsoft\\Windows\\System".to_string(), "DisableCMD", "The command prompt is blocked by policy"),
            (format!("{POL}\\System"), "DisableRegistryTools", "Registry Editor is blocked by policy"),
            (format!("{POL}\\System"), "DisableTaskMgr", "Task Manager is blocked by policy"),
            (format!("{POL}\\Explorer"), "NoRun", "The Run dialog is blocked by policy"),
            (format!("{POL}\\Explorer"), "NoDrives", "Drives are hidden from Explorer by policy (NoDrives)"),
            (format!("{POL}\\Explorer"), "NoViewOnDrive", "Drives are blocked in Explorer by policy (NoViewOnDrive)"),
            (format!("{POL}\\Explorer"), "NoFolderOptions", "Folder Options are blocked by policy, so hidden files cannot be switched on"),
        ] {
            let Some(v) = reg_num(root, &key, value).filter(|v| *v != 0) else { continue };
            let mut d = format!("{hive}\\{key}, value {value} = {v}.");
            if value == "NoDrives" || value == "NoViewOnDrive" {
                d += &format!(" Drives: {}", (0..26u8).filter(|i| v >> i & 1 == 1).map(|i| format!("{}:", (b'A' + i) as char)).collect::<Vec<_>>().join(" "));
            }
            o.add(Medium, "Blocked tools", title, format!("{d} A screenshare needs these tools; blocking them is a known way to stall one."), 0);
            rows.push(row![title, d]);
        }
    }
    let mut told = HashSet::new();
    for p in ["SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options", "SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"] {
        let Some(k) = Key::open(HKLM, p) else { continue };
        for s in k.subkeys() {
            if let Some(dbg) = k.sub(&s).and_then(|x| x.text("Debugger")).filter(|d| !d.is_empty()) {
                let d = format!("{s} starts {dbg} instead.");
                // The 32-bit and the 64-bit list are often one and the same.
                if !told.insert(d.clone()) {
                    continue;
                }
                // Tools a check needs. Process Explorer and System Informer may officially take the place of Task Manager.
                const NEEDED: &[&str] = &["taskmgr", "regedit", "cmd", "powershell", "pwsh", "mmc", "eventvwr", "msinfo32", "procexp", "procmon", "autoruns", "systeminformer",
                    "processhacker", "everything", "sscheck", "ss-rice", "lastactivityview", "winprefetchview", "journaltrace", "bstrings", "strings", "conhost", "parsecd", "anydesk"];
                let tool = s.to_lowercase();
                let target = command_target(&dbg);
                let needed = NEEDED.iter().any(|n| tool.trim_end_matches(".exe").trim_end_matches("64").starts_with(n)) && !(rooted(&target) && c.sig(&target).known() && !c.in_windows(&target));
                o.add(if needed { Medium } else { Info }, "Blocked tools", "A program is redirected when it starts (Image File Execution Options)", format!("{d} {}", if needed { "Tools needed for a check get blocked or swapped out this way." } else { "This program is not needed for a check." }), 0);
                rows.push(row!["Program redirected at start", d]);
            }
        }
    }
    for v in volumes() {
        if !v.data || v.size < 2 << 30 || v.mounts.iter().any(|m| m.len() == 3) {
            continue;
        }
        let gb = v.size as f64 / (1u64 << 30) as f64;
        let d = format!("Disk {}, partition {}, {gb:.1} GB{}.", v.disk, v.part, if v.mounts.is_empty() { String::new() } else { format!(", mounted as {}", v.mounts.join(", ")) });
        if v.mounts.is_empty() {
            o.add(Medium, "Hidden drives", "A data partition has no drive letter", format!("{d} Files on it do not show up in Explorer or in this scan. Removing the letter before a check is a known way to hide a cheat."), 0);
        }
        rows.push(row!["Data partition without a drive letter", d]);
    }
    for n in offline_disks() {
        o.add(Medium, "Hidden drives", "A disk is set offline", format!("Disk {n}. Windows cannot read it until it is brought online again."), 0);
        rows.push(row!["Disk set offline", format!("Disk {n}")]);
    }
    let mut images: BTreeMap<String, (String, Ft)> = BTreeMap::new();
    for e in events("Microsoft-Windows-VHDMP-Operational", &newer_than(c.now - c.since), 1500, false).unwrap_or_default() {
        for (_, v) in &e.data {
            let v = v.trim_start_matches("\\\\?\\");
            if rooted(v) && has(&[".vhd", ".vhdx", ".avhd", ".avhdx", ".iso", ".img"], &ext_of(v)) {
                images.entry(v.to_lowercase()).or_insert((v.into(), e.when));
            }
        }
    }
    for (low, (p, when)) in images {
        let gone = c.gone(&p);
        // WSL and Docker mount their own disks, and WSL makes a throwaway swap disk in Temp at every start.
        let ordinary = ["\\wsl\\", "\\docker\\", "\\packages\\", "\\swap.vhdx"].iter().any(|x| low.contains(x));
        if !ordinary && gone {
            o.add(Medium, "Hidden drives", "A disk image was mounted in the scan window and its file no longer exists", &p[..], when);
        } else if !ordinary {
            o.add(Info, "Hidden drives", "A disk image was mounted in the scan window", format!("{p}. Its contents are only visible while it is mounted."), when);
        }
        rows.push(row!["Disk image mounted in the scan window", format!("{p}{}", gone_text(gone))]);
    }
    let k = Key::open(HKLM, "HARDWARE\\DESCRIPTION\\System\\BIOS");
    let t = |n: &str| k.as_ref().and_then(|k| k.text(n)).unwrap_or_default();
    let model = format!("{} {}", t("SystemManufacturer"), t("SystemProductName"));
    let id = format!("{model} {} {}", t("BIOSVendor"), t("BIOSVersion"));
    rows.push(row!["Computer model", model]);
    if ["vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "parallels", "bochs", "virtual machine", "bhyve"].iter().any(|w| id.to_lowercase().contains(w)) {
        o.add(Medium, "Virtual machine", "Windows is running inside a virtual machine", format!("{}. The cheat can sit on the real PC outside it, where this scan cannot look.", id.trim()), 0);
    }
    o.section("Blocked tools, hidden drives and virtual machines", &["Item", "Detail"], rows);
}

pub fn tampering(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Service tampering";
    const WATCH: &[&str] = &["SysMain", "DPS", "PcaSvc", "EventLog", "DiagTrack", "Dnscache", "Schedule"];
    let states = thread_states();
    let mut rows = vec![];
    for n in WATCH {
        let Some(s) = c.services.iter().find(|s| s.name.eq_ignore_ascii_case(n) && s.pid > 0) else { continue };
        let Some((threads, frozen)) = states.get(&s.pid) else { continue };
        let shared = c.services.iter().filter(|x| x.pid == s.pid).count();
        rows.push(row![n, s.pid, shared, threads, frozen]);
        if *frozen > 0 {
            // In a process that hosts only this service, a frozen thread cannot belong to anything else.
            o.add(if shared <= 1 { High } else { Medium }, CHECK, format!("Service {n} has {frozen} frozen thread(s)"), format!("Process {}, {frozen} of {threads} threads are suspended. The service still shows as running but records nothing; Windows never does this by itself.", s.pid), 0);
        }
    }
    match events("System", &format!("EventID=7040 and {}", newer_than(7 * DAY)), 500, false) {
        Err(e) => o.skip(CHECK, format!("The System log could not be read. ({e})")),
        Ok(ev) => {
            for e in ev {
                let name = e.at(3);
                if !WATCH.iter().any(|w| w.eq_ignore_ascii_case(name)) && name != "bam" {
                    continue;
                }
                let l = if e.when >= c.since && name != "DiagTrack" { Medium } else { Info };
                o.add(l, CHECK, format!("The start type of service {name} was changed"), format!("From \"{}\" to \"{}\".", e.at(1), e.at(2)), e.when);
            }
        }
    }
    if c.admin {
        let locked: Vec<String> = files_with(format!("{}\\Prefetch", c.windir), ".pf").into_iter().filter(|f| f.2.permissions().readonly()).map(|f| f.0).collect();
        if !locked.is_empty() {
            o.add(Medium, CHECK, format!("{} Prefetch file(s) are set to read-only", locked.len()), format!("Windows cannot update a read-only entry, so later runs of that program leave no trace: {}", locked[..locked.len().min(6)].join(", ")), 0);
        }
    }
    o.section("Tracking services: threads", &["Service", "ProcessId", "ServicesInProcess", "Threads", "SuspendedThreads"], rows);
}

pub fn macros(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Input macros";
    let mut rows = vec![];
    let count = |b: &[u8], w: &[u8]| b.windows(w.len()).filter(|x| *x == w).count();
    let hub = format!("{}\\LGHUB\\settings.db", c.localdata);
    if let (Ok(b), Ok(m)) = (fs::read(&hub), fs::metadata(&hub)) {
        let (moves, held) = (count(&b, b"MoveMouseRelative"), count(&b, b"IsMouseButtonPressed"));
        rows.push(row!["Logitech G HUB", hub, fmt(m.last_write_time()), format!("mouse-move commands: {moves}, button-held checks: {held}")]);
        if moves > 0 {
            o.add(Medium, CHECK, "A Logitech G HUB script moves the mouse by itself", format!("{moves} mouse-move command(s){} in {hub}. No-recoil macros are written this way. Deleted scripts can leave such text behind too.", if held > 0 { " together with a check for a held mouse button" } else { "" }), m.last_write_time());
        }
    }
    for (_, p, m) in files_with(format!("{}\\Logitech\\Logitech Gaming Software\\profiles", c.localdata), ".xml") {
        if fs::read(&p).is_ok_and(|b| count(&b, b"MoveMouseRelative") > 0) {
            o.add(Medium, CHECK, "A Logitech Gaming Software script moves the mouse by itself", p.to_string_lossy(), m.last_write_time());
            rows.push(row!["Logitech Gaming Software", p.to_string_lossy(), fmt(m.last_write_time()), "contains mouse-move commands"]);
        }
    }
    let mut q = VecDeque::from([(PathBuf::from(format!("{}\\Razer\\Synapse3\\Accounts", c.progdata)), 0)]);
    let mut razer = 0;
    while let Some((d, depth)) = q.pop_front() {
        for (_, p, m) in list(&d) {
            let shown = p.to_string_lossy().into_owned();
            if m.is_dir() {
                if depth < 6 {
                    q.push_back((p, depth + 1));
                }
            } else if shown.to_lowercase().contains("\\macros\\") && razer < 200 {
                razer += 1;
                let recent = m.last_write_time() >= c.since;
                if recent {
                    o.add(Info, CHECK, "A Razer Synapse macro was changed in the scan window", &shown[..], m.last_write_time());
                }
                rows.push(row!["Razer Synapse", shown, fmt(m.last_write_time()), if recent { "changed in the scan window" } else { "" }]);
            }
        }
    }
    // Other mouse software. What a macro does is not readable there, so only its time is given.
    let (pf86, r, l) = (env("ProgramFiles(x86)"), &c.roaming, &c.localdata);
    let mut mice: Vec<(&str, String)> = vec![("Bloody", format!("{pf86}\\Bloody7\\Bloody7\\UserLog")), ("Bloody", format!("{pf86}\\Bloody7\\Bloody7\\Data")), ("Glorious", format!("{l}\\BY-COMBO2")), ("Glorious", format!("{r}\\BY-COMBO2")),
        ("ROCCAT", format!("{r}\\ROCCAT\\SWARM\\macro")), ("Corsair iCUE", format!("{r}\\Corsair\\CUE5\\profiles")), ("Corsair iCUE", format!("{r}\\Corsair\\CUE4\\profiles")), ("SteelSeries", format!("{}\\SteelSeries\\SteelSeries Engine 3\\db", c.progdata)),
        ("Xenon200", format!("{pf86}\\Xenon200\\Configs")), ("Asus", format!("{}\\ASUS\\ROG\\ROG Armoury\\common", c.documents)), ("Motospeed", format!("{pf86}\\MotoSpeed Gaming Mouse")), ("Blackweb", format!("{}\\Blackweb Gaming AP\\config", c.sysdrive)),
        ("Cooler Master", format!("{pf86}\\CoolerMaster\\MasterPlus\\macro")), ("Mars Gaming", format!("{pf86}\\MARSGAMING\\MMGX\\modules\\macro")), ("Krom", format!("{l}\\VirtualStore\\Program Files (x86)\\KROM KOLT\\Config")), ("Noganet", format!("{}\\AYAX GamingMouse", env("ProgramFiles"))),
        ("Bloody", format!("{pf86}\\Bloody7\\Bloody7\\Data\\Mouse\\English\\ScriptsMacros\\GunLib")), ("Alienware", format!("{}\\Alienware\\AlienWare Command Center\\fxmetadata", c.progdata))];
    // Redragon and others name the folder after the mouse.
    for (n, p, _) in list(&c.documents).into_iter().filter(|x| x.0.ends_with(" Gaming Mouse")) {
        o.note(format!("mouse software folder: {n}"));
        mice.push(("Redragon", format!("{}\\MacroDB", p.display())));
    }
    mice.extend(list(&pf86).into_iter().filter(|x| x.0.starts_with("Driver ")).flat_map(|x| ["INI_CN", "INI_EN"].map(|d| ("Kolke", format!("{}\\{d}\\Macro", x.1.display())))));
    for (maker, dir) in mice {
        let newest = Mutex::new((0, String::new()));
        walk(vec![(dir.clone().into(), 3)], Duration::from_secs(3), |_, p, m| {
            if !m.is_dir() {
                let mut n = newest.lock().unwrap();
                if m.last_write_time() > n.0 {
                    *n = (m.last_write_time(), p.to_string_lossy().into_owned());
                }
            }
            true
        });
        let (when, file) = newest.into_inner().unwrap();
        if when > 0 {
            rows.push(row![format!("{maker} mouse software"), file, fmt(when), "last changed file; look for macros in the program itself"]);
        }
    }
    if razer > 0 {
        o.add(Info, CHECK, format!("{razer} Razer Synapse macro file(s) are stored on this PC"), "They are listed in the report section.", 0);
    }
    let running: Vec<(String, &Proc)> = c.procs.iter().filter(|p| p.name.to_lowercase().starts_with("autohotkey") || p.name.to_lowercase().starts_with("autoit3"))
        .map(|p| (script_of(&command_line(p.pid)), p)).collect();
    let mut q: VecDeque<(PathBuf, u32)> = [&c.desktop, &c.downloads, &c.documents].into_iter().filter(|d| !d.is_empty()).map(|d| (d.into(), 3)).collect();
    while let Some((d, left)) = q.pop_front() {
        for (name, p, m) in list(&d) {
            if m.is_dir() {
                if left > 0 && !is_link(&m) && name != "node_modules" {
                    q.push_back((p, left - 1));
                }
                continue;
            }
            let auto_it = ext_of(&name) == ".au3";
            if !(auto_it || ext_of(&name) == ".ahk") || m.len() > 1 << 20 {
                continue;
            }
            let note = macro_note(c.game, &name, &read_text(&p).to_lowercase());
            let shown = p.to_string_lossy();
            let tool = if auto_it { "AutoIt" } else { "AutoHotkey" };
            // One that runs now gets its own finding below.
            if !note.is_empty() && !running.iter().any(|r| r.0.eq_ignore_ascii_case(&shown)) {
                o.add(Medium, CHECK, format!("An {tool} script looks like a game macro"), format!("{shown} ({note})"), m.last_write_time());
            }
            rows.push(row![format!("{tool} script"), shown, fmt(m.last_write_time()), note]);
        }
    }
    for (script, p) in &running {
        let cmd = command_line(p.pid);
        let note = macro_note(c.game, leaf(script), &read_text(script).to_lowercase());
        if note.is_empty() {
            o.add(Info, CHECK, "AutoHotkey or AutoIt is running", &cmd[..], p.started);
        } else {
            o.add(Medium, CHECK, "A script that looks like a game macro is running", format!("{script} ({note})"), p.started);
        }
        rows.push(row!["Script process", cmd, fmt(p.started), ["running now", &note].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join("; ")]);
    }
    o.section("Input macros", &["Source", "Item", "Changed", "Note"], rows);
}
/// The script in the command line of AutoHotkey or AutoIt.
fn script_of(cmd: &str) -> String {
    let low = cmd.to_ascii_lowercase();
    let Some(end) = [".ahk", ".au3"].iter().filter_map(|e| low.rfind(e)).max().map(|i| i + 4) else { return String::new() };
    // Up to the opening quote, or without quotes from the last drive letter on.
    let from = if cmd[end..].starts_with('"') { cmd[..end].rfind('"').map(|i| i + 1) } else { cmd[..end].rfind(":\\").and_then(|i| i.checked_sub(1)) };
    from.and_then(|i| cmd.get(i..end)).unwrap_or("").to_string()
}
/// Why a script looks like a game macro: by its name and by what it does. Empty when it does not. The text must be lower case.
fn macro_note(g: sigs::Game, name: &str, t: &str) -> String {
    let name = name.to_lowercase();
    let list = |v: &[&'static str], t: &str| v.iter().find(|w| t.contains(**w)).copied();
    let any = |v: &[&'static str]| list(v, t);
    let moves = any(&["mouse_event", "mousemove", "mouseclick", "click"]).is_some();
    let flat = t.replace([' ', '"'], "");
    let held = ["getkeystate(lbutton", "getkeystate(rbutton", "lbutton::", "rbutton::", "_ispressed(01", "_ispressed(02"].iter().any(|w| flat.contains(w));
    const BOTH: &[&str] = &["trigger bot", "triggerbot", "aimbot", "aim bot", "aim assist", "aimassist", "aimlock", "autofire", "auto fire", "rapidfire", "rapid fire", "pixelsearch", "pixelgetcolor"];
    let own: &[&str] = match g {
        sigs::Game::Cs => &["recoil", "bhop", "bunny", "csgo", "cs2", "counter-strike", "counter strike", "autoshoot", "autostrafe"],
        sigs::Game::Minecraft => &["minecraft", "javaw", "autoclick", "auto click", "jitter", "butterfly", "crystal"],
    };
    let mut notes = vec![];
    if let Some(w) = list(BOTH, &name).or_else(|| list(own, &name)) {
        notes.push(format!("its name holds '{w}'"));
    }
    if let Some(w) = any(BOTH).or_else(|| any(own)) {
        notes.push(format!("mentions '{w}'"));
    }
    if moves && held {
        notes.push("moves or clicks the mouse while a mouse button is held".into());
    }
    notes.join("; ")
}

pub fn event_logs(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Event logs";
    let week = newer_than(7 * DAY);
    match events("System", &format!("EventID=104 and {week}"), 200, false) {
        Err(e) => o.skip(CHECK, format!("The System log could not be read. ({e})")),
        Ok(ev) => {
            for e in ev {
                o.add(Medium, CHECK, "An event log was cleared", format!("{} log, by {}", e.get("Channel"), e.get("SubjectUserName")), e.when);
            }
        }
    }
    for e in events("Application", &format!("EventID=3079 and {week}"), 200, false).unwrap_or_default() {
        o.add(Medium, CHECK, "Event 3079 was logged (the file change journal was deleted)", e.data.iter().map(|d| d.1.as_str()).collect::<Vec<_>>().join(" "), e.when);
    }
    if c.admin {
        for e in events("Security", &format!("EventID=1102 and {week}"), 200, false).unwrap_or_default() {
            o.add(Medium, CHECK, "The Security audit log was cleared", format!("By {}", e.get("SubjectUserName")), e.when);
        }
    } else {
        o.skip("Event logs (Security)", "Needs administrator rights.");
    }
    let (mut wakes, mut last_wake) = (0, 0);
    for e in events("System", &format!("Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=1 and {week}"), 500, false).unwrap_or_default() {
        // The order of the fields differs between Windows versions, so they are read by name.
        let (new, old) = (parse_utc(e.get("NewTime")), parse_utc(e.get("OldTime")));
        if new == 0 || old == 0 || new.abs_diff(old) < 5 * MIN {
            continue;
        }
        let by = c.device_path(e.get("ProcessName"));
        let pid = e.get("ProcessID");
        let service = leaf(&by).eq_ignore_ascii_case("svchost.exe");
        // After sleep, hibernation or a restart, Windows itself (process 4) moves the clock forward.
        if !service && pid == "4" && new > old {
            wakes += 1;
            last_wake = last_wake.max(e.when);
            continue;
        }
        let who = if !by.is_empty() { by } else if pid == "4" { "Windows itself (process 4)".into() } else { format!("process {pid}") };
        o.add(if service { Info } else { Medium }, CHECK, format!("System clock was changed by {} minutes", new.abs_diff(old) / MIN), format!("From {} to {} by {who}", fmt(old), fmt(new)), e.when);
    }
    if wakes > 0 {
        o.add(Info, CHECK, format!("Windows moved the clock forward by itself {wakes} time(s) in 7 days"), "It does this after sleep, hibernation or a restart. It is not a person changing the clock.", last_wake);
    }
    if let Some(e) = events("System", "", 1, true).unwrap_or_default().first().filter(|e| e.when >= c.since && c.installed < c.since) {
        o.add(Medium, CHECK, "The System event log has no entries older than the scan window", "The log was probably cleared.", e.when);
    }
}

pub fn tracking(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Tracking services";
    let mut rows = vec![];
    for (n, role) in [("SysMain", "writes Prefetch"), ("DPS", "Diagnostic Policy Service"), ("PcaSvc", "Program Compatibility Assistant"), ("EventLog", "Windows Event Log"), ("Dnscache", "DNS Client"), ("DiagTrack", "Connected User Experiences and Telemetry")] {
        let Some(s) = c.services.iter().find(|s| s.name.eq_ignore_ascii_case(n)) else { continue };
        let started = if s.pid > 0 { c.proc_by_pid(s.pid).map_or(0, |p| p.started) } else { 0 };
        let mode = start_mode(n);
        rows.push(row![n, role, s.state_name(), mode, fmt(started)]);
        if s.state != 4 {
            // PcaSvc is started on demand on current Windows versions, so only a disabled one counts.
            let quiet = n == "DiagTrack" || (n == "PcaSvc" && !mode.to_lowercase().contains("disabled"));
            o.add(if quiet { Info } else { Medium }, CHECK, format!("Service {n} is not running"), format!("{role}; state {}, start mode {mode}. Stopping it prevents Windows from recording program activity.", s.state_name()), 0);
        } else if started > c.boot + 15 * MIN && c.boot > 0 {
            // Windows starts and stops the other ones by itself when it needs them.
            let l = if has(&["SysMain", "DPS", "EventLog"], n) { Medium } else { Info };
            o.add(l, CHECK, format!("Service {n} was restarted after boot"), format!("{role}; boot was at {}. A restart drops what the service held in memory.", fmt(c.boot)), started);
        }
    }
    if let Some(s) = c.services.iter().find(|s| s.name.eq_ignore_ascii_case("bam")) {
        rows.push(row!["bam", "Background Activity Moderator driver", s.state_name(), start_mode("bam"), ""]);
        if s.state != 4 {
            o.add(Medium, CHECK, "The BAM driver is not running", "BAM records which programs ran. It is on by default.", 0);
        }
    }
    o.section("Tracking services", &["Service", "Role", "State", "StartMode", "ProcessStarted"], rows);
}

pub fn drivers(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Kernel drivers";
    let mut rows = vec![];
    for d in c.services.iter().filter(|s| s.driver && s.state == 4) {
        let raw = reg_str(HKLM, &format!("SYSTEM\\CurrentControlSet\\Services\\{}", d.name), "ImagePath");
        if raw.is_empty() {
            continue;
        }
        let p = raw.strip_prefix("\\??\\").unwrap_or(&raw).to_string();
        let low = p.to_lowercase();
        let p = if low.starts_with("\\systemroot\\") { format!("{}{}", c.windir, &p[11..]) } else if low.starts_with("system32\\") { format!("{}\\{p}", c.windir) } else { p };
        let hit = test_name(&p);
        let name = leaf(&p).to_lowercase();
        let weak = has(sigs::DRIVERS, &name);
        let common = has(sigs::DRIVERS_COMMON, &name);
        if hit.is_none() && !weak && !common && c.in_windows(&p) {
            continue;
        }
        let s = c.sig(&p);
        rows.push(row![d.name, p, s.status, s.signer]);
        match hit {
            Some(h) if h.level == High => o.add(High, CHECK, matches("Running driver", &h), &p[..], 0),
            _ if weak => o.add(Medium, CHECK, "A driver used by driver mappers or Cheat Engine is loaded", &p[..], 0),
            _ if common => o.add(Info, CHECK, "A signed driver with known holes is loaded", format!("{p} [signed: {}]. Cheats abuse this kind of driver, but it also comes with mainboard, lighting and overclocking tools.", s.signer), 0),
            _ if !s.known() => o.add(Medium, CHECK, "Running driver outside the Windows folder without a valid signature", format!("{p} (signature: {})", s.status), 0),
            _ => {}
        }
    }
    o.section("Running drivers outside the Windows folder, plus name matches", &["Driver", "Path", "Signature", "Signer"], rows);
}

pub fn defender(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Microsoft Defender";
    let running = c.services.iter().any(|s| s.name.eq_ignore_ascii_case("WinDefend") && s.state == 4);
    let off = ["SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection"]
        .iter().any(|k| reg_num(HKLM, k, "DisableRealtimeMonitoring") == Some(1));
    if !running || off {
        o.add(Info, CHECK, "Defender real-time protection is off", "Normal if another antivirus is installed; cheat loaders also ask for it to be turned off.", 0);
    }
    if !c.admin {
        return o.skip("Microsoft Defender exclusions", "Needs administrator rights.");
    }
    let (mut rows, mut read) = (vec![], false);
    let mut seen = HashSet::new();
    for root in ["SOFTWARE\\Microsoft\\Windows Defender\\Exclusions", "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions"] {
        for kind in ["Paths", "Processes", "Extensions"] {
            let Some(k) = Key::open(HKLM, &format!("{root}\\{kind}")) else { continue };
            read = true;
            for (v, _, _) in k.values() {
                if v.is_empty() || !seen.insert(format!("{kind}|{v}").to_lowercase()) {
                    continue;
                }
                let line = format!("{kind}: {v}");
                match test_name(&v) {
                    Some(h) if h.level == High => o.add(High, CHECK, matches("Defender exclusion", &h), line, 0),
                    _ => {
                        let low = v.trim_end_matches(['\\', '*']).to_lowercase();
                        let wide = low.len() <= 2 || low == "c:\\users" || [&c.profile, &c.desktop, &c.downloads, &c.documents, &c.temp, &c.roaming, &c.localdata].iter().any(|d| d.eq_ignore_ascii_case(&low))
                            || (kind == "Extensions" && has(&["exe", ".exe", "dll", ".dll", "sys", ".sys"], &low)) || (sigs::is_program(&low) && c.loose(&low) && !c.sig(&v).known());
                        let l = if wide { Medium } else { Info };
                        o.add(l, CHECK, "Defender exclusion is set", format!("{line}{}", if wide { ". This covers the places where downloaded programs land." } else { "" }), 0)
                    }
                }
                rows.push(row![kind, v]);
            }
        }
    }
    if !read {
        o.skip("Microsoft Defender exclusions", "The stored list could not be read.");
    }
    o.section("Microsoft Defender exclusions", &["Kind", "Value"], rows);
}

/// Names the maker left in a program: version details, and where the project was on the maker's disk.
fn file_labels(b: &[u8]) -> Vec<(&'static str, String)> {
    let mut out = vec![];
    for key in ["ProductName", "OriginalFilename", "InternalName", "FileDescription", "CompanyName"] {
        let k: Vec<u8> = key.encode_utf16().flat_map(|c| c.to_le_bytes()).chain([0, 0]).collect();
        if let Some(i) = b.windows(k.len()).position(|w| w == k) {
            let mut at = i + k.len();
            while at + 1 < b.len() && at < i + k.len() + 4 && b[at] == 0 && b[at + 1] == 0 {
                at += 2;
            }
            let text = utf16_bytes(&b[at..(at + 240).min(b.len())]);
            if !text.is_empty() && !text.contains(char::is_control) {
                out.push((match key { "ProductName" => "product name", "OriginalFilename" => "original file name", "InternalName" => "internal name", "FileDescription" => "description", _ => "company" }, text));
            }
        }
    }
    let mut from = 0;
    while let Some(i) = b[from..].windows(4).position(|w| w == b"RSDS").map(|i| i + from) {
        from = i + 4;
        let Some(tail) = b.get(i + 24..(i + 24 + 300).min(b.len())) else { break };
        let n = tail.iter().position(|c| *c == 0).unwrap_or(0);
        if n > 4 && tail[..n].to_ascii_lowercase().ends_with(b".pdb") {
            out.push(("project path", String::from_utf8_lossy(&tail[..n]).into_owned()));
            break;
        }
    }
    out
}
/// Lower-case text that only this scanner's own lists hold together.
pub fn scanner_copy(b: &[u8]) -> bool {
    ["hazedumper", "sharpmonoinjector", "stringcleaner", "ilikefeet", "tracecleaner", "engineowning"].iter().filter(|w| b.windows(w.len()).any(|x| x == w.as_bytes())).count() >= 3
}

/// Up to version 2.4 this scanner was called SSCheck.
pub fn own_name(low: &str) -> bool {
    low.starts_with("ss-rice") || low.starts_with("sscheck")
}
fn own_copy(path: &str) -> bool {
    let small = std::fs::metadata(path).is_ok_and(|m| m.len() < 20 << 20);
    small && std::fs::read(path).is_ok_and(|b| scanner_copy(&b.to_ascii_lowercase()))
}

pub fn dns(_c: &Ctx, o: &mut Out) {
    let Some(names) = dns_cache() else { return o.skip("DNS cache", "The DNS cache could not be read.") };
    o.note(format!("{} names in the cache", names.len()));
    let mut rows = vec![];
    for n in names {
        if let Some(w) = sigs::domain_hit(&n) {
            o.add(Medium, "DNS cache", format!("This PC recently looked up a domain matching '{w}'"), &n[..], 0);
            rows.push(row![n, w]);
        } else if let Some(w) = sigs::domain_info(&n) {
            o.add(Info, "DNS cache", "This PC recently looked up a cheat forum or shop", &n[..], 0);
            rows.push(row![n, w]);
        }
    }
    o.section("DNS cache matches", &["Domain", "Match"], rows);
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn targets() {
        assert_eq!(command_target("\"C:\\a b\\c.exe\" -x"), "C:\\a b\\c.exe");
        assert_eq!(command_target("C:\\a b\\c.exe --run x.exe"), "C:\\a b\\c.exe");
        assert_eq!(command_target("rundll32 x"), "rundll32");
    }
    #[test]
    fn macro_scripts() {
        use sigs::Game::*;
        assert_eq!(script_of("\"C:\\Program Files\\AutoHotkey\\AutoHotkeyU64.exe\" \"C:\\a b\\bhop.ahk\""), "C:\\a b\\bhop.ahk");
        assert_eq!(script_of("C:\\x\\AutoHotkey.exe /restart C:\\a b\\x.ahk 5"), "C:\\a b\\x.ahk");
        assert_eq!(script_of("AutoHotkey.exe"), "");
        // A script without a telling word inside, known by its name. Not in a Minecraft scan.
        let jump = "~*space::\nwhile getkeystate(\"space\", \"p\") {\nsend {space}\n}";
        assert!(macro_note(Cs, "BHop.ahk", jump).contains("bhop") && macro_note(Minecraft, "bhop.ahk", jump).is_empty());
        assert!(macro_note(Cs, "volume.ahk", "f1::send {volume_up}").is_empty());
    }
    #[test]
    fn wipe_commands() {
        for l in ["fsutil usn deletejournal /d c:", "wevtutil cl System", "del C:\\Windows\\Prefetch\\*.pf", "sc stop dps", "Stop-Service sysmain", "cipher /w:C"] {
            assert!(wipes(l), "{l}");
        }
        for l in ["cd prefetch", "net stop spooler", "git clone x", "ls del"] {
            assert!(!wipes(l), "{l}");
        }
    }
    #[test]
    fn vdf_reading() {
        let t = "\"users\"{\"76561198000000001\"\n{\n\"PersonaName\" \"A { b\"\n\"timestamp\"\t\t\"1766000000\"\n}}";
        assert_eq!(vdf(t, "Timestamp").as_deref(), Some("1766000000"));
        let t = "\"730\"\n{ \"LastPlayed\" \"5\" \"x\" { \"y\" \"1\" } }";
        assert_eq!(vdf_blocks(t, "730").len(), 1);
    }
    #[test]
    fn knows_its_own_copies() {
        let dir = std::env::temp_dir().join("ss-rice-own-copy-test");
        std::fs::create_dir_all(&dir).unwrap();
        let (own, other) = (dir.join("renamed.exe"), dir.join("sscheck.exe"));
        std::fs::write(&own, b"MZ..HazeDumper..SharpMonoInjector..StringCleaner").unwrap();
        std::fs::write(&other, b"MZ..aimbot..HazeDumper").unwrap();
        let got = (own_copy(own.to_str().unwrap()), own_copy(other.to_str().unwrap()));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(got, (true, false));
    }
    #[test]
    fn weak_names_need_a_second_sign() {
        let c = Ctx::new(&Options { hours: 24, ..Default::default() });
        let level = |p: String| test_name(&p).map(|h| c.resolve(&h, &p).0);
        // Gone from Downloads: worth a question. The same word in a vendor folder, an installer or a tool: not.
        assert!(level(format!("{}\\no such Loader.exe", c.downloads)) == None);
        assert!(level(format!("{}\\Loader (77).exe", c.downloads)) == Some(Medium));
        assert!(level(format!("{}\\Vendor\\bin\\loader.exe", c.localdata)) == Some(Info));
        assert!(level(format!("{}\\loader-setup.exe", c.downloads)) == Some(Info));
        assert!(level("C:\\(folder no longer exists)\\safe_x64_injector.exe".into()) == Some(Info));
        assert!(level("C:\\(folder no longer exists)\\neverlose.exe".into()) == Some(High));
        assert!(level("loader.exe".into()) == Some(Info));
        assert!(level("csgo_external.exe".into()) == Some(Medium));
        // Projects and compilers, but never the shared folders themselves.
        let t = std::env::temp_dir().join("ss-rice-dev-test");
        fs::create_dir_all(t.join("a\\b")).unwrap();
        fs::write(t.join("Cargo.toml"), "").unwrap();
        let shown = t.to_string_lossy().into_owned();
        assert!(c.dev(&format!("{shown}\\a\\b\\x.exe")));
        assert!(!c.dev(&format!("{}\\x.exe", c.downloads)));
        fs::remove_dir_all(t).unwrap();
        assert!(c.ordinary(&format!("{}\\rustdesk-1.5.5-x86_64.exe", c.downloads)) && !c.ordinary(&format!("{}\\qwert.exe", c.downloads)));
    }
    #[test]
    fn maker_labels() {
        let mut b = vec![1u8; 40];
        for s in ["ProductName", "", "Neverlose", ""] {
            b.extend(s.encode_utf16().flat_map(|c| c.to_le_bytes()));
            b.extend([0, 0]);
        }
        b.extend(b"RSDS");
        b.extend([7u8; 20]);
        b.extend(b"C:\\dev\\csgo-cheat\\x.pdb\0");
        let l = file_labels(&b);
        assert!(l.contains(&("product name", "Neverlose".into())) && l.contains(&("project path", "C:\\dev\\csgo-cheat\\x.pdb".into())), "{l:?}");
    }
    #[test]
    fn times() {
        let t = parse_utc("2026-12-22 00:34:01.500");
        assert_eq!(t % SEC, SEC / 2);
        assert_eq!(parse_utc("1970-01-01T00:00:00Z"), 0);
        assert_eq!(parse_utc("2000-01-01T00:00:00Z"), from_unix(946684800));
        assert_eq!(parse_utc("garbage"), 0);
    }
}
