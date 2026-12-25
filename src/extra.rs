// Checks added in 2.2: what unsigned programs hold in memory, file dialogs and the taskbar, crash reports,
// installed drivers, and hardware used for cheating.
use crate::checks::{has, list, newest_first, quiet, read_text, steam_dir, yes, Rows, EXPLORER};
use crate::native::*;
use crate::row;
use crate::scan::*;
use crate::sigs::{self, ext_of, leaf, test_name, Level::*};
use crate::texts::{judge_file, Reader};
use crate::win::*;
use std::collections::{BTreeMap, HashSet};
use std::os::windows::fs::MetadataExt;
use std::time::Duration;

/// Packed cheats hide their text on disk but need it in memory, whatever the program is called.
pub fn program_memory(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Memory of unsigned programs";
    const MAX: usize = 40;
    let me = std::process::id();
    let mut todo: Vec<&Proc> = c.procs.iter().filter(|p| p.pid != me && rooted(&p.path) && !c.in_windows(&p.path) && !c.sig(&p.path).known()).collect();
    // The ones in download folders first, then the newest; compiler output last.
    todo.sort_by_key(|p| (c.dev(&p.path), !c.loose(&p.path), std::cmp::Reverse(p.started)));
    if todo.len() > MAX {
        o.skip(CHECK, format!("{} unsigned programs are running; the {MAX} most interesting ones were read.", todo.len()));
        todo.truncate(MAX);
    }
    let own: &[&str] = &["sharpmonoinjector", "ilikefeet", "stringcleaner"];
    let [a, b, d, e] = sigs::groups();
    let cs = |v: &'static [&'static str]| if c.game == sigs::Game::Cs { v } else { &[] };
    let groups = [a, b, d, e, own, cs(crate::texts::NAMES), cs(sigs::SERVER_SIDE)];
    let words: Vec<&str> = groups.concat();
    let finder = Words::new(&words);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results = std::sync::Mutex::new(vec![]);
    std::thread::scope(|s| {
        for _ in 0..todo.len().min(4) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(p) = todo.get(i) else { break };
                let r = words_in_process(p.pid, &finder, Duration::from_secs(6), 400 << 20);
                results.lock().unwrap().push((i, r));
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort_by_key(|r| r.0);
    let (mut rows, mut closed) = (vec![], 0);
    for (i, r) in results {
        let p = todo[i];
        let Ok((found, whole)) = r else {
            closed += 1;
            continue;
        };
        let mut at = 0;
        let f: Vec<Vec<&str>> = groups.iter().map(|g| {
            let v = (at..at + g.len()).filter(|i| found[*i]).map(|i| words[i]).collect();
            at += g.len();
            v
        }).collect();
        let (off, inter, feat, targ) = (&f[0], &f[1], &f[2], &f[3]);
        let note = if whole { "" } else { "only partly read" };
        if f[4].len() == own.len() {
            rows.push(row![p.path, p.pid, fmt(p.started), "another copy of this scanner"]);
            continue;
        }
        // Another scanner names many cheats, and a program for server plugins holds all names of the engine.
        let (scanner, server) = (f[5].len() >= 4, !f[6].is_empty());
        let show = |v: &[&str]| v.iter().take(6).copied().collect::<Vec<_>>().join(", ");
        // A chat or browser may show a few of these words, so it takes more of them than in a file.
        // The names with "m_" are the game's own; programs that read demos hold them too.
        let dw = off.iter().filter(|w| w.starts_with("dw")).count();
        let (level, why) = if off.len() >= 4 && dw >= 2 {
            (Some(High), format!("CS memory offset names ({})", show(off)))
        } else if inter.len() >= 3 && feat.len() >= 2 && !server {
            (Some(High), format!("engine interfaces ({}) and cheat features ({})", show(inter), show(feat)))
        } else if !targ.is_empty() && feat.len() >= 5 {
            (Some(High), format!("the game's name ({}) and cheat features ({})", show(targ), show(feat)))
        } else if dw >= 2 || (!targ.is_empty() && feat.len() >= 3) {
            (Some(Medium), format!("words from cheats ({})", show(&[off.clone(), feat.clone()].concat())))
        } else {
            (None, show(&[off.clone(), inter.clone(), feat.clone()].concat()))
        };
        if let Some(l) = level.map(|l| if scanner { Medium } else { l }) {
            o.add(l, CHECK, "A running unsigned program holds cheat-related text in memory", format!("{} (PID {}): {why}", p.path, p.pid), p.started);
        }
        rows.push(row![p.path, p.pid, fmt(p.started), [why.as_str(), note].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join("; ")]);
    }
    if closed > 0 {
        o.skip(CHECK, format!("{closed} unsigned program(s) could not be opened{}.", if c.admin { "" } else { "; run as administrator to cover them" }));
    }
    o.section("Memory of unsigned programs that are running", &["Program", "PID", "Started", "Found"], rows);
}

/// Files picked in Open/Save windows (an injector asks for its DLL that way), and programs used from the taskbar.
pub fn dialogs(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "File dialogs and taskbar records";
    let mut rows: Rows = vec![];
    let mut plain = vec![];
    if let Some(k) = Key::open(HKCU, &format!("{EXPLORER}\\ComDlg32\\OpenSavePidlMRU")) {
        for e in ["dll", "exe", "sys", "zip", "rar", "7z", "lua", "ahk"] {
            for (n, kind, d) in k.sub(e).map(|k| k.values()).unwrap_or_default() {
                if n == "MRUListEx" || kind != 3 {
                    continue;
                }
                let p = id_list_name(&d);
                if p.is_empty() {
                    continue;
                }
                let gone = c.gone(&p);
                let mut state = if rooted(&p) { if gone { "gone" } else { "still there" } } else { "folder not recorded" };
                if let Some(h) = test_name(&p) {
                    let (l, s) = c.resolve(&h, &p);
                    o.add(l, CHECK, matches("File picked in an Open or Save window", &h), format!("{p}{s}{}", gone_text(gone)), 0);
                } else if e == "dll" && !c.dev(&p) && !c.system_area(&p) && (!rooted(&p) || gone || !c.sig(&p).known()) {
                    state = if gone { "gone" } else { "unsigned or folder not recorded" };
                    plain.push(p.clone());
                }
                rows.push(row![format!(".{e}"), p, state]);
            }
        }
    }
    quiet(o, CHECK, "DLL file(s) were picked in an Open or Save window", plain, "Injectors ask for their DLL this way, but so do modding and developer tools. Windows keeps no time for these.");
    o.section("File dialogs: programs, archives and scripts picked in Open or Save windows", &["Type", "File", "State"], rows);

    // Program names from the taskbar, the last used dialogs, "run as administrator" settings and the memory leak watcher.
    let mut found: Vec<(&str, String)> = vec![];
    for (n, _, d) in Key::open(HKCU, &format!("{EXPLORER}\\ComDlg32\\LastVisitedPidlMRU")).map(|k| k.values()).unwrap_or_default() {
        if n != "MRUListEx" {
            found.push(("Program that opened a file window", utf16_bytes(&d)));
        }
    }
    for s in ["AppSwitched", "AppLaunch", "ShowJumpView", "AppBadgeUpdated"] {
        for (n, _, _) in Key::open(HKCU, &format!("{EXPLORER}\\FeatureUsage\\{s}")).map(|k| k.values()).unwrap_or_default() {
            found.push(("Program used from the taskbar", crate::checks::known_path(&n)));
        }
    }
    for root in [HKCU, HKLM] {
        for (n, _, _) in Key::open(root, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers").map(|k| k.values()).unwrap_or_default() {
            found.push(("Program with compatibility or administrator settings", n));
        }
    }
    for n in Key::open(HKLM, "SOFTWARE\\Microsoft\\RADAR\\HeapLeakDetection\\DiagnosedApplications").map(|k| k.subkeys()).unwrap_or_default() {
        found.push(("Program watched for memory leaks", n));
    }
    let (mut rows, mut seen) = (vec![], HashSet::new());
    for (src, n) in found {
        if n.is_empty() || !seen.insert(format!("{src}|{n}").to_lowercase()) {
            continue;
        }
        c.trace(&n);
        let gone = c.gone(&n);
        let hit = test_name(&n);
        if let Some(h) = &hit {
            let (l, s) = c.resolve(h, &n);
            o.add(l, CHECK, matches(src, h), format!("{n}{s}{}", gone_text(gone)), 0);
        }
        if hit.is_some() || (gone && !c.dev(&n)) {
            rows.push(row![src, n, yes(!gone), hit.map_or(String::new(), |h| h.word)]);
        }
    }
    o.section("Taskbar and dialog records: programs that are gone, plus name matches", &["Source", "Program", "FileExists", "Match"], rows);
}

/// Windows writes a report when a program crashes. For the game it lists every module that was loaded, so a cheat that
/// made the game crash is named there long after it was removed.
pub fn crashes(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Crash reports";
    let steam = steam_dir();
    let game = |n: &str| has(&["csgo.exe", "cs2.exe"], &leaf(n).to_lowercase());
    // Modules that belong to nobody in particular: in Windows, in Steam, or in the game folder of any library.
    let normal = |p: &str| c.in_windows(p) || starts(p, &steam) || p.to_lowercase().contains("\\steamapps\\common\\");
    let mut mods: BTreeMap<String, (String, usize, Ft)> = BTreeMap::new();
    let (mut other, mut reports) = (vec![], 0);
    for base in [&c.progdata, &c.localdata] {
        for d in ["ReportArchive", "ReportQueue"] {
            for (name, path, m) in list(format!("{base}\\Microsoft\\Windows\\WER\\{d}")) {
                if !m.is_dir() || !(name.starts_with("AppCrash_") || name.starts_with("AppHang_") || name.starts_with("Critical_") || name.starts_with("NonCritical_")) {
                    continue;
                }
                let text = read_text(path.join("Report.wer"));
                let val = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").trim().to_string();
                let (app, full) = (val("NsAppName="), val("AppPath="));
                let when = sane(val("EventTime=").parse().unwrap_or(0));
                if game(&app) {
                    reports += 1;
                    for l in text.lines().filter(|l| l.starts_with("LoadedModule[")) {
                        let Some((_, p)) = l.split_once('=') else { continue };
                        let p = p.trim();
                        if rooted(p) && !normal(p) {
                            let e = mods.entry(p.to_lowercase()).or_insert((p.into(), 0, 0));
                            e.1 += 1;
                            e.2 = e.2.max(when);
                        }
                    }
                } else if !app.is_empty() || !full.is_empty() {
                    let shown = if full.is_empty() { app } else { full };
                    if let Some(h) = test_name(&shown) {
                        let (l, s) = c.resolve(&h, &shown);
                        o.add(l, CHECK, matches("Program that crashed", &h), format!("{shown}{s}{}", gone_text(c.gone(&shown))), when);
                        other.push(row![fmt(when), shown, h.word]);
                    }
                }
            }
        }
    }
    // The event log keeps the module a crash happened in, also when the report itself was cleaned up.
    let (mut rows, mut nameless, mut last) = (vec![], 0, 0);
    for e in events("Application", "Provider[@Name='Application Error'] and EventID=1000", 1500, false).unwrap_or_default() {
        if !game(e.at(0)) {
            continue;
        }
        // The full path stands near the end; its place differs between Windows versions.
        let module = e.at(3);
        let p = e.data.iter().map(|d| d.1.as_str()).find(|v| rooted(v) && leaf(v).eq_ignore_ascii_case(module)).unwrap_or(module);
        rows.push(row![fmt(e.when), e.at(0), p, e.at(6)]);
        if module.eq_ignore_ascii_case("unknown") || module.is_empty() {
            nameless += 1;
            last = last.max(e.when);
        } else if rooted(p) && !normal(p) {
            let x = mods.entry(p.to_lowercase()).or_insert((p.into(), 0, 0));
            x.1 += 1;
            x.2 = x.2.max(e.when);
        }
    }
    let mut list_ = vec![];
    let reader = Reader::new();
    let text = |p: &str| judge_file(&reader, p);
    for (_, (p, n, when)) in mods {
        let (gone, s) = (c.gone(&p), c.sig(&p));
        let state = if gone { "gone".to_string() } else if s.known() { format!("signed: {}", s.signer) } else { format!("signature: {}", s.status) };
        match test_name(&p) {
            Some(h) if h.level == High => o.add(High, CHECK, matches("File loaded in the game when it crashed", &h), format!("{p} ({state})"), when),
            _ if !gone && !s.known() && text(&p).is_some_and(|t| t.0 == High) => {
                let since = if std::fs::metadata(&p).is_ok_and(|m| m.last_write_time() > when) { " The file was changed after that." } else { "" };
                o.add(High, CHECK, "The game had a cheat loaded when it crashed", format!("{p} ({state}), in {n} report(s). It {}.{since}", text(&p).map_or(String::new(), |t| t.1)), when)
            }
            // Overlays and drivers that were updated or removed also show up as gone, so only odd places count.
            _ if !s.known() && c.loose(&p) && !c.ordinary(&p) => o.add(Medium, CHECK, "The game had a file from a user folder loaded when it crashed", format!("{p} ({state}), in {n} report(s)"), when),
            _ => {}
        }
        list_.push(row![fmt(when), p, n, state]);
    }
    if nameless > 0 {
        o.add(Info, CHECK, format!("The game crashed {nameless} time(s) in memory that belongs to no file"), "Injected code can cause this, and so can an ordinary bug that makes the game jump to a wrong address.", last);
    }
    if reports > 0 {
        o.note(format!("{reports} crash report(s) of the game were read"));
    }
    newest_first(&mut list_);
    o.section("Crash reports: files from outside Windows and Steam loaded in the game", &["LastSeen", "File", "Reports", "State"], list_);
    o.section("Crash reports: game crashes in the event log", &["When", "Game", "Module", "Code"], rows);
    newest_first(&mut other);
    o.section("Crash reports: other programs with a name match", &["When", "Program", "Match"], other);
}

/// The file a service entry points to, as a normal path.
fn image_file(c: &Ctx, raw: &str) -> String {
    let p = expand(raw.trim().trim_start_matches("\\??\\")).replace('/', "\\");
    let p = p.strip_prefix('"').and_then(|x| x.split_once('"')).map_or(p.clone(), |x| x.0.to_string());
    let low = p.to_lowercase();
    if low.starts_with("\\systemroot\\") {
        format!("{}{}", c.windir, &p[11..])
    } else if low.starts_with("system32\\") {
        format!("{}\\{p}", c.windir)
    } else {
        p
    }
}
/// Kernel drivers that were installed from odd places, from the service log and from what is still registered.
pub fn driver_installs(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Driver installs";
    let mut all: Vec<(Ft, String, String, &str)> = vec![];
    match events("System", &format!("Provider[@Name='Service Control Manager'] and EventID=7045 and {}", newer_than(60 * DAY)), 1500, false) {
        Err(e) => o.skip(CHECK, format!("The System log could not be read. ({e})")),
        Ok(ev) => {
            for e in ev {
                all.push((e.when, e.get("ServiceName").into(), image_file(c, e.get("ImagePath")), "installed (event log)"));
            }
        }
    }
    for s in c.services.iter().filter(|s| s.driver && s.state != 4) {
        let raw = reg_str(HKLM, &format!("SYSTEM\\CurrentControlSet\\Services\\{}", s.name), "ImagePath");
        if !raw.is_empty() {
            all.push((0, s.name.clone(), image_file(c, &raw), "registered, not running"));
        }
    }
    let (mut rows, mut seen) = (vec![], HashSet::new());
    for (when, name, p, how) in all {
        let file = leaf(&p).to_lowercase();
        let hit = test_name(&p).or_else(|| test_name(&name));
        let abused = has(sigs::DRIVERS, &file);
        let driver = ext_of(&p) == ".sys";
        // Hardware monitors drop their own signed driver into Temp each time they start.
        let monitor = sigs::DRIVERS_TEMP.iter().any(|w| file.contains(w));
        let odd = driver && !c.system_area(&p) && (c.loose(&p) || starts(&p, &c.profile)) && !monitor && !c.dev(&p);
        if hit.is_none() && !abused && (c.system_area(&p) || !driver) {
            continue;
        }
        if !seen.insert(p.to_lowercase()) {
            continue;
        }
        let gone = c.gone(&p);
        let s = if gone { Default::default() } else { c.sig(&p) };
        rows.push(row![fmt(when), name, p, how, if gone { "gone" } else { s.status }]);
        let line = format!("{name}: {p}, {how}{}", gone_text(gone));
        match hit {
            Some(h) if h.level == High || (h.level == Medium && !h.soft) => o.add(c.resolve(&h, &p).0, CHECK, matches("Driver or service", &h), line, when),
            _ if abused => o.add(Medium, CHECK, "A driver used by driver mappers or Cheat Engine was installed", line, when),
            _ if odd && !s.known() => o.add(Medium, CHECK, "A kernel driver was installed from a user folder", format!("{line}. Real drivers are installed into Windows or Program Files."), when),
            _ => {}
        }
    }
    // Windows notes when it refuses to load a driver from Microsoft's list of abused ones.
    for e in events("Microsoft-Windows-CodeIntegrity/Operational", &format!("(EventID=3023 or EventID=3077) and {}", newer_than(60 * DAY)), 300, false).unwrap_or_default() {
        let Some(p) = e.data.iter().map(|d| d.1.as_str()).find(|v| v.to_lowercase().ends_with(".sys")) else { continue };
        let p = c.device_path(p);
        if seen.insert(format!("blocked|{}", p.to_lowercase())) {
            let l = if has(sigs::DRIVERS, &leaf(&p).to_lowercase()) || (c.loose(&p) && !c.dev(&p)) { Medium } else { Info };
            o.add(l, CHECK, "Windows refused to load a driver", format!("{p}. It is on the list of abused drivers or breaks the signing rules."), e.when);
            rows.push(row![fmt(e.when), "", p, "refused by Windows", ""]);
        }
    }
    newest_first(&mut rows);
    o.section("Driver installs from outside Windows and Program Files, plus name matches", &["When", "Service", "File", "How", "Signature"], rows);
}

/// Cards that read memory from a second PC, and adapters that fake a mouse. Good ones pose as ordinary hardware, so
/// nothing found here means little, and what is found can have another use.
pub fn hardware(_c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Cheat hardware";
    const KNOWN: &[(&str, &str, &str, &str)] = &[
        ("PCI", "VEN_10EE", "A programmable card (Xilinx FPGA) is or was built in", "Cards for reading game memory from a second PC are made from these chips. They are also used in capture, audio and lab hardware. Ask what the card is."),
        ("PCI", "VEN_1172", "A programmable card (Intel/Altera FPGA) is or was built in", "Cards for reading game memory from a second PC can be made from these chips. So is some lab and audio hardware. Ask what the card is."),
        ("USB", "VID_0403&PID_601F", "A fast USB data bridge (FTDI FT601) is or was plugged in", "Cards for reading game memory use this chip to talk to the second PC. Developer boards and some cameras use it too."),
        ("USB", "VID_0403&PID_601E", "A fast USB data bridge (FTDI FT600) is or was plugged in", "Cards for reading game memory use this chip to talk to the second PC. Developer boards and some cameras use it too."),
    ];
    let mut rows = vec![];
    for (bus, id, title, why) in KNOWN {
        let base = format!("SYSTEM\\CurrentControlSet\\Enum\\{bus}");
        let Some(k) = Key::open(HKLM, &base) else { continue };
        for dev in k.subkeys().into_iter().filter(|d| d.to_uppercase().starts_with(id)) {
            for inst in k.sub(&dev).map(|x| x.subkeys()).unwrap_or_default() {
                let full = format!("{bus}\\{dev}\\{inst}");
                let name = reg_str(HKLM, &format!("{base}\\{dev}\\{inst}"), "FriendlyName");
                let name = if name.is_empty() { reg_str(HKLM, &format!("{base}\\{dev}\\{inst}"), "DeviceDesc") } else { name };
                let name = name.rsplit(';').next().unwrap_or("").to_string();
                let here = device_present(&full);
                o.add(Info, CHECK, *title, format!("{name} ({full}), {}. {why}", if here { "connected now" } else { "not connected now" }), 0);
                rows.push(row![name, full, yes(here)]);
            }
        }
    }
    o.section("Cheat hardware: devices worth asking about", &["Device", "Id", "ConnectedNow"], rows);
}
