// Checks for tricks that hide a cheat from a screenshare: hidden data streams, DLLs that Windows itself is told to load,
// blocked folders, and the lesser known places where Windows remembers folders, searches, commands and programs.
use crate::checks::{cut, has, is_link, known_path, list, newest_first, quiet, roundabout, walk, wipes, yes, Rows, EXPLORER};
use crate::native::*;
use crate::row;
use crate::scan::*;
use crate::sigs::{self, invisible, leaf, parent, test_name, Level::*};
use crate::sqlite::Db;
use crate::win::*;
use crate::zip::Json;
use std::collections::HashSet;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use windows_sys::Win32::Foundation::{LocalFree, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT, SE_REGISTRY_KEY};
use windows_sys::Win32::Security::{GetAce, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::*;

/// Names and sizes of the extra streams of a file or folder.
fn extra_streams(path: &str) -> Vec<(String, u64)> {
    let mut out = vec![];
    unsafe {
        let mut d: WIN32_FIND_STREAM_DATA = std::mem::zeroed();
        let h = FindFirstStreamW(w(path).as_ptr(), FindStreamInfoStandard, &mut d as *mut _ as *mut _, 0);
        if h == INVALID_HANDLE_VALUE {
            return out;
        }
        loop {
            let name = from_w(&d.cStreamName);
            // "::$DATA" is the ordinary content, ":name:$DATA" an extra stream.
            let name = name.strip_suffix(":$DATA").unwrap_or(&name).trim_start_matches(':');
            if !name.is_empty() {
                out.push((name.to_string(), d.StreamSize as u64));
            }
            if out.len() > 50 || FindNextStreamW(h, &mut d as *mut _ as *mut _) == 0 {
                break;
            }
        }
        FindClose(h);
    }
    out
}
/// What a stream holds, by its first bytes.
fn stream_kind(b: &[u8]) -> &'static str {
    let pe = u32_at(b, 0x3C) as usize;
    if b.starts_with(b"MZ") && b.get(pe..pe + 4) == Some(b"PE\0\0") {
        "program"
    } else if b.starts_with(b"PK\x03\x04") || b.starts_with(b"Rar!") || b.starts_with(b"7z\xBC\xAF") {
        "archive"
    } else {
        ""
    }
}
/// A program path with a second colon was started from a stream: C:\notes.txt:cheat.exe
pub fn from_stream(path: &str) -> bool {
    rooted(path) && path[2..].contains(':')
}

pub fn streams(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Hidden data streams";
    let mut roots: Vec<(String, u32)> = [&c.desktop, &c.downloads, &c.documents].iter().map(|d| (d.to_string(), 4)).collect();
    roots.extend([(c.temp.clone(), 1), (c.profile.clone(), 0), (c.roaming.clone(), 1), (c.localdata.clone(), 1), (c.progdata.clone(), 1), (format!("{}\\Users\\Public", c.sysdrive), 2)]);
    roots.extend(c.fixed_drives().filter(|d| d.ntfs).map(|d| (format!("{}\\", d.letter), 0)));
    let found = Mutex::new(vec![]);
    let done = walk(roots.into_iter().map(|r| (r.0.into(), r.1)).collect(), Duration::from_secs(25), |name, path, m| {
        if m.is_dir() && (is_link(m) || has(&["node_modules", ".git", "$Recycle.Bin", "System Volume Information", "target"], name)) {
            return false;
        }
        // Files that only exist in the cloud must not be fetched by looking at them.
        if m.file_attributes() & 0x0044_1000 == 0 {
            let full = path.to_string_lossy();
            for (s, size) in extra_streams(&full) {
                // Written by browsers, Windows and macOS on ordinary files.
                if size < 512 || ["zone.identifier", "smartscreen", "afp_", "com.apple", "com.dropbox", "favicon", "wofcompresseddata", "\u{5}"].iter().any(|x| s.to_lowercase().starts_with(x)) {
                    continue;
                }
                let mut b = [0u8; 1024];
                let n = std::fs::File::open(format!("{full}:{s}")).and_then(|mut f| std::io::Read::read(&mut f, &mut b)).unwrap_or(0);
                found.lock().unwrap().push((format!("{full}:{s}"), size, stream_kind(&b[..n]), m.last_write_time()));
            }
        }
        true
    });
    if !done {
        o.skip(CHECK, "Stopped after 25 seconds; not every folder was looked at.");
    }
    let mut found = found.into_inner().unwrap();
    found.sort();
    let (mut rows, mut plain) = (vec![], vec![]);
    for (p, size, kind, when) in found {
        match kind {
            "program" => o.add(High, CHECK, "A program is hidden inside another file (NTFS data stream)", format!("{p}, {} KB. Explorer shows only the outer file. Nothing ordinary stores programs like this.", size / 1024), when),
            "archive" => o.add(Medium, CHECK, "An archive is hidden inside another file (NTFS data stream)", format!("{p}, {} KB. Explorer shows only the outer file.", size / 1024), when),
            _ if size >= 64 << 10 => plain.push(p.clone()),
            _ => {}
        }
        if rows.len() < 300 {
            rows.push(row![fmt(when), p, size / 1024, kind]);
        }
    }
    quiet(o, CHECK, "file(s) carry a large extra data stream", plain, "It holds neither a program nor an archive. Some backup and photo tools store notes like this.");
    o.section("Hidden data streams on files and folders", &["Changed", "Stream", "SizeKB", "Holds"], rows);
}

/// Accounts that are refused access to a folder or registry key (MACHINE\...) by an explicit rule.
pub fn denied(path: &str) -> usize {
    let mut n = 0;
    unsafe {
        let (mut acl, mut sd): (*mut ACL, *mut core::ffi::c_void) = (std::ptr::null_mut(), std::ptr::null_mut());
        if GetNamedSecurityInfoW(w(path).as_ptr(), if path.starts_with("MACHINE\\") { SE_REGISTRY_KEY } else { SE_FILE_OBJECT }, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), &mut acl, std::ptr::null_mut(), &mut sd) != 0 {
            return 0;
        }
        if !acl.is_null() {
            for i in 0..(*acl).AceCount as u32 {
                let mut ace = std::ptr::null_mut();
                // Type 1: access denied. Rules that only pass on to new files count too.
                if GetAce(acl, i, &mut ace) != 0 && (*(ace as *const ACE_HEADER)).AceType == 1 {
                    n += 1;
                }
            }
        }
        LocalFree(sd);
    }
    n
}
pub fn settings(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Injection settings";
    let mut rows: Rows = vec![];
    // 1. DLLs that Windows loads into every program.
    for (wow, bits) in [("", "64-bit"), ("WOW6432Node\\", "32-bit")] {
        let key = format!("SOFTWARE\\{wow}Microsoft\\Windows NT\\CurrentVersion\\Windows");
        let (list, on) = (reg_str(HKLM, &key, "AppInit_DLLs"), reg_num(HKLM, &key, "LoadAppInit_DLLs") == Some(1));
        for p in list.split([' ', ',']).filter(|p| !p.is_empty()) {
            let p = expand(p);
            let known = rooted(&p) && c.sig(&p).known();
            o.add(if on && !known { Medium } else { Info }, CHECK, "A DLL is set to load into every program with a window (AppInit_DLLs)", format!("{p}, for {bits} programs, {}.", if on { "switched on" } else { "switched off" }), 0);
            rows.push(row!["AppInit_DLLs", p, if known { "signed" } else { "not signed or not found" }]);
        }
    }
    for (n, kind, d) in Key::open(HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls").map(|k| k.values()).unwrap_or_default() {
        let p = expand(&reg_text(kind, &d));
        let known = rooted(&p) && c.sig(&p).known();
        o.add(if known { Info } else { Medium }, CHECK, "A DLL is set to load into every program that starts another one (AppCertDlls)", format!("{n}: {p}"), 0);
        rows.push(row!["AppCertDlls", p, if known { "signed" } else { "not signed or not found" }]);
    }
    // 2. A user entry that takes the place of a Windows component.
    const CLSID: &str = "Software\\Classes\\CLSID";
    for id in Key::open(HKCU, CLSID).map(|k| k.subkeys()).unwrap_or_default() {
        let p = expand(reg_str(HKCU, &format!("{CLSID}\\{id}\\InprocServer32"), "").trim_matches('"'));
        if !rooted(&p) || c.system_area(&p) {
            continue;
        }
        let instead = reg_str(HKLM, &format!("{CLSID}\\{id}\\InprocServer32"), "");
        let (known, gone) = (c.sig(&p).known(), c.gone(&p));
        if let Some(h) = test_name(&p) {
            o.add(c.resolve(&h, &p).0, CHECK, matches("DLL registered for Windows to load", &h), &p[..], 0);
        } else if !instead.is_empty() && !known && !gone {
            o.add(Medium, CHECK, "An unsigned DLL takes the place of a Windows component for this user", format!("{p} is loaded instead of {instead} ({id})."), 0);
        }
        if !known && rows.len() < 200 {
            rows.push(row!["Component registered for this user", p, if gone { "file no longer exists" } else { "not signed" }]);
        }
    }
    // 3. Folders closed on purpose. Windows' own links ("My Music") are closed too, so links are left out.
    let pf = format!("{}\\Prefetch", c.windir);
    let rules = denied(&pf);
    if rules > 0 {
        o.add(Medium, "Blocked folders", "Access to the Prefetch folder is refused by an extra rule", format!("{pf} has {rules} rule(s) that deny access. Windows sets none. Without access it cannot record which programs run."), 0);
        rows.push(row!["Access rule", pf, format!("{rules} deny rule(s)")]);
    }
    for base in [&c.desktop, &c.downloads, &c.documents, &c.roaming, &c.localdata] {
        for (_, p, m) in list(base).into_iter().filter(|x| x.2.is_dir() && !is_link(&x.2)) {
            if std::fs::read_dir(&p).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) {
                let p = p.to_string_lossy();
                let own = [&c.desktop, &c.downloads, &c.documents].contains(&base);
                o.add(if own { Medium } else { Info }, "Blocked folders", "A folder of this user cannot be opened", format!("{p}. Its access rights were changed, so neither Explorer nor this scan can look inside. Ask what it holds."), m.last_write_time());
                rows.push(row!["Folder without access", p, ""]);
            }
        }
    }
    o.section("Injection settings and blocked folders", &["Kind", "Item", "State"], rows);
}

/// Every path in a jump list: they are kept as two-byte text between binary data.
fn paths_in(b: &[u8]) -> Vec<String> {
    let mut out = vec![];
    for start in 0..2 {
        let mut run = String::new();
        for x in b[start.min(b.len())..].chunks_exact(2).chain(std::iter::once(&[0u8, 0][..])) {
            let u = u16::from_le_bytes([x[0], x[1]]);
            match char::from_u32(u as u32).filter(|ch| u >= 0x20 && !"<>|\"*?".contains(*ch) && (u < 0x250 || (0x400..0x530).contains(&u) || u > 0x3000)) {
                Some(ch) => run.push(ch),
                None => {
                    if let Some(i) = run.find(":\\").filter(|i| *i > 0 && run.is_char_boundary(i - 1)) {
                        let p = &run[i - 1..];
                        if rooted(p) && p.len() > 4 {
                            out.push(p.to_string());
                        }
                    }
                    run.clear();
                }
            }
        }
    }
    out
}
pub fn explorer(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Folders, searches and Run dialog";
    let mut rows: Rows = vec![];
    // 1. What was typed.
    for (key, src) in [("RunMRU", "Run dialog"), ("TypedPaths", "Explorer address bar"), ("WordWheelQuery", "Explorer search")] {
        for (n, kind, d) in Key::open(HKCU, &format!("{EXPLORER}\\{key}")).map(|k| k.values()).unwrap_or_default() {
            if n.starts_with("MRUList") {
                continue;
            }
            let t = if kind == 3 { utf16_bytes(&d) } else { reg_text(kind, &d) };
            let t = t.trim_end_matches("\\1").trim().to_string();
            if wipes(&t) {
                o.add(Medium, CHECK, format!("A trace-wiping command was typed into the {src}"), cut(&t, 200), 0);
            } else if roundabout(&t) {
                o.add(Medium, CHECK, format!("A command that starts a program through WMI was typed into the {src}"), cut(&t, 200), 0);
            } else if let Some(h) = test_name(&t).filter(|h| !h.soft) {
                // Somebody searching for a cheat may be a player, or whoever checked this PC before.
                let l = if key == "WordWheelQuery" { Medium.max(h.level) } else { h.level };
                o.add(l, CHECK, matches(&format!("Text typed into the {src}"), &h), cut(&t, 200), 0);
            } else if key != "RunMRU" {
                continue;
            }
            rows.push(row![src, cut(&t, 200), ""]);
        }
    }
    // 2. Folders opened in Explorer. Windows remembers them after they are deleted, also those on USB drives and in archives.
    fn bags(k: &Key, base: &str, depth: u32, out: &mut Vec<String>) {
        if depth > 12 || out.len() > 20000 {
            return;
        }
        for (n, kind, d) in k.values() {
            if kind != 3 || !n.bytes().all(|b| b.is_ascii_digit()) || n.is_empty() {
                continue;
            }
            // Drive entries hold their letter as plain text.
            let part = if d.len() > 6 && d[2] & 0x70 == 0x20 && d.get(4) == Some(&b':') { format!("{}:", d[3] as char) } else { id_list_name(&d) };
            let part = part.trim_end_matches('\\');
            let full = if part.is_empty() { base.to_string() } else if base.is_empty() || (part.len() > 1 && part.as_bytes()[1] == b':') { part.to_string() } else { format!("{base}\\{part}") };
            if !part.is_empty() {
                out.push(full.clone());
            }
            if let Some(s) = k.sub(&n) {
                bags(&s, &full, depth + 1, out);
            }
        }
    }
    let mut folders = vec![];
    if let Some(k) = Key::open(HKCU, "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU") {
        bags(&k, "", 0, &mut folders);
    }
    o.note(format!("{} opened folders on record", folders.len()));
    let mut seen = HashSet::new();
    let (mut away, mut soft) = (vec![], vec![]);
    // One folder is often on record below several starting points: the longest path says most.
    folders.sort_by_key(|p| (!rooted(p), std::cmp::Reverse(p.len())));
    for p in folders {
        // Only the folder itself counts; what lies below it would repeat the match.
        let Some(h) = test_name(&p).filter(|h| leaf(&p).to_lowercase().contains(&h.word)).or_else(|| {
            invisible(&p).then(|| sigs::Hit { level: Medium, word: "invisible characters".into(), soft: false, context: false })
        }) else {
            if rooted(&p) && c.drive_gone(&p) && seen.insert(p.to_lowercase()) && parent(&p).len() <= 3 {
                away.push(p);
            }
            continue;
        };
        if !seen.insert(format!("bag|{}", leaf(&p).to_lowercase())) {
            continue;
        }
        let there = if rooted(&p) { yes(Path::new(&p).exists()) } else { "" };
        if h.soft {
            soft.push(p.clone());
        } else {
            o.add(h.level, CHECK, matches("Folder that was opened in Explorer", &h), format!("{p}{}", if there == "no" { " (no longer exists, or lies on a drive that is not connected)" } else { "" }), 0);
        }
        rows.push(row!["Folder opened in Explorer", p, there]);
    }
    quiet(o, CHECK, "opened folder(s) have a word in their name that is mostly harmless", soft, "Windows keeps no time for these.");
    quiet(o, CHECK, "folder(s) were opened on drives that are not connected now", away, "USB sticks, phones and old drives look like this. Ask about one that was used today.");
    // 3. Files and programs in the jump lists of the taskbar and the start menu.
    let mut n = 0;
    for d in ["AutomaticDestinations", "CustomDestinations"] {
        for (_, p, m) in list(format!("{}\\Microsoft\\Windows\\Recent\\{d}", c.roaming)) {
            let Some(b) = Some(m.len()).filter(|l| *l < 32 << 20).and_then(|_| std::fs::read(&p).ok()) else { continue };
            for p in paths_in(&b) {
                if !seen.insert(format!("jump|{}", p.to_lowercase())) {
                    continue;
                }
                n += 1;
                c.trace(&p);
                if let Some(h) = test_name(&p).filter(|h| !h.soft && (h.level == High || has(sigs::exts(), &sigs::ext_of(&p)))) {
                    let (l, s) = c.resolve(&h, &p);
                    let gone = c.gone(&p);
                    o.add(l, CHECK, matches("File or folder in a jump list", &h), format!("{p}{s}{}", gone_text(gone)), 0);
                    rows.push(row!["Jump list", p, yes(!gone)]);
                }
            }
        }
    }
    o.note(format!("{n} paths in jump lists"));
    o.section("Folders, searches and Run dialog: matches and typed commands", &["Source", "Item", "StillThere"], rows);
}

/// Windows notes which program was in use, and when, for its activity history. Few cleaning tools know this file.
pub fn activity(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Windows activity history";
    let mut all: std::collections::HashMap<String, (Ft, u32)> = Default::default();
    let mut files = 0;
    for (_, p, m) in list(format!("{}\\ConnectedDevicesPlatform", c.localdata)) {
        let p = p.join("ActivitiesCache.db");
        if !m.is_dir() || !p.is_file() {
            continue;
        }
        let db = match Db::open(&p) {
            Ok(d) => d,
            Err(e) => {
                o.skip(CHECK, format!("The activity file could not be read: {e}"));
                continue;
            }
        };
        files += 1;
        for table in ["Activity", "ActivityOperation"] {
            db.table(table, &["AppId", "StartTime", "LastModifiedTime"], |r| {
                let when = from_unix(r[1].int().max(r[2].int()).max(0) as u64);
                let Some(j) = Json::parse(r[0].text()) else { return };
                for a in j.items().iter().filter(|a| has(&["x_exe_path", "windows_win32"], a.get("platform").text())) {
                    let app = known_path(a.get("application").text());
                    if app.to_lowercase().ends_with(".exe") || app.contains('\\') {
                        let e = all.entry(app).or_default();
                        e.0 = e.0.max(sane(when));
                        e.1 += 1;
                    }
                }
            });
        }
    }
    if files == 0 {
        o.skip(CHECK, "This Windows version or account keeps no activity file.");
    }
    o.note(format!("{} programs in the activity history", all.len()));
    let mut rows = vec![];
    for (p, (when, n)) in all {
        c.trace(&p);
        let gone = c.gone(&p);
        if let Some(h) = test_name(&p) {
            let (l, s) = c.resolve(&h, &p);
            o.add(l, CHECK, matches("Program that was in use", &h), format!("{p}{s}{}", gone_text(gone)), when);
        } else if when >= c.since && c.drive_gone(&p) {
            o.add(Medium, CHECK, "A program was used from a drive that is no longer connected", &p[..], when);
        } else if when < c.since {
            continue;
        }
        rows.push(row![fmt(when), p, n, if rooted(&p) { yes(!gone) } else { "" }]);
    }
    newest_first(&mut rows);
    o.section(format!("Windows activity history: programs in use in the last {} h, plus name matches", c.hours), &["LastUsed", "Program", "Records", "FileExists"], rows);
}

pub fn logs(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Script and task logs";
    let (mut rows, mut fetched, mut seen) = (vec![], vec![], HashSet::new());
    let week = newer_than(7 * DAY);
    let mut lines: Vec<(Ft, &str, String)> = vec![];
    for e in events("Microsoft-Windows-PowerShell/Operational", &format!("EventID=4104 and {week}"), 600, false).unwrap_or_default() {
        let t = e.get("ScriptBlockText");
        // Long scripts hold such words for many reasons; a command somebody typed is short.
        if t.len() < 1500 {
            lines.extend(t.lines().map(|l| (e.when, "PowerShell script log", l.to_string())));
        }
    }
    for e in events("Windows PowerShell", &format!("EventID=400 and {week}"), 600, false).unwrap_or_default() {
        for l in e.data.iter().flat_map(|d| d.1.lines()) {
            if let Some(x) = l.trim().strip_prefix("HostApplication=").filter(|x| x.len() < 1500) {
                lines.push((e.when, "PowerShell start log", x.to_string()));
            }
        }
    }
    o.note(format!("{} PowerShell lines read", lines.len()));
    for (when, src, l) in lines {
        let low = l.to_lowercase();
        let run = ["iex", "invoke-expression"].iter().any(|x| low.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-').any(|p| p == *x));
        let net = ["iwr", "irm", "invoke-webrequest", "invoke-restmethod", "downloadstring"].iter().any(|x| low.contains(x));
        let wipe = wipes(&l);
        if !(wipe || run && net) || !seen.insert(low) {
            continue;
        }
        if wipe && rows.len() < 40 {
            o.add(Medium, CHECK, "A trace-wiping command was run in PowerShell", cut(l.trim(), 200), when);
        } else if !wipe {
            fetched.push(cut(l.trim(), 160));
        }
        rows.push(row![fmt(when), src, cut(l.trim(), 300)]);
    }
    quiet(o, CHECK, "PowerShell command(s) ran a script straight from the internet", fetched, "Many installers are started this way. Look at the address: a cheat loader or a trace cleaner started like this leaves no file.");
    // Programs started by the task scheduler. Windows keeps this log only when it is switched on.
    match events("Microsoft-Windows-TaskScheduler/Operational", &format!("(EventID=200 or EventID=141) and {}", newer_than(c.now - c.since)), 1500, false) {
        Err(_) => o.note("The task scheduler log is off or cannot be read."),
        Ok(ev) => {
            for e in ev {
                let task = e.get("TaskName").to_string();
                let p = expand(e.get("ActionName").trim_matches('"'));
                if p.is_empty() {
                    if !task.starts_with("\\Microsoft\\") && !task.is_empty() && seen.insert(task.clone()) {
                        rows.push(row![fmt(e.when), "Scheduled task deleted", task]);
                    }
                    continue;
                }
                if !rooted(&p) || c.system_area(&p) || !seen.insert(p.to_lowercase()) {
                    continue;
                }
                c.trace(&p);
                let gone = c.gone(&p);
                if let Some(h) = test_name(&p) {
                    o.add(c.resolve(&h, &p).0, CHECK, matches("Program started by a scheduled task", &h), format!("{p}{}", gone_text(gone)), e.when);
                } else if gone && c.loose(&p) && !c.ordinary(&p) && !c.dev(&p) {
                    o.add(Medium, CHECK, "A scheduled task started a program that is gone now", format!("{p}, by the task {task}"), e.when);
                }
                rows.push(row![fmt(e.when), "Scheduled task started", format!("{p} ({task})")]);
            }
        }
    }
    newest_first(&mut rows);
    o.section("Script and task logs: wiping, downloads and started programs", &["When", "Source", "What"], rows);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stream_paths() {
        assert!(from_stream("C:\\a\\notes.txt:x.exe") && !from_stream("C:\\a\\x.exe") && !from_stream("notes:x"));
    }
    /// Hides this test program in a text file, the way it is done to hide a cheat, and finds it again.
    #[test]
    fn hidden_stream() {
        let p = std::env::temp_dir().join("ss-rice-stream-test.txt");
        let p = p.to_string_lossy().into_owned();
        std::fs::write(&p, "just notes").unwrap();
        std::fs::write(format!("{p}:x.exe"), std::fs::read(std::env::current_exe().unwrap()).unwrap()).unwrap();
        std::fs::write(format!("{p}:Zone.Identifier"), "[ZoneTransfer]").unwrap();
        let s = extra_streams(&p);
        let b = std::fs::read(format!("{p}:x.exe")).unwrap();
        std::fs::remove_file(&p).unwrap();
        assert!(s.len() == 2 && s.iter().any(|x| x.0 == "x.exe"), "{s:?}");
        assert!(stream_kind(&b) == "program" && stream_kind(b"MZ but no program").is_empty() && stream_kind(b"PK\x03\x04") == "archive");
    }
    #[test]
    fn jump_list_text() {
        let mut b = vec![1u8, 2, 3];
        b.extend("C:\\Games\\x y.exe".encode_utf16().flat_map(|c| c.to_le_bytes()));
        b.extend([0, 0, 9]);
        assert_eq!(paths_in(&b), vec!["C:\\Games\\x y.exe".to_string()]);
    }
}
