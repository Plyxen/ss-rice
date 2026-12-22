// Places Windows and other programs keep names in that a cheater seldom thinks of, and blocked websites of screenshare tools.
use crate::checks::{ODD, cut, has, list, newest_first, quiet, read_text, Rows};
use crate::raw::{self, Ese, Hive};
use crate::row;
use crate::scan::*;
use crate::sigs::{self, ext_of, from_archive, leaf, parent, test_name, Level::*};
use crate::win::*;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- blocked websites
/// Lines of the hosts file: address and name.
fn hosts(text: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    for l in text.lines() {
        let mut parts = l.split('#').next().unwrap_or("").split_whitespace();
        let Some(ip) = parts.next() else { continue };
        out.extend(parts.map(|n| (ip.to_string(), n.trim_end_matches('.').to_lowercase())));
    }
    out
}
fn nowhere(ip: &str) -> bool {
    ip.starts_with("127.") || has(&["0.0.0.0", "::1", "::", "0"], ip)
}
pub fn sites(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Blocked websites";
    let mut rows = vec![];
    let normal = format!("{}\\System32\\drivers\\etc", c.windir);
    let place = expand(&reg_str(HKLM, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "DataBasePath"));
    let dir = if place.is_empty() { normal.clone() } else { place };
    if !dir.trim_end_matches('\\').eq_ignore_ascii_case(&normal) {
        o.add(Medium, CHECK, "Windows reads its hosts file from an unusual folder", format!("{dir} instead of {normal}. Entries there redirect websites without showing up in the usual file."), 0);
    }
    let file = format!("{dir}\\hosts");
    let text = match std::fs::read(&file) {
        Ok(b) => crate::checks::text_of(&b),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                o.skip(CHECK, format!("The hosts file could not be read ({e})."));
            }
            String::new()
        }
    };
    let when = std::fs::metadata(&file).and_then(|m| m.modified()).map_or(0, |t| t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| from_unix(d.as_secs())));
    let all = hosts(&text);
    // A list against adverts and malware holds thousands of names, so one name in it was not picked by the player.
    let big = all.len() > 300;
    for (ip, name) in &all {
        let (tool, cheat) = (sigs::site(name, sigs::SS_SITES), sigs::domain_hit(name));
        let what = if nowhere(ip) { "blocked" } else { "redirected" };
        if tool.is_some() {
            o.add(Medium, CHECK, format!("The website of a screenshare tool is {what} in the hosts file"), format!("{name} leads to {ip}. Somebody has to write such a line on purpose; it stops the tool from loading or reporting."), when);
        } else if let Some(w) = &cheat {
            // Cracked cheats send their login check to another address this way.
            o.add(if big { Info } else { Medium }, CHECK, format!("A cheat site matching '{w}' is {what} in the hosts file"), format!("{name} leads to {ip}. {}", if big { "The file is a long block list." } else { "Cracked cheats need such a line to skip their login check." }), when);
        }
        if (tool.is_some() || cheat.is_some() || (nowhere(ip) && !big && name != "localhost")) && rows.len() < 300 {
            rows.push(row!["hosts file", name, format!("{what} ({ip})")]);
        }
    }
    o.note(format!("{} names in the hosts file", all.len()));
    // Sites on the "restricted" list of the Internet Options.
    const ZONES: &str = "Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap";
    let mut told = HashSet::new();
    for (root, hive) in [(HKCU, "HKCU"), (HKLM, "HKLM")] {
        for base in ["Software", "Software\\Policies"] {
            for part in ["Domains", "EscDomains"] {
                let Some(k) = Key::open(root, &format!("{base}\\{ZONES}\\{part}")) else { continue };
                for d in k.subkeys().into_iter().take(20_000) {
                    let Some(s) = k.sub(&d) else { continue };
                    let bad = |k: &Key| k.values().iter().any(|v| v.1 == 4 && u32_at(&v.2, 0) == 4);
                    let mut names = if bad(&s) { vec![d.clone()] } else { vec![] };
                    names.extend(s.subkeys().into_iter().filter(|n| s.sub(n).is_some_and(|x| bad(&x))).map(|n| format!("{n}.{d}")));
                    for n in names {
                        if !told.insert(n.clone()) {
                            continue;
                        }
                        let tool = sigs::site(&n, sigs::SS_SITES).is_some();
                        if tool {
                            o.add(Medium, CHECK, "The website of a screenshare tool is on Windows' list of restricted sites", format!("{n}, set in {hive}. Windows then refuses to run what is downloaded from it."), 0);
                        }
                        if tool || rows.len() < 200 {
                            rows.push(row!["Restricted sites (Internet Options)", n, "restricted"]);
                        }
                    }
                }
            }
        }
    }
    o.section("Blocked websites", &["Where", "Website", "State"], rows);
}

// ---------------------------------------------------------------- programs in less known records
/// A program whose file does not end like one. Windows runs any file as a program when it is asked the right way,
/// and most tools and people only look for ".exe".
pub fn odd_ending(path: &str) -> bool {
    let e = ext_of(path);
    // Installers run ".tmp" copies of themselves; the others are proper endings of programs.
    !has(&[".exe", ".tmp", ".scr", ".com", ".sys", ".dll", ".pif"], &e) && !(e.is_empty() && !rooted(path))
        // "node_1.2" and the like: a version, not an ending.
        && e.len() <= 6 && !e.get(1..).is_some_and(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()))
}
/// What one record gave: programs that are lost, and names with a mostly harmless word.
#[derive(Default)]
struct Found {
    lost: Vec<Pending>,
    weak: Vec<String>,
}
impl Found {
    fn tell(self, o: &mut Out, check: &str) {
        grouped(o, check, self.lost, 20, "");
        quiet(o, check, "other program(s) have a word in their name that is mostly harmless", self.weak, "Parts of installed apps, signed tools, or already reported by another check. The report section lists them.");
    }
}
/// A name match in a record that goes back weeks. Returns true when there is one.
fn named(c: &Ctx, o: &mut Out, check: &str, what: &str, p: &str, when: Ft, f: &mut Found) -> Option<String> {
    let h = test_name(p)?;
    let (l, s) = c.resolve(&h, p);
    // Apps update themselves below AppData and leave long lists of old copies with words like "injector".
    let inside = [&c.roaming, &c.localdata, &c.progdata].iter().any(|d| starts(p, d)) && !c.loose(p);
    if l == High || (l == Medium && !(h.soft && inside) && !c.was_run(p)) {
        o.add(l, check, matches(what, &h), format!("{p}{s}{}", gone_text(c.gone(p))), when);
        c.trace(p);
    } else {
        f.weak.push(p.to_string());
    }
    Some(format!("name match: {}", h.word))
}
/// Judges one program from a start record.
fn judge(c: &Ctx, o: &mut Out, check: &str, what: &str, p: &str, when: Ft, f: &mut Found) -> String {
    let recent = when >= c.since;
    if let Some(note) = named(c, o, check, what, p, when, f) {
        return note;
    }
    if !recent || c.system_area(p) {
        return String::new();
    }
    let usual = c.dev(p) || c.ordinary(p);
    if crate::bypass::from_stream(p) {
        o.add(High, check, "A program was started out of a hidden data stream", p, when);
        return "hidden data stream".into();
    }
    if odd_ending(p) {
        o.add(if usual { Info } else { Medium }, check, "A program ran from a file that does not end in .exe", format!("{p}{}. {ODD}", gone_text(c.gone(p))), when);
        return "unusual file ending".into();
    }
    // What the ordinary records show too is already reported there.
    let known = c.was_run(p);
    if c.drive_gone(p) {
        if !known {
            o.add(Medium, check, "Program ran from a drive that is no longer connected", p, when);
        }
        return "drive not connected".into();
    }
    if from_archive(p) {
        if !known {
            o.add(if usual { Info } else { Medium }, check, "Program was run straight out of an archive", p, when);
        }
        return "run from an archive".into();
    }
    if c.gone(p) {
        if !known && !usual && c.loose(p) {
            f.lost.push(Pending { title: "A program ran that the usual records do not show, and its file no longer exists", folder: parent(p).into(), name: leaf(p).into(), detail: p.into(), when });
            return "file no longer exists; not in Prefetch, BAM or the other lists".into();
        }
        return "file no longer exists".into();
    }
    String::new()
}

pub fn amcache(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Amcache";
    let base = format!("{}\\appcompat\\Programs\\Amcache.hve", c.windir);
    let hive = match raw::locked_file(&base, 512 << 20) {
        Ok(b) => b,
        Err(e) => return o.skip(CHECK, format!("The file could not be read: {e}.")),
    };
    let logs: Vec<Vec<u8>> = ["LOG1", "LOG2"].iter().filter_map(|l| raw::locked_file(&format!("{base}.{l}"), 128 << 20).ok()).collect();
    let Some(h) = Hive::new(hive, &logs) else { return o.skip(CHECK, "The file has an unknown layout.") };
    let files = h.find("Root\\InventoryApplicationFile").map(|k| k.subkeys()).unwrap_or_default();
    o.note(format!("{} programs on record", files.len()));
    if files.len() < 40 && c.installed > 0 && c.installed + 3 * DAY < c.now {
        o.add(Medium, CHECK, format!("Windows' list of known programs (Amcache) holds only {} entries", files.len()), "It normally holds many hundreds. A nearly empty list was deleted.", 0);
    }
    let (mut rows, mut lost, mut f) = (vec![], vec![], Found::default());
    for k in &files {
        let v = k.values();
        let t = |n: &str| v.get(n).map_or("", |s| s.as_str());
        let p = t("lowercaselongpath");
        if p.is_empty() {
            continue;
        }
        let when = k.when();
        // Listed here does not mean started, so a lost file alone is only shown in the table.
        let mut note = String::new();
        if let Some(n) = named(c, o, CHECK, "Program on Windows' list of known programs", p, when, &mut f) {
            note = n;
        } else if let Some(inner) = [t("originalfilename"), t("productname"), t("name")].into_iter().find(|n| sigs::has_strong(n)) {
            o.add(High, CHECK, "A renamed program still carries the name of a cheat inside", format!("{p} calls itself \"{inner}\"{}", gone_text(c.gone(p))), when);
            note = format!("inner name: {inner}");
        } else if when >= c.since && !c.system_area(p) {
            if odd_ending(p) && !c.dev(p) && !c.ordinary(p) {
                o.add(Medium, CHECK, "A program is stored in a file that does not end in .exe", format!("{p}. Windows listed it as a program."), when);
                note = "unusual file ending".into();
            } else if c.gone(p) {
                note = "file no longer exists".into();
                if c.loose(p) && !c.was_run(p) && !c.dev(p) && !c.ordinary(p) {
                    lost.push(p.to_string());
                }
            }
        } else {
            continue;
        }
        rows.push(row![fmt(when), p, t("fileid").get(4..).unwrap_or(""), t("linkdate"), t("productname"), t("publisher"), note]);
    }
    f.tell(o, CHECK);
    quiet(o, CHECK, "program(s) Windows listed in the scan window are gone and appear in no start record", lost, "Listed means Windows saw the file, not that it ran.");
    // Drivers, also ones loaded for a moment only.
    let mut drivers = vec![];
    for k in h.find("Root\\InventoryDriverBinary").map(|k| k.subkeys()).unwrap_or_default() {
        let (p, v) = (k.name().replace('/', "\\"), k.values());
        let t = |n: &str| v.get(n).map_or("", |s| s.as_str());
        let name = leaf(&p).to_lowercase();
        let hit = test_name(&p);
        if let Some(h) = &hit {
            o.add(c.resolve(h, &p).0, CHECK, matches("Driver on Windows' list", h), &p[..], k.when());
        } else if has(sigs::DRIVERS, &name) {
            o.add(Medium, CHECK, "A driver that cheat loaders abuse is on Windows' list of drivers", format!("{p}{}", gone_text(c.gone(&p))), k.when());
        }
        if hit.is_some() || has(sigs::DRIVERS, &name) || (!c.in_windows(&p) && !c.system_area(&p)) {
            drivers.push(row![fmt(k.when()), p, if t("driversigned") == "1" { "yes" } else { "no" }, t("drivercompany"), t("driverid").get(4..).unwrap_or("")]);
        }
    }
    newest_first(&mut rows);
    if rows.len() > 500 {
        o.skip(CHECK, format!("{} programs were listed or matched; the report shows the newest 500.", rows.len()));
        rows.truncate(500);
    }
    o.section(format!("Amcache: programs Windows listed in the last {} h, plus name matches", c.hours), &["Listed", "Program", "SHA1", "Built", "Product", "Publisher", "Note"], rows);
    o.section("Amcache: drivers outside the Windows folder", &["Listed", "Driver", "Signed", "Company", "SHA1"], drivers);
}

pub fn srum(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "SRUM";
    let file = format!("{}\\System32\\sru\\SRUDB.dat", c.windir);
    let db = match raw::locked_file(&file, 1 << 30) {
        Ok(b) => b,
        Err(e) => return o.skip(CHECK, format!("Windows' record of app and network use could not be read: {e}.")),
    };
    let Some(db) = Ese::new(db) else { return o.skip(CHECK, "Windows' record of app and network use has an unknown layout.") };
    #[derive(Default)]
    struct Use {
        first: Ft,
        last: Ft,
        sent: u64,
        got: u64,
    }
    let mut by_id: HashMap<u32, Use> = HashMap::new();
    let mut seen = |id: &[u8], when: &[u8], sent: u64, got: u64| {
        let t = raw::from_days(when);
        if t > 0 {
            let u = by_id.entry(u32_at(id, 0)).or_default();
            u.first = if u.first == 0 { t } else { u.first.min(t) };
            u.last = u.last.max(t);
            u.sent += sent;
            u.got += got;
        }
    };
    let long = |b: &[u8]| if b.len() == 8 { u64_at(b, 0) } else { 0 };
    let ok = db.table("{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}", &["AppId", "TimeStamp"], |r| seen(&r[0], &r[1], 0, 0));
    db.table("{5C8CF1C7-7257-4F13-B223-970EF5939312}", &["AppId", "TimeStamp"], |r| seen(&r[0], &r[1], 0, 0));
    db.table("{973F5D5C-1D90-4944-BE8E-24B94231A174}", &["AppId", "TimeStamp", "BytesSent", "BytesRecvd"], |r| seen(&r[0], &r[1], long(&r[2]), long(&r[3])));
    let mut by_path: HashMap<String, (String, Use)> = HashMap::new();
    let ok = ok && db.table("SruDbIdMapTable", &["IdType", "IdIndex", "IdBlob"], |r| {
        if r[0].first() != Some(&0) || r[2].is_empty() {
            return;
        }
        let full = raw::wide_text(&r[2]);
        // "\Device\HarddiskVolume3\x.exe [services]" or "!!x.exe!build time!number!".
        let p = match full.strip_prefix("!!") {
            Some(x) => x.split('!').next().unwrap_or("").to_string(),
            None => c.device_path(full.split(" [").next().unwrap_or("")),
        };
        // Bare names say nothing about the place, so they only count for their name.
        if p.is_empty() || (!rooted(&p) && !p.starts_with("\\Device\\") && test_name(&p).is_none()) {
            return;
        }
        let u = by_id.get(&u32_at(&r[1], 0));
        let e = by_path.entry(p.to_lowercase()).or_insert_with(|| (p, Use::default()));
        if let Some(u) = u {
            e.1.first = if e.1.first == 0 { u.first } else { e.1.first.min(u.first) };
            e.1.last = e.1.last.max(u.last);
            e.1.sent += u.sent;
            e.1.got += u.got;
        }
    });
    if !ok {
        return o.skip(CHECK, "Windows' record of app and network use has an unknown layout.");
    }
    let from = by_id.values().map(|u| u.first).min().unwrap_or(0);
    o.note(format!("{} programs since {}", by_path.len(), fmt(from)));
    if (from == 0 || from + 12 * HOUR > c.now) && c.installed > 0 && c.installed + 3 * DAY < c.now {
        o.add(Medium, CHECK, "Windows' record of app and network use was started anew", format!("It normally goes back 30 to 60 days; here it begins {}. It was deleted.", if from == 0 { "with nothing in it".into() } else { fmt(from) }), from);
    }
    let mut all: Vec<(String, Use)> = by_path.into_values().collect();
    all.sort_by(|a, b| (b.1.last, &a.0).cmp(&(a.1.last, &b.0)));
    // A full path and the bare name of the same program are one trace.
    let full: HashSet<String> = all.iter().filter(|x| x.0.contains('\\')).map(|x| leaf(&x.0).to_lowercase()).collect();
    let (mut rows, mut f) = (vec![], Found::default());
    let mut plain = 0;
    for (p, u) in all {
        if !p.contains('\\') && full.contains(&p.to_lowercase()) {
            continue;
        }
        let note = judge(c, o, CHECK, "Program in Windows' record of app and network use", &p, u.last, &mut f);
        // Matches are always listed, of the rest the newest.
        plain += note.is_empty() as usize;
        if rows.len() < 3000 && (!note.is_empty() || (u.last >= c.since && !c.system_area(&p) && plain < 400)) {
            let mb = |b: u64| if b == 0 { String::new() } else { format!("{:.1}", b as f64 / 1048576.0) };
            rows.push(row![fmt(u.last), p, fmt(u.first), mb(u.sent), mb(u.got), note]);
        }
    }
    f.tell(o, CHECK);
    o.section(format!("SRUM: programs used in the last {} h, plus name matches of the last weeks", c.hours), &["LastUse", "Program", "FirstUse", "SentMB", "ReceivedMB", "Note"], rows);
}

/// The driver of AMD graphics cards notes each program that shows a picture, with its path and start.
pub fn amd(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "AMD driver record";
    let Some(k) = Key::open(HKCU, "Software\\AMD\\HKIDs") else {
        return o.note("no such record (only PCs with AMD graphics have it)");
    };
    let mut last: HashMap<String, (String, Ft, usize)> = HashMap::new();
    for (_, kind, d) in k.values() {
        let Some((p, when)) = amd_entry(&reg_text(kind, &d)) else { continue };
        let e = last.entry(p.to_lowercase()).or_insert((p, 0, 0));
        e.1 = e.1.max(when);
        e.2 += 1;
    }
    let mut all: Vec<_> = last.into_values().collect();
    all.sort_by(|a, b| (b.1, &a.0).cmp(&(a.1, &b.0)));
    let (mut rows, mut f) = (vec![], Found::default());
    for (p, when, n) in all {
        let note = judge(c, o, CHECK, "Program noted by the AMD driver", &p, when, &mut f);
        rows.push(row![fmt(when), p, n, note]);
    }
    f.tell(o, CHECK);
    rows.truncate(500);
    o.section("AMD driver record: programs it saw start", &["LastStart", "Program", "Entries", "Note"], rows);
}
/// "...*ExePath?C:\x.exe*...*sta_hi?31000000*sta_lo?4000000000*..."
fn amd_entry(text: &str) -> Option<(String, Ft)> {
    let get = |n: &str| text.split('*').find_map(|x| x.split_once('?').filter(|y| y.0.eq_ignore_ascii_case(n)).map(|y| y.1));
    let p = get("ExePath").filter(|p| rooted(p))?;
    let num = |n| get(n).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0) as u32 as u64;
    Some((p.to_string(), sane(num("sta_hi") << 32 | num("sta_lo"))))
}

// ---------------------------------------------------------------- archives and firewall questions
pub fn archives(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Opened archives";
    // Where from, path, and whether the archive program opened exactly this file.
    let mut found: Vec<(&str, String, bool)> = vec![];
    for (_, kind, d) in Key::open(HKCU, "Software\\WinRAR\\ArcHistory").map(|k| k.values()).unwrap_or_default() {
        found.push(("WinRAR", reg_text(kind, &d), true));
    }
    for (app, base) in [("7-Zip", "Software\\7-Zip"), ("NanaZip", "Software\\NanaZip")] {
        for (sub, value, exact) in [("Compression", "ArcHistory", true), ("FM", "FolderHistory", false), ("Extraction", "PathHistory", false)] {
            if let Some((_, d)) = Key::open(HKCU, &format!("{base}\\{sub}")).and_then(|k| k.raw(value)) {
                let u: Vec<u16> = d.chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]])).collect();
                found.extend(u.split(|x| *x == 0).filter(|s| s.len() > 3).map(|s| (app, String::from_utf16_lossy(s), exact)));
            }
        }
    }
    let (mut rows, mut told) = (vec![], HashSet::new());
    for (app, p, exact) in found {
        let p = p.trim_end_matches('\\').to_string();
        if !rooted(&p) || !told.insert(p.to_lowercase()) {
            continue;
        }
        let (gone, mut note) = (c.gone(&p), String::new());
        if let Some(h) = test_name(&p) {
            o.add(c.resolve(&h, &p).0, CHECK, matches(&format!("Archive or folder opened in {app}"), &h), format!("{p}{}", gone_text(gone)), 0);
            note = format!("name match: {}", h.word);
        } else if exact && (has(sigs::MEDIA, &ext_of(&p)) || ext_of(&p) == ".txt") {
            o.add(Medium, CHECK, "An archive is disguised as a picture, video or text file", format!("{p}{} was opened as an archive in {app}. An archive glued to a picture still shows the picture.", gone_text(gone)), 0);
            note = "disguised archive".into();
        }
        rows.push(row![app, p, if gone { "no" } else { "yes" }, note]);
    }
    o.section("Opened archives", &["Program", "Path", "FileExists", "Note"], rows);

    const FIRE: &str = "Firewall questions";
    let (mut rows, mut told, mut lost) = (vec![], HashSet::new(), vec![]);
    for (name, _, d) in Key::open(HKLM, "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules").map(|k| k.values()).unwrap_or_default() {
        // "TCP Query User{number}C:\x.exe": Windows asked whether this program may use the network.
        let Some((_, p)) = name.split_once("Query User{").and_then(|x| x.1.split_once('}')) else { continue };
        if !rooted(p) || !told.insert(p.to_lowercase()) {
            continue;
        }
        let gone = c.gone(p);
        let mut note = String::new();
        if let Some(h) = test_name(p) {
            let (l, s) = c.resolve(&h, p);
            o.add(l, FIRE, matches("Program the firewall asked about", &h), format!("{p}{s}{}", gone_text(gone)), 0);
            note = format!("name match: {}", h.word);
        } else if gone && c.loose(p) && !c.dev(p) && !c.ordinary(p) {
            lost.push(p.to_string());
        }
        let answer = if utf16_bytes(&d).contains("Action=Block") { "blocked" } else { "allowed" };
        rows.push(row![p, answer, if gone { "no" } else { "yes" }, note]);
    }
    quiet(o, FIRE, "program(s) the firewall once asked about are gone", lost, "They used the network at some point; Windows keeps no date.");
    rows.sort();
    o.section("Firewall questions: programs that wanted to use the network", &["Program", "Answer", "FileExists", "Note"], rows);
}

// ---------------------------------------------------------------- names left in folders
pub fn left(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Names left in folders";
    let end = Instant::now() + Duration::from_secs(8);
    let prefetch = format!("{}\\Prefetch", c.windir);
    let mut dirs: Vec<String> = vec![prefetch.clone(), c.desktop.clone(), c.downloads.clone(), c.documents.clone(), c.temp.clone(), c.profile.clone(), c.roaming.clone(), c.localdata.clone(), c.progdata.clone()];
    dirs.extend(c.fixed_drives().filter(|d| d.ntfs).map(|d| format!("{}\\", d.letter)));
    for up in [&c.desktop, &c.downloads, &c.documents] {
        dirs.extend(list(up).into_iter().filter(|x| x.2.is_dir() && !crate::checks::is_link(&x.2)).take(80).map(|x| x.1.to_string_lossy().into_owned()));
    }
    if c.game == sigs::Game::Minecraft {
        dirs.extend(["mods", "resourcepacks", "versions"].iter().map(|d| format!("{}\\.minecraft\\{d}", c.roaming)));
    }
    let (mut rows, mut told, mut read, mut bad) = (vec![], HashSet::new(), 0, 0);
    for d in dirs.iter().filter(|d| !d.is_empty() && Path::new(d).is_dir()) {
        if Instant::now() > end {
            o.skip(CHECK, "Stopped after 8 seconds; not every folder was looked at.");
            break;
        }
        let names = match raw::leftovers(d) {
            Ok(v) => v,
            Err(_) => {
                bad += 1;
                continue;
            }
        };
        read += 1;
        let base = d.trim_end_matches('\\');
        for l in names {
            let p = format!("{base}\\{}", l.name);
            // Windows moves names around in its list, so files that still exist turn up here too.
            if !told.insert(p.to_lowercase()) || std::fs::symlink_metadata(&p).is_ok() {
                continue;
            }
            let e = ext_of(&l.name);
            // CHEAT.EXE-1234ABCD.pf stands for the program.
            let shown = if e == ".pf" { l.name.rsplit_once('-').map_or(l.name.as_str(), |x| x.0) } else { &p };
            let hit = test_name(shown);
            if let Some(h) = &hit {
                let lv = c.resolve(h, shown).0;
                // Nobody knows when an old name was removed, so weak words only count while they are fresh.
                if h.level == High || (lv == Medium && l.changed >= c.since) {
                    o.add(lv, CHECK, matches("Name of a deleted or moved file", h), format!("{p}. Its folder still holds the name in unused space."), l.changed);
                }
            }
            if hit.is_some() || (e != ".pf" && has(sigs::exts(), &e) && !d.eq_ignore_ascii_case(&c.temp)) {
                rows.push(row![fmt(l.changed), p, fmt(l.made), l.size.div_ceil(1024), hit.map_or(String::new(), |h| h.word)]);
            }
        }
    }
    o.note(format!("{read} folders read, {bad} could not be"));
    newest_first(&mut rows);
    rows.truncate(400);
    o.section("Names left in folders: deleted or moved programs and archives", &["LastChanged", "File", "Created", "SizeKB", "Match"], rows);
}

// ---------------------------------------------------------------- network settings
/// Minecraft only: changed network values are used for better hits ("reach", "knockback"), and by ordinary tweak guides.
pub fn network(_c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Network settings";
    const NAMES: &[&str] = &["TcpDelAckTicks", "TcpMaxDataRetransmissions", "TcpTimedWaitDelay", "TCPNoDelay", "TcpNumConnections", "MTU", "TcpAckFrequency", "TcpWindowSize", "GlobalMaxTcpWindowSize"];
    const TCP: &str = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
    let mut rows: Rows = vec![];
    let mut keys = vec![TCP.to_string(), "SOFTWARE\\Microsoft\\MSMQ\\Parameters".into()];
    keys.extend(Key::open(HKLM, &format!("{TCP}\\Interfaces")).map(|k| k.subkeys()).unwrap_or_default().into_iter().map(|s| format!("{TCP}\\Interfaces\\{s}")));
    for k in keys {
        let Some(key) = Key::open(HKLM, &k) else { continue };
        for n in NAMES {
            if let Some(v) = key.num(n) {
                rows.push(row![n, v, k]);
            }
        }
    }
    let mut names: Vec<String> = rows.iter().map(|r| format!("{} = {}", r[0], r[1])).collect();
    names.sort();
    names.dedup();
    if !names.is_empty() {
        o.add(Info, CHECK, "Windows' network values were changed by hand", format!("{}. Tweak guides for lower ping set these; some servers count them as an unfair change of knockback.", cut(&names.join(", "), 300)), 0);
    }
    o.section("Network settings changed from the default", &["Value", "Data", "Key"], rows);
}

/// Player names the game keeps next to its settings. They can belong to other players of the same server too.
pub fn cached_names(file: &str) -> Vec<String> {
    use crate::zip::Json;
    let Some(j) = Json::parse(&read_text(file)) else { return vec![] };
    let mut out: Vec<String> = match &j {
        Json::List(v) => v.iter().map(|x| x.get("name").text().to_string()).collect(),
        _ => j.items().into_iter().map(|x| x.text().to_string()).collect(),
    };
    // Only what can be a player name gets through.
    out.retain(|n| (2..=16).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hosts_lines() {
        let h = hosts("# comment\n127.0.0.1 localhost\n0.0.0.0  dl.echo.ac echo.ac # x\n100.1.2.3 pc.tail1.ts.net.\n#127.0.0.1 detect.ac\n");
        assert_eq!(h.len(), 4);
        let bad: Vec<&str> = h.iter().filter(|x| nowhere(&x.0) && sigs::site(&x.1, sigs::SS_SITES).is_some()).map(|x| x.1.as_str()).collect();
        assert_eq!(bad, ["dl.echo.ac", "echo.ac"]);
        assert!(sigs::site("notecho.ac", sigs::SS_SITES).is_none() && sigs::site("echo.academy", sigs::SS_SITES).is_none());
    }
    #[test]
    fn endings() {
        for p in ["C:\\Users\\a\\x.txt", "C:\\a\\picture.png", "C:\\a\\noending", "cheat.dat"] {
            assert!(odd_ending(p), "{p}");
        }
        for p in ["C:\\a\\x.exe", "x.EXE", "C:\\a\\setup.tmp", "System", "Registry", "C:\\a\\tool-1.2", "C:\\a\\saver.scr"] {
            assert!(!odd_ending(p), "{p}");
        }
    }
    #[test]
    fn amd_lines() {
        let when = now() - HOUR;
        let (hi, lo) = ((when >> 32) as u32, when as u32 as i32);
        let t = format!("pid?5*ExePath?C:\\Games\\a b\\x.exe*sta_hi?{hi}*sta_lo?{lo}*z?1");
        assert_eq!(amd_entry(&t), Some(("C:\\Games\\a b\\x.exe".into(), when)));
        assert_eq!(amd_entry("nothing"), None);
    }
}
