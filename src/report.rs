// Turns the raw scan into what the window and the HTML report show.
use crate::scan::*;
use crate::theme;
use crate::sigs::Level::{self, *};
use crate::win::*;
use std::collections::HashMap;
use std::fmt::Write;
use std::path::PathBuf;

pub struct Item {
    pub text: String,
    pub when: Ft,
}
/// Findings of the same kind, or everything that carries the same cheat name.
pub struct Group {
    pub level: Level,
    pub check: String,
    pub title: String,
    pub items: Vec<Item>,
    pub when: Ft,
}
pub struct Event {
    pub when: String,
    pub kind: &'static str,
    pub label: String,
    pub what: String,
    pub source: String,
    pub hit: bool,
    /// The slice of the activity strip this falls into.
    pub slot: usize,
}
/// One slice of the activity strip.
#[derive(Clone, Copy, Default)]
pub struct Slice {
    pub events: usize,
    pub high: usize,
    pub medium: usize,
}
pub struct Fact {
    pub name: String,
    pub value: String,
    pub warn: bool,
}
pub struct Report {
    pub level: Option<Level>,
    pub verdict: &'static str,
    pub verdict_text: String,
    pub counts: [usize; 3],
    pub findings: Vec<Finding>,
    pub groups: Vec<Group>,
    pub events: Vec<Event>,
    pub events_all: usize,
    pub strip: Vec<Slice>,
    /// Game starts inside the scan window.
    pub game_starts: Vec<Ft>,
    pub facts: Vec<Fact>,
    pub sections: Vec<Section>,
    pub skips: Vec<(String, String)>,
    pub timings: Vec<Timing>,
    pub since: Ft,
    pub now: Ft,
    pub hours: u64,
    pub admin: bool,
    pub secs: f64,
    pub failed: usize,
    pub html: PathBuf,
    pub log: PathBuf,
    pub error: String,
}

pub const KINDS: &[(&str, &str)] = &[
    ("run", "Programs run"), ("del", "Deleted"), ("ren", "Renamed"), ("file", "File changes"), ("dev", "Devices"), ("note", "Notes"), ("flag", "Findings"),
];
pub const CATEGORIES: &[&str] = &["Cheat traces", "Programs run", "Files", "Accounts", "Windows"];
pub fn category(section: &str) -> usize {
    let any = |v: &[&str]| v.iter().any(|x| section.starts_with(x));
    if any(&["ExLoader", "Cheat folders", "Folders in the game", "Game mem", "Game mod", "Processes holding", "Overlay windows", "File and folder name", "Files inside", "Program contents", "Cheat text in files", "Programs that rename", "Input macros", "Memory of unsigned", "Crash reports: files", "Cheat hardware", "Minecraft process", "Minecraft memory", "Minecraft mods", "Hidden data streams", "Injection settings", "Browser history: visits", "Browser history: downloads", "Minecraft texture"]) {
        0
    } else if any(&["Running programs", "Prefetch", "BAM", "UserAssist", "Program name caches", "Process memory", "Registry traces", "Other execution", "PCA", "Shimcache", "Startup programs", "File dialogs", "Taskbar", "Crash reports: other", "Windows activity", "Folders, searches", "Script and task", "Minecraft logs", "Amcache: programs", "SRUM", "AMD driver", "Firewall questions"]) {
        1
    } else if any(&["Recycle Bin", "USN journal", "Download origins", "Programs stored", "Game folder", "Names left", "Opened archives"]) {
        2
    } else if any(&["Steam", "Minecraft accounts"]) {
        3
    } else {
        4
    }
}

// Section start, time column, subject column, label, kind.
const TIMELINE: &[(&str, &str, &str, &str, &str)] = &[
    ("Prefetch: programs run", "LastRun", "Program", "Program ran", "run"),
    ("BAM", "LastRun", "Program", "Program ran", "run"),
    ("UserAssist", "LastRun", "Program", "Started from Explorer", "run"),
    ("PCA: programs started", "Started", "Program", "Started from Explorer", "run"),
    ("AMD driver record", "LastStart", "Program", "AMD driver noted", "run"),
    ("SRUM", "LastUse", "Program", "In use around", "run"),
    ("PCA: programs Windows noted", "When", "Program", "Windows noted", "note"),
    ("Running programs", "Started", "Program", "Still running", "run"),
    ("Recycle Bin: items", "Deleted", "OriginalPath", "Sent to Recycle Bin", "del"),
    ("USN journal: files", "When", "Path", "", "del"),
    ("Defender detection", "When", "Where", "Defender detection", "flag"),
    ("Startup programs", "Added", "Command", "Autostart added", "note"),
    ("Programs stored under", "Created", "File", "File created", "file"),
    ("Game folder", "Changed", "File", "Game file changed", "file"),
    ("Cheat folders", "LastChanged", "Folder", "Cheat folder changed", "file"),
    ("ExLoader: games", "When", "Game", "ExLoader used with", "run"),
    ("ExLoader: cheats launched", "LastLaunch", "Cheat", "Cheat launched", "run"),
    ("ExLoader: cheats downloaded", "Downloaded", "Cheat", "Cheat downloaded", "file"),
    ("Steam accounts", "LastLogin", "PersonaName", "Steam login", "note"),
    ("Windows activity history", "LastUsed", "Program", "Program in use", "run"),
    ("Browser history: visits", "LastVisit", "Site", "Website visited", "note"),
    ("Browser history: downloads", "When", "File", "Downloaded", "file"),
    ("Script and task logs", "When", "What", "Script or task", "run"),
    ("Minecraft mods and", "Added", "File", "Mod added", "file"),
    ("Minecraft logs", "When", "Log", "Minecraft log written", "note"),
    ("USB storage", "LastConnected", "Device", "Device connected", "dev"),
    ("Download origins", "Downloaded", "File", "Downloaded", "file"),
    ("Other execution traces", "When", "Name", "Execution trace", "run"),
    ("Crash reports: game", "When", "Module", "Game crashed in", "note"),
    ("Driver installs", "When", "File", "Driver or service installed", "note"),
];

/// The cheat a finding is about, when its title names one.
fn cheat_name(title: &str) -> Option<String> {
    for lead in ["Folder of the cheat ", "ExLoader launched the cheat "] {
        if let Some(rest) = title.strip_prefix(lead) {
            // "ExLoader, under another folder name" and "Gamesense/Skeet" go by their first name.
            return Some(rest.split(" (").next().unwrap_or(rest).split([',', '/']).next().unwrap_or(rest).to_lowercase());
        }
    }
    let at = title.find("match")?;
    let (_, rest) = title[at..].split_once('\'')?;
    rest.rsplit_once('\'').map(|x| x.0.to_lowercase())
}
fn short_title(title: &str) -> String {
    match title.find("matches '").or_else(|| title.find("matching '")) {
        Some(i) => title[..i].trim_end().trim_end_matches(" name").to_string(),
        None => title.to_string(),
    }
}
pub fn span(secs: f64) -> String {
    if secs < 60.0 {
        format!("{secs:.1} s")
    } else {
        format!("{} min {} s", secs as u64 / 60, secs as u64 % 60)
    }
}
/// "LastRun" -> "Last run"
pub fn column(name: &str) -> String {
    let b: Vec<char> = name.chars().collect();
    let mut out = String::new();
    for (i, c) in b.iter().enumerate() {
        let lower_next = b.get(i + 1).is_none_or(|n| n.is_lowercase());
        if i > 0 && c.is_uppercase() && (b[i - 1].is_lowercase() || (lower_next && b.len() > i + 1)) {
            out.push(' ');
            out.push(if lower_next { c.to_ascii_lowercase() } else { *c });
        } else {
            out.push(*c);
        }
    }
    out
}

const SLICES: usize = 48;

impl Report {
    pub fn build(s: Scan) -> Report {
        let Scan { ctx, out, timings, secs, failed } = s;
        let mut findings = out.findings;
        findings.sort_by(|a, b| (a.level, &a.check, &a.title).cmp(&(b.level, &b.check, &b.title)));
        let n = |l: Level| findings.iter().filter(|f| f.level == l).count();
        let counts = [n(High), n(Medium), n(Info)];

        // --- groups
        let mut groups: Vec<Group> = vec![];
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut named: Vec<(usize, String)> = vec![];
        for (i, f) in findings.iter().enumerate() {
            let name = if f.level == High { cheat_name(&f.title) } else { None };
            let key = name.clone().map_or_else(|| format!("{:?}|{}|{}", f.level, f.check, f.title), |x| format!("name|{x}"));
            let g = *index.entry(key).or_insert_with(|| {
                groups.push(Group { level: f.level, check: f.check.clone(), title: f.title.clone(), items: vec![], when: 0 });
                named.push((i, name.clone().unwrap_or_default()));
                groups.len() - 1
            });
            let text = if name.is_some() { format!("{}: {}: {}", f.check, short_title(&f.title), f.detail) } else { f.detail.clone() };
            groups[g].items.push(Item { text, when: f.when });
            groups[g].when = groups[g].when.max(f.when);
        }
        for (g, (first, name)) in groups.iter_mut().zip(named) {
            if g.items.len() == 1 {
                g.items[0].text = findings[first].detail.clone();
            } else if !name.is_empty() {
                let mut checks: Vec<&str> = g.items.iter().filter_map(|i| i.text.split(": ").next()).collect();
                checks.sort();
                checks.dedup();
                g.check = if checks.len() == 1 { checks[0].to_string() } else { format!("{} checks", checks.len()) };
                g.title = format!("\"{name}\" was found {} times", g.items.len());
                g.items.sort_by_key(|i| std::cmp::Reverse(i.when));
            }
        }
        // The most telling first: newest High groups on top, then the rest as sorted.
        groups.sort_by_key(|g| (g.level, if g.level == High { std::cmp::Reverse(g.when) } else { std::cmp::Reverse(0) }));

        // --- verdict
        let highs: Vec<&Finding> = findings.iter().filter(|f| f.level == High).collect();
        let (level, verdict, verdict_text) = if !highs.is_empty() {
            let mut names: Vec<String> = highs.iter().filter_map(|f| cheat_name(&f.title)).collect();
            names.sort();
            names.dedup();
            let recent = highs.iter().filter(|f| f.when >= ctx.since).count();
            let newest = highs.iter().map(|f| f.when).max().unwrap_or(0);
            let mut t = String::new();
            if !names.is_empty() {
                let more = if names.len() > 8 { format!(" and {} more", names.len() - 8) } else { String::new() };
                let _ = write!(t, "Cheat names on this PC: {}{more}. ", names[..names.len().min(8)].join(", "));
            }
            if recent > 0 {
                let _ = write!(t, "{recent} of the High findings are dated inside the last {} hours.", ctx.hours);
            } else if newest > 0 {
                let _ = write!(t, "None of them is dated inside the last {} hours; the newest is from {}.", ctx.hours, fmt(newest));
            } else {
                t += "None of them carries a date, so read the details to see how old they are.";
            }
            (Some(High), "Strong signs of cheats", t)
        } else if counts[1] > 0 {
            (Some(Medium), "Needs a human look", "Nothing here is proof on its own: deleted programs, signs of clearing traces, or words that cheats also use.".to_string())
        } else {
            (None, "Nothing found", "No check raised a High or Medium finding. A clean result is not proof of a clean PC.".to_string())
        };

        // --- timeline
        let since = fmt(ctx.since);
        let flagged = findings.iter().filter(|f| f.level != Info).map(|f| f.detail.to_lowercase()).collect::<Vec<_>>().join("\n");
        let mut events: Vec<Event> = vec![];
        for sec in &out.sections {
            let Some((_, tc, wc, label, kind)) = TIMELINE.iter().find(|t| sec.name.starts_with(t.0)) else { continue };
            let col = |n: &str| sec.cols.iter().position(|c| *c == n);
            let (Some(t), Some(w)) = (col(tc), col(wc)) else { continue };
            let extra: Vec<usize> = ["Signature", "Note", "Threat", "Event", "Match"].iter().filter_map(|n| col(n)).filter(|c| *c != w).collect();
            let source = sec.name.split(':').next().and_then(|s| s.split(" in the last ").next()).unwrap_or(&sec.name);
            for r in &sec.rows {
                if r[t].is_empty() || r[t] < since {
                    continue;
                }
                let (mut kind, mut label) = (*kind, label.to_string());
                if label.is_empty() {
                    let e = &r[col("Event").unwrap_or(w)];
                    kind = if e.contains("renam") { "ren" } else if e.contains("delet") { "del" } else { "file" };
                    label = e[..1].to_uppercase() + &e[1..];
                }
                let notes: Vec<&str> = extra.iter().map(|c| r[*c].as_str()).filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case(&label)).collect();
                events.push(Event { when: r[t].clone(), kind, label, what: r[w].clone(), source: if notes.is_empty() { source.into() } else { format!("{source} ({})", notes.join("; ")) }, hit: false, slot: 0 });
            }
        }
        for f in findings.iter().filter(|f| f.level != Info && f.when >= ctx.since) {
            events.push(Event { when: fmt(f.when), kind: "flag", label: format!("Finding: {}", f.level.name()), what: format!("{} - {}", f.title, f.detail), source: f.check.clone(), hit: true, slot: 0 });
        }
        events.sort_by(|a, b| b.when.cmp(&a.when));
        let events_all = events.len();

        // --- activity strip, over everything before the list is cut
        let mut strip = vec![Slice::default(); SLICES];
        let width = (ctx.now - ctx.since).max(1);
        let slot = |ft: Ft| (((ft.saturating_sub(ctx.since)) as u128 * SLICES as u128 / width as u128) as usize).min(SLICES - 1);
        for e in &mut events {
            e.slot = slot(parse_local(&e.when));
            if e.kind != "flag" {
                strip[e.slot].events += 1;
            }
        }
        for f in findings.iter().filter(|f| f.when >= ctx.since) {
            match f.level {
                High => strip[slot(f.when)].high += 1,
                Medium => strip[slot(f.when)].medium += 1,
                Info => {}
            }
        }
        events.truncate(8000);
        for e in &mut events {
            e.hit = e.hit || (e.what.len() >= 6 && flagged.contains(&e.what.to_lowercase()));
        }

        // --- facts
        let mut facts: Vec<Fact> = vec![];
        let mut fact = |n: &str, v: String, warn: bool| facts.push(Fact { name: n.into(), value: v, warn });
        if let Some(s) = out.sections.iter().find(|s| s.name == "System") {
            for r in &s.rows {
                fact(&r[0], r[1].clone(), r[0] == "Administrator" && r[1] != "yes");
            }
        }
        let bins = ctx.bins.lock().unwrap();
        for (n, v, warn) in &bins.summary {
            fact(n, v.clone(), *warn);
        }
        if bins.summary.is_empty() {
            fact("Recycle Bin", "no record of when it was emptied".into(), false);
        }
        drop(bins);
        fact("Scan window", format!("last {} h", ctx.hours), false);
        fact("Scan took", span(secs), false);
        fact("Steps", format!("{} run, {failed} failed, {} notes on skipped or partial checks", timings.len(), out.skips.len()), failed > 0);

        let mut game_starts = ctx.game_starts.lock().unwrap().clone();
        game_starts.retain(|t| *t >= ctx.since);
        game_starts.sort_unstable();
        game_starts.dedup_by(|a, b| a.abs_diff(*b) < 2 * MIN);
        Report {
            level, verdict, verdict_text, counts, findings, groups, events, events_all, strip, game_starts, facts,
            sections: out.sections, skips: out.skips, timings, since: ctx.since, now: ctx.now, hours: ctx.hours, admin: ctx.admin,
            secs, failed, html: PathBuf::new(), log: PathBuf::new(), error: String::new(),
        }
    }
}

impl Report {
    pub fn within(&self, span: Option<(usize, usize)>) -> impl Iterator<Item = (usize, &Event)> {
        self.events.iter().enumerate().filter(move |e| span.is_none_or(|(a, b)| (a..=b).contains(&e.1.slot)))
    }
    /// Start and end of one slice of the strip, "12-21 22:13".
    pub fn slice_times(&self, i: usize) -> (String, String) {
        let at = |i: usize| fmt(self.since + ((self.now - self.since) as u128 * i as u128 / self.strip.len() as u128) as Ft)[5..16].to_string();
        (at(i), at(i + 1))
    }
    pub fn span_label(&self, (a, b): (usize, usize)) -> String {
        let (from, to) = (self.slice_times(a).0, self.slice_times(b).1);
        format!("{from} - {}", if from[..5] == to[..5] { &to[6..] } else { &to })
    }
    /// "14 programs run, 3 deleted", for a part of the strip.
    pub fn span_text(&self, span: (usize, usize)) -> String {
        let parts: Vec<String> = KINDS.iter().filter_map(|(k, name)| {
            let n = self.within(Some(span)).filter(|e| e.1.kind == *k).count();
            (n > 0).then(|| format!("{n} {}", name.to_lowercase()))
        }).collect();
        if parts.is_empty() { "nothing recorded".into() } else { parts.join(", ") }
    }
}

pub fn log_lines(r: &Report) -> Vec<String> {
    let mut o = vec![format!("Scan finished in {}. Steps failed: {}. High: {}, Medium: {}, Info: {}, skipped or partial: {}.", span(r.secs), r.failed, r.counts[0], r.counts[1], r.counts[2], r.skips.len())];
    o.push(format!("Report: {}", r.html.display()));
    o.push("Skipped or partial:".into());
    o.extend(r.skips.iter().map(|s| format!("   {}: {}", s.0, s.1)));
    o.push("Findings:".into());
    o.extend(r.findings.iter().map(|f| format!("   [{}] {} | {} | {} | {}", f.level.name(), f.check, f.title, f.detail, fmt(f.when))));
    o.push("Report sections (rows):".into());
    o.extend(r.sections.iter().map(|s| format!("   {}: {}", s.name, s.rows.len())));
    o.push("End.".into());
    o
}

// ---------------------------------------------------------------- HTML
fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => o += "&amp;",
            '<' => o += "&lt;",
            '>' => o += "&gt;",
            '"' => o += "&quot;",
            '\'' => o += "&#39;",
            _ => o.push(c),
        }
    }
    o
}
fn table(cols: &[String], rows: &[Vec<String>]) -> String {
    let mut h = String::new();
    if rows.len() > 12 {
        h += "<input class=q type=search placeholder=\"Filter these rows\" data-rows>";
    }
    h += "<div class=scroll><table><thead><tr>";
    for c in cols {
        let _ = write!(h, "<th>{}</th>", esc(c));
    }
    h += "</tr></thead><tbody>";
    for r in rows {
        h += "<tr>";
        for v in r {
            if v.starts_with("https://steamcommunity.com/profiles/") {
                let _ = write!(h, "<td><a href=\"{0}\">{0}</a></td>", esc(v));
            } else {
                let path = v.contains(":\\") || v.starts_with("0x");
                let _ = write!(h, "<td{}>{}</td>", if path { " class=m" } else { "" }, esc(v));
            }
        }
        h += "</tr>";
    }
    h + "</tbody></table></div>"
}
fn strip_svg(r: &Report) -> String {
    let top = r.strip.iter().map(|s| s.events).max().unwrap_or(0).max(1) as f64;
    let (w, bar) = (960.0, 960.0 / r.strip.len() as f64);
    let mut h = String::from("<svg class=strip viewBox=\"0 0 960 112\" role=group aria-label=\"Activity over the scan window\">");
    for (i, s) in r.strip.iter().enumerate() {
        let x = i as f64 * bar;
        // Square root keeps quiet hours visible beside a busy one.
        let tall = if s.events == 0 { 1.0 } else { 4.0 + 60.0 * (s.events as f64 / top).sqrt() };
        let (from, to) = r.slice_times(i);
        let _ = write!(h, "<g data-a=\"{from}\" data-b=\"{to}\" tabindex=0 role=button aria-label=\"{from} to {to}, {}\"><rect x={x:.1} y=12 width={bar:.1} height=84 class=c /><rect x={x:.1} y={:.1} width={:.1} height={tall:.1} class=e />", r.span_text((i, i)), 86.0 - tall, bar - 3.0);
        if s.high + s.medium > 0 {
            let _ = write!(h, "<rect x={x:.1} y=89 width={:.1} height=5 class={} />", bar - 3.0, if s.high > 0 { "h" } else { "d" });
        }
        h += "</g>";
    }
    for t in &r.game_starts {
        let x = (t - r.since) as f64 / (r.now - r.since).max(1) as f64 * w;
        let _ = write!(h, "<path d=\"M{x:.1} 10V86\" class=g /><text x={:.1} y=9 text-anchor={}>game {}</text>", x, if x > w - 60.0 { "end" } else { "start" }, &fmt(*t)[11..16]);
    }
    let _ = write!(h, "<text x=0 y=109>{}</text><text x=960 y=109 text-anchor=end>{}</text></svg>", &fmt(r.since)[..16], &fmt(r.now)[..16]);
    h
}

const CSS: &str = include_str!("report.css");
const JS: &str = include_str!("report.js");
/// The Arch Linux logo as Simple Icons draws it (CC0), the same one steam-rice shows.
const LOGO: &str = "<svg viewBox=\"0 0 24 24\" aria-hidden=true><path d=\"M11.39.605C10.376 3.092 9.764 4.72 8.635 7.132c.693.734 1.543 1.589 2.923 2.554-1.484-.61-2.496-1.224-3.252-1.86C6.86 10.842 4.596 15.138 0 23.395c3.612-2.085 6.412-3.37 9.021-3.862a6.61 6.61 0 01-.171-1.547l.003-.115c.058-2.315 1.261-4.095 2.687-3.973 1.426.12 2.534 2.096 2.478 4.409a6.52 6.52 0 01-.146 1.243c2.58.505 5.352 1.787 8.914 3.844-.702-1.293-1.33-2.459-1.929-3.57-.943-.73-1.926-1.682-3.933-2.713 1.38.359 2.367.772 3.137 1.234-6.09-11.334-6.582-12.84-8.67-17.74z\"/></svg>";

pub fn html(r: &Report) -> String {
    let mut h = String::with_capacity(1 << 20);
    let who = |n: &str| r.facts.iter().find(|f| f.name == n).map_or("", |f| f.value.as_str());
    let tone = r.level.map_or("Clean", |l| l.name());
    let _ = write!(h, "<!DOCTYPE html>\n<html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>ss-rice: {}</title><style>", esc(who("Computer")));
    // All of it is inside the file, so the report looks the same without a network.
    for (weight, font) in [(400, theme::REGULAR), (600, theme::SEMIBOLD)] {
        let _ = write!(h, "@font-face{{font-family:Iosevka;font-weight:{weight};src:url(data:font/ttf;base64,{})}}", theme::base64(font));
    }
    let _ = write!(h, ":root{{--wallpaper:url(data:image/jpeg;base64,{})}}{CSS}</style></head><body>", theme::base64(theme::WALLPAPER));

    // --- navigation
    let by_cat: Vec<Vec<&Section>> = (0..CATEGORIES.len()).map(|c| r.sections.iter().filter(|s| category(&s.name) == c && s.name != "System").collect()).collect();
    let _ = write!(h, "<nav>{LOGO}<b class=brand>ss-rice</b>");
    let mut nav = |id: &str, name: &str, n: Option<usize>, cls: &str| {
        let n = n.map_or(String::new(), |n| format!("<i>{n}</i>"));
        let _ = write!(h, "<button data-p={id} class=\"{cls}\">{name}{n}</button>");
    };
    nav("summary", "Summary", None, "on");
    nav("findings", "Findings", Some(r.findings.len()), "");
    nav("timeline", "Timeline", Some(r.events.len()), "");
    for (i, c) in CATEGORIES.iter().enumerate() {
        nav(&format!("c{i}"), c, Some(by_cat[i].iter().map(|s| s.rows.len()).sum()), "");
    }
    nav("log", "Scan log", Some(r.skips.len()), "");
    h += "<span class=cur></span></nav><main>";

    // --- summary
    let _ = write!(h, "<section id=summary class=on><header class={tone}><h1>{}</h1><p>{}</p></header><p class=meta>{} / {}, scanned {}, {}</p>", r.verdict, esc(&r.verdict_text),
        esc(who("Computer")), esc(who("User")), &fmt(r.now)[..16], if r.admin { "as administrator" } else { "<b class=warn>not as administrator, so several checks were skipped</b>" });
    h += "<div class=counts>";
    for (l, n) in [High, Medium, Info].iter().zip(r.counts) {
        let _ = write!(h, "<button class={0} data-go={0}><b>{n}</b>{0}</button>", l.name());
    }
    let _ = write!(h, "</div><fieldset><legend>Last {} hours</legend>{}<p class=now></p><p class=key><span class=e></span>programs, files and devices<span class=h></span>High finding<span class=d></span>Medium finding<span class=g></span>Game started</p><p class=read>Click a bar to see what happened, or drag over several</p><div id=pick hidden></div></fieldset>", r.hours, strip_svg(r));
    let top: Vec<(usize, &Group)> = r.groups.iter().enumerate().filter(|g| g.1.level == High).take(10).collect();
    if !top.is_empty() {
        h += "<fieldset><legend>What stands out</legend><ul class=top>";
        for (i, g) in top {
            let _ = write!(h, "<li><button data-go=High data-i={i}><span>{}</span><em>{}</em><time>{}</time></button></li>", esc(&g.title), esc(&g.check), if g.when > 0 { fmt(g.when)[..16].to_string() } else { "no date".into() });
        }
        h += "</ul></fieldset>";
    }
    // The way a fetch tool shows a system.
    let _ = write!(h, "<fieldset><legend>{}@{}</legend><div class=fetch><div>{LOGO}<p class=pal>", esc(who("User")), esc(who("Computer")));
    for c in ["#3a3a3a", "#6a6a6a", "#a0a0a0", "#dadada", "var(--high)", "var(--med)", "var(--ok)"] {
        let _ = write!(h, "<span style=\"background:{c}\"></span>");
    }
    h += "</p></div><dl>";
    for f in &r.facts {
        let _ = write!(h, "<div><dt>{}</dt><dd{}>{}</dd></div>", esc(&f.name), if f.warn { " class=warn" } else { "" }, esc(&f.value));
    }
    h += "</dl></div></fieldset></section>";

    // --- findings
    h += "<section id=findings><h1>Findings</h1><p class=meta>High: a name or a technical sign almost only seen with cheats. Medium: needs a human look. Info: context.</p><div class=bar><div class=chips data-list=\"#fl>*\" data-attr=data-l>";
    let _ = write!(h, "<button class=on data-f=\"\">All<i>{}</i></button>", r.findings.len());
    for (l, n) in [High, Medium, Info].iter().zip(r.counts) {
        let _ = write!(h, "<button data-f={0}>{0}<i>{n}</i></button>", l.name());
    }
    h += "</div><input class=q type=search placeholder=\"Search the findings\"></div><div id=fl>";
    let time = |t: Ft| if t > 0 { fmt(t)[..16].to_string() } else { String::new() };
    for g in &r.groups {
        let l = g.level.name();
        let head = format!("<span class=t><em>{}</em>{}</span>", esc(&g.check), esc(&g.title));
        if let [one] = g.items.as_slice() {
            let _ = write!(h, "<article class={l} data-l={l}><div class=r>{head}<time>{}</time></div>{}</article>", time(g.when), if one.text.is_empty() { String::new() } else { format!("<p>{}</p>", esc(&one.text)) });
        } else {
            let _ = write!(h, "<details class={l} data-l={l}><summary class=r>{head}<i>{}</i><time>{}</time></summary>", g.items.len(), time(g.when));
            for i in &g.items {
                let _ = write!(h, "<div class=r><p>{}</p><time>{}</time></div>", esc(&i.text), time(i.when));
            }
            h += "</details>";
        }
    }
    if r.groups.is_empty() {
        h += "<p class=meta>No findings.</p>";
    }
    h += "</div></section>";

    // --- timeline
    let _ = write!(h, "<section id=timeline><h1>Timeline</h1><p class=meta>The last {} hours, newest first. Marked rows belong to a High or Medium finding.{}</p><button class=span hidden></button><div class=bar><div class=chips data-list=\"#tl tr\" data-attr=data-k><button class=on data-f=\"\">All<i>{}</i></button>", r.hours,
        if r.events_all > r.events.len() { format!(" Showing the newest {} of {}.", r.events.len(), r.events_all) } else { String::new() }, r.events.len());
    for (k, name) in KINDS {
        let n = r.events.iter().filter(|e| e.kind == *k).count();
        if n > 0 {
            let _ = write!(h, "<button data-f={k}>{name}<i>{n}</i></button>");
        }
    }
    let _ = write!(h, "<button data-f=hit>Tied to a finding<i>{}</i></button></div><input class=q type=search placeholder=\"Search the timeline\"></div><div class=scroll><table><thead><tr><th>Time</th><th>What happened</th><th>Program, file or device</th><th>Source</th></tr></thead><tbody id=tl>", r.events.iter().filter(|e| e.hit).count());
    for e in &r.events {
        let _ = write!(h, "<tr data-k={} data-s={}{}><td class=w>{}</td><td class=w>{}</td><td class=m>{}</td><td class=s>{}</td></tr>", e.kind, e.slot, if e.hit { " class=hit" } else { "" }, &e.when[5..], esc(&e.label), esc(&e.what), esc(&e.source));
    }
    h += "</tbody></table></div></section>";

    // --- evidence
    for (i, list) in by_cat.iter().enumerate() {
        let _ = write!(h, "<section id=c{i}><h1>{}</h1>", CATEGORIES[i]);
        for s in list.iter().filter(|s| !s.rows.is_empty()) {
            let cols: Vec<String> = s.cols.iter().map(|c| column(c)).collect();
            let _ = write!(h, "<details class=sec{}><summary>{}<i>{}</i></summary>{}</details>", if s.rows.len() <= 12 { " open" } else { "" }, esc(&s.name), s.rows.len(), table(&cols, &s.rows));
        }
        let empty: Vec<&str> = list.iter().filter(|s| s.rows.is_empty()).map(|s| s.name.as_str()).collect();
        if !empty.is_empty() {
            let _ = write!(h, "<h2>Nothing recorded</h2><ul class=none>{}</ul>", empty.iter().map(|e| format!("<li>{}</li>", esc(e))).collect::<String>());
        }
        h += "</section>";
    }

    // --- log
    h += "<section id=log><h1>Scan log</h1><h2>Skipped or partial checks</h2>";
    if r.skips.is_empty() {
        h += "<p class=meta>None.</p>";
    } else {
        h += &table(&["Check".into(), "Reason".into()], &r.skips.iter().map(|s| vec![s.0.clone(), s.1.clone()]).collect::<Vec<_>>());
    }
    h += "<h2>Steps</h2><p class=meta>Several steps run at the same time, so the times add up to more than the whole scan.</p>";
    h += &table(&["Step".into(), "Seconds".into(), "Result".into()], &r.timings.iter().map(|t| vec![t.name.to_string(), format!("{:.2}", t.secs), t.result.clone()]).collect::<Vec<_>>());
    h += "<h2>What this scan cannot see</h2><p class=limits>A renamed cheat that left no trace of having run, a packed cheat whose memory holds no readable text, a kernel cheat that reads the game without a handle, and hardware (DMA) cheats. A clean report is not proof of a clean PC, and a Medium finding is not proof of cheating.</p></section>";
    let _ = write!(h, "</main><footer><b>done</b><span>{}</span><span>{}</span><span>{}</span><span>v{}</span></footer><script>{JS}</script></body></html>",
        if r.admin { "administrator" } else { "not administrator" }, span(r.secs), &fmt(r.now)[..16], crate::VERSION);
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Writes a report with made-up data to target/sample.html, for the picture in the readme.
    #[test]
    #[ignore]
    fn sample_report() {
        let since = parse_local("2026-01-01 18:00:00");
        let at = |min: u64| since + min * MIN;
        let mut events = vec![];
        let mut strip = vec![Slice::default(); SLICES];
        for (slot, n) in [(1, 3), (2, 6), (3, 4), (5, 2), (30, 5), (31, 9), (33, 4), (36, 7), (40, 3), (41, 12), (42, 8), (44, 5), (46, 14), (47, 6)] {
            strip[slot].events = n;
            for i in 0..n {
                events.push(Event { when: fmt(at(slot as u64 * 30 + 2 * i as u64)), kind: "run", label: "Program ran".into(), what: format!("C:\\Program Files\\Example\\program{i}.exe"), source: "Prefetch".into(), hit: false, slot });
            }
        }
        strip[41].high = 2;
        strip[42].medium = 1;
        let group = |level, check: &str, title: &str, min| Group { level, check: check.into(), title: title.into(), items: vec![Item { text: "C:\\Users\\player\\Downloads\\example.exe".into(), when: at(min) }], when: at(min) };
        let fact = |n: &str, v: &str| Fact { name: n.into(), value: v.into(), warn: false };
        let r = Report {
            level: Some(High), verdict: "Strong signs of cheats", verdict_text: "Cheat names on this PC: examplecheat. 2 of the High findings are dated inside the last 24 hours.".into(), counts: [2, 1, 9], findings: vec![],
            groups: vec![group(High, "Prefetch", "Program name matches 'examplecheat'", 1236), group(High, "USN journal", "Deleted file matches 'examplecheat'", 1251), group(Medium, "Recycle Bin", "The Recycle Bin was emptied shortly before the scan", 1270)],
            events_all: events.len(), events, strip, game_starts: vec![at(1232)],
            facts: vec![fact("Computer", "SAMPLE-PC"), fact("User", "player"), fact("Windows", "Windows 11"), fact("Administrator", "yes"), fact("Scan window", "last 24 h"), fact("Scan took", "6.0 s")],
            sections: vec![], skips: vec![], timings: vec![], since, now: at(24 * 60), hours: 24, admin: true, secs: 6.0, failed: 0, html: PathBuf::new(), log: PathBuf::new(), error: String::new(),
        };
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/target/sample.html"), html(&r)).unwrap();
    }
    #[test]
    fn strip_spans() {
        let since = parse_local("2026-12-21 22:00:00");
        let ev = |kind, slot| Event { when: String::new(), kind, label: String::new(), what: String::new(), source: String::new(), hit: false, slot };
        let r = Report {
            level: None, verdict: "", verdict_text: String::new(), counts: [0; 3], findings: vec![], groups: vec![], events: vec![ev("run", 3), ev("run", 4), ev("del", 4), ev("run", 9)],
            events_all: 4, strip: vec![Slice::default(); SLICES], game_starts: vec![], facts: vec![], sections: vec![], skips: vec![], timings: vec![], since, now: since + 24 * 60 * MIN,
            hours: 24, admin: true, secs: 0.0, failed: 0, html: PathBuf::new(), log: PathBuf::new(), error: String::new(),
        };
        assert_eq!(r.span_label((0, 1)), "12-21 22:00 - 23:00");
        assert_eq!(r.span_label((3, 4)), "12-21 23:30 - 12-22 00:30");
        assert_eq!(r.span_text((3, 4)), "2 programs run, 1 deleted");
        assert_eq!(r.span_text((10, 47)), "nothing recorded");
        assert_eq!(r.within(None).count(), 4);
    }
    #[test]
    fn names_and_columns() {
        assert_eq!(cheat_name("Program that ran matches 'exloader'").as_deref(), Some("exloader"));
        assert_eq!(cheat_name("Folder of the cheat RaweTrip (CS:GO legacy)").as_deref(), Some("rawetrip"));
        assert_eq!(cheat_name("Folder of the cheat ExLoader, under another folder name (several games)").as_deref(), Some("exloader"));
        assert_eq!(cheat_name("Service DPS has 2 frozen thread(s)"), None);
        assert_eq!(column("LastRun"), "Last run");
        assert_eq!(column("SizeKB"), "Size KB");
        assert_eq!(column("SteamID64"), "Steam ID64");
        assert_eq!(column("StillPluggedIn"), "Still plugged in");
        assert_eq!(esc("<a href='x'>&"), "&lt;a href=&#39;x&#39;&gt;&amp;");
    }
}
