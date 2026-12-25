// Browser history: only visits to known cheat sites and downloads that match a cheat are taken out of it.
// Nothing else that is read here may reach the report or the log, not even as an example.
use crate::checks::{has, list, newest_first};
use crate::row;
use crate::scan::*;
use crate::sigs::{self, ext_of, test_name, Level::{self, *}};
use crate::sqlite::Db;
use crate::win::*;
use std::collections::{BTreeMap, HashMap};
use std::os::windows::fs::MetadataExt;
use std::path::PathBuf;

/// Host name of an address, without login, port and "www.".
fn host(url: &str) -> String {
    let rest = url.split_once("://").map_or("", |x| x.1);
    let h = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    let h = h.rsplit('@').next().unwrap_or(h).split(':').next().unwrap_or("");
    h.trim_start_matches("www.").to_lowercase()
}
/// Chromium counts microseconds since 1601, Firefox since 1970.
fn chromium(t: i64) -> Ft {
    sane((t.max(0) as u64).saturating_mul(10))
}
fn firefox(t: i64) -> Ft {
    from_unix(t.max(0) as u64 / 1_000_000)
}
#[derive(Default)]
struct Site {
    word: String,
    forum: bool,
    visits: i64,
    last: Ft,
}
struct Load {
    file: String,
    from: String,
    when: Ft,
}
#[derive(Default)]
struct Found {
    sites: HashMap<String, Site>,
    loads: Vec<Load>,
    pages: usize,
    first: Ft,
}
impl Found {
    fn visit(&mut self, url: &str, count: i64, when: Ft) {
        self.pages += 1;
        if when > 0 && (self.first == 0 || when < self.first) {
            self.first = when;
        }
        let h = host(url);
        let (hit, forum) = match sigs::domain_hit(&h) {
            Some(w) => (Some(w), false),
            None => (sigs::domain_info(&h), true),
        };
        if let Some(word) = hit {
            let s = self.sites.entry(h).or_insert(Site { word, forum, ..Default::default() });
            s.visits += count.max(1);
            s.last = s.last.max(when);
        }
    }
}
fn read_chromium(db: &Db) -> Option<Found> {
    let mut f = Found::default();
    if !db.table("urls", &["url", "visit_count", "last_visit_time"], |r| f.visit(r[0].text(), r[1].int(), chromium(r[2].int()))) {
        return None;
    }
    let mut chain: HashMap<i64, Vec<String>> = HashMap::new();
    db.table("downloads_url_chains", &["id", "url"], |r| chain.entry(r[0].int()).or_default().push(host(r[1].text())));
    db.table("downloads", &["id", "target_path", "start_time", "referrer", "tab_url", "site_url"], |r| {
        let mut hosts = chain.remove(&r[0].int()).unwrap_or_default();
        hosts.extend(r[3..].iter().map(|v| host(v.text())));
        load(&mut f, r[1].text(), hosts, chromium(r[2].int()));
    });
    Some(f)
}
fn read_firefox(db: &Db) -> Option<Found> {
    let mut f = Found::default();
    let mut places: HashMap<i64, String> = HashMap::new();
    if !db.table("moz_places", &["id", "url", "visit_count", "last_visit_date"], |r| {
        // Bookmarks that were never opened are in the same table.
        if r[3].int() > 0 {
            f.visit(r[1].text(), r[2].int(), firefox(r[3].int()));
        }
        places.insert(r[0].int(), host(r[1].text()));
    }) {
        return None;
    }
    db.table("moz_annos", &["place_id", "content", "dateAdded"], |r| {
        if let Some(p) = r[1].text().strip_prefix("file:///") {
            let from = places.get(&r[0].int()).cloned().unwrap_or_default();
            load(&mut f, &p.replace("%20", " ").replace('/', "\\"), vec![from], firefox(r[2].int()));
        }
    });
    Some(f)
}
fn load(f: &mut Found, file: &str, mut hosts: Vec<String>, when: Ft) {
    hosts.retain(|h| !h.is_empty());
    hosts.sort();
    hosts.dedup();
    let site = hosts.iter().any(|h| sigs::domain_hit(h).is_some() || sigs::domain_info(h).is_some());
    let named = test_name(file).is_some_and(|h| h.level != Info && has(sigs::exts(), &ext_of(file)));
    if site || named {
        f.loads.push(Load { file: file.into(), from: hosts.join(", "), when });
    }
}

pub fn check(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Browser history";
    let (l, r) = (&c.localdata, &c.roaming);
    // Browser, folder with its profiles, and the kind of history file.
    let chrome: &[(&str, String)] = &[
        ("Chrome", format!("{l}\\Google\\Chrome\\User Data")), ("Chrome Beta", format!("{l}\\Google\\Chrome Beta\\User Data")), ("Edge", format!("{l}\\Microsoft\\Edge\\User Data")),
        ("Brave", format!("{l}\\BraveSoftware\\Brave-Browser\\User Data")), ("Vivaldi", format!("{l}\\Vivaldi\\User Data")), ("Chromium", format!("{l}\\Chromium\\User Data")),
        ("Yandex", format!("{l}\\Yandex\\YandexBrowser\\User Data")), ("Opera", format!("{r}\\Opera Software\\Opera Stable")), ("Opera GX", format!("{r}\\Opera Software\\Opera GX Stable")),
        ("Opera GX", format!("{r}\\Opera Software\\Opera GX Stable\\_side_profiles")),
    ];
    let fox: &[(&str, String)] = &[
        ("Firefox", format!("{r}\\Mozilla\\Firefox\\Profiles")), ("LibreWolf", format!("{r}\\librewolf\\Profiles")), ("Waterfox", format!("{r}\\Waterfox\\Profiles")), ("Zen", format!("{r}\\zen\\Profiles")),
    ];
    let mut files: Vec<(&str, String, PathBuf, bool)> = vec![];
    for (set, name, is_fox) in [(chrome, "History", false), (fox, "places.sqlite", true)] {
        for (browser, dir) in set {
            let own = PathBuf::from(dir).join(name);
            if own.is_file() {
                files.push((browser, "Default".into(), own, is_fox));
            }
            for (profile, p, m) in list(dir) {
                if m.is_dir() && p.join(name).is_file() {
                    files.push((browser, profile, p.join(name), is_fox));
                }
            }
        }
    }
    let results: Vec<_> = std::thread::scope(|s| {
        let hs: Vec<_> = files.iter().map(|(_, _, p, is_fox)| s.spawn(move || {
            if std::fs::metadata(p).map_err(|e| e.to_string())?.len() > 1 << 30 {
                return Err("the file is larger than 1 GB".to_string());
            }
            let db = Db::open(p)?;
            if *is_fox { read_firefox(&db) } else { read_chromium(&db) }.ok_or("the file has an unknown layout".to_string())
        })).collect();
        hs.into_iter().map(|h| h.join().unwrap_or(Err("reading failed".into()))).collect()
    });
    let (mut sites, mut loads, mut read) = (vec![], vec![], vec![]);
    for ((browser, profile, path, _), r) in files.iter().zip(results) {
        let name = if profile == "Default" { browser.to_string() } else { format!("{browser} ({profile})") };
        let f = match r {
            Ok(f) => f,
            Err(e) => {
                o.skip(CHECK, format!("The history of {name} could not be read: {e}"));
                continue;
            }
        };
        let mut found: Vec<_> = f.sites.into_iter().collect();
        found.sort_by(|a, b| b.1.last.cmp(&a.1.last));
        for (h, s) in found {
            let times = format!("{h}: {} visit(s) in {name}, the last one {}", s.visits, fmt(s.last));
            if s.forum {
                o.add(Info, CHECK, "A cheat forum or a shop with cheats for many games was visited", format!("{times}. That is no proof of cheating."), s.last);
            } else {
                o.add(Medium, CHECK, format!("The website of a cheat was visited, matching '{}'", s.word), format!("{times}. A visit alone does not show that the cheat was used."), s.last);
            }
            sites.push(row![fmt(s.last), h, s.visits, name, if s.forum { "forum or shop" } else { "cheat site" }]);
        }
        let mut same: BTreeMap<(Level, String), Vec<(Ft, String)>> = BTreeMap::new();
        for d in f.loads {
            let gone = c.gone(&d.file);
            let (site, forum, named) = (sigs::domain_hit(&d.from), sigs::domain_info(&d.from).is_some(), test_name(&d.file));
            let (level, title) = match (&site, &named) {
                // A settings file is no cheat, but nobody needs one without it.
                (Some(w), _) => (if has(sigs::exts(), &ext_of(&d.file)) { High } else { Medium }, format!("A file was downloaded from a cheat site matching '{w}'")),
                (_, Some(h)) if h.level == High => (High, matches("Name of a downloaded file", h)),
                (_, Some(h)) if !h.soft => (Medium, matches("Name of a downloaded file", h)),
                _ if forum => (Medium, "A file was downloaded from a cheat forum or shop".into()),
                _ => (Info, "A downloaded file has a word in its name that is mostly harmless".into()),
            };
            same.entry((level, title)).or_default().push((d.when, format!("{} (from {}, with {name}){}", d.file, d.from, gone_text(gone))));
            loads.push(row![fmt(d.when), d.file, d.from, name, crate::checks::yes(!gone)]);
        }
        // One line for what belongs together; every file is in the report section.
        for ((level, title), mut v) in same {
            v.sort_by(|a, b| b.cmp(a));
            let more = if v.len() > 3 { format!("; and {} more, all listed in the report section", v.len() - 3) } else { String::new() };
            let text = v.iter().take(3).map(|x| x.1.as_str()).collect::<Vec<_>>().join("; ");
            o.add(level, CHECK, title, format!("{}{text}{more}", if v.len() > 1 { format!("{} files: ", v.len()) } else { String::new() }), v[0].0);
        }
        // A cleared history shows as one that starts today in a browser that has been here for long.
        let made = path.parent().and_then(|p| std::fs::metadata(p).ok()).map_or(0, |m| m.creation_time());
        let old = made > 0 && made + 7 * DAY < c.now;
        let short = f.pages == 0 || f.first + 12 * HOUR > c.now;
        if old && short {
            o.add(Info, CHECK, format!("The history of {name} is empty or starts today"), format!("The browser profile is from {}. The history was cleared, is set to clear itself, or this browser is hardly used.", fmt(made)), f.first);
        }
        read.push(row![name, f.pages, fmt(f.first), if old && short { "empty or new, in an older profile" } else { "" }]);
    }
    if files.is_empty() {
        o.skip(CHECK, "No browser history was found (looked for Chrome, Edge, Brave, Opera, Vivaldi, Yandex and Firefox).");
    }
    newest_first(&mut sites);
    newest_first(&mut loads);
    o.section("Browser history: visits to cheat sites and forums", &["LastVisit", "Site", "Visits", "Browser", "Kind"], sites);
    o.section("Browser history: downloads that match a cheat", &["When", "File", "From", "Browser", "FileExists"], loads);
    o.section("Browser history: what was read (only matches are shown)", &["Browser", "Pages", "OldestEntry", "Note"], read);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hosts() {
        for (u, h) in [("https://www.vape.gg/x?y=1", "vape.gg"), ("https://a@b.c:80/", "b.c"), ("https://google.com/search?q=neverlose.cc", "google.com"), ("file:///C:/x", ""), ("about:blank", "")] {
            assert_eq!(host(u), h, "{u}");
        }
    }
    #[test]
    fn matching() {
        let mut f = Found::default();
        // A search or a video about a cheat is no visit to its site.
        f.visit("https://google.com/search?q=neverlose.cc", 3, 5);
        f.visit("https://youtube.com/neverlose", 3, 5);
        assert!(f.sites.is_empty() && f.pages == 2);
        f.visit("https://neverlose.cc/market", 2, 9);
        f.visit("https://www.neverlose.cc/", 1, 7);
        f.visit("https://www.unknowncheats.me/forum", 1, 7);
        assert!(f.sites.len() == 2 && f.sites["neverlose.cc"].visits == 3 && f.sites["neverlose.cc"].last == 9 && f.sites["unknowncheats.me"].forum);
        load(&mut f, "C:\\d\\holiday.zip", vec!["mail.example".into()], 1);
        load(&mut f, "C:\\d\\neverlose crash guide.pdf", vec!["x.example".into()], 1);
        assert!(f.loads.is_empty());
        load(&mut f, "C:\\d\\neverlose.zip", vec!["x.example".into()], 1);
        load(&mut f, "C:\\d\\a.zip", vec!["cdn.neverlose.cc".into()], 1);
        assert_eq!(f.loads.len(), 2);
    }
}
