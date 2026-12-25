// Checks added in 3.3: what a file says, whatever it is called. Program files nobody is on record as starting (a DLL
// never is), files loaded in the game, and scripts that reach into the game.
use crate::checks::{is_link, newest_first, scanner_copy, text_of, walk};
use crate::native::{pe_file, Words};
use crate::row;
use crate::scan::*;
use crate::sigs::{self, ext_of, leaf, parent, Game, Level, Level::*};
use crate::win::*;
use std::collections::HashSet;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Text that puts other words in their place: reasons the game offers for reporting a player ("aimbot", "wallhack" and
/// these), and HLAE, a tool for making movies that hooks into the game openly.
const CONTEXT: &[&str] = &["teamharm", "textabuse", "voiceabuse", HLAE];
const HLAE: &str = "afxhook";
/// Sold cheats. A program that names several of them is more likely a scanner than a cheat.
pub const NAMES: &[&str] = &["neverlose", "aimware", "onetap", "gamesense", "nixware", "fatality", "memesense", "ev0lve"];

/// Cheat words that were found in a file, by group.
#[derive(Default)]
pub struct Text {
    pub off: Vec<&'static str>,
    pub inter: Vec<&'static str>,
    pub feat: Vec<&'static str>,
    pub targ: Vec<&'static str>,
    pub mem: Vec<&'static str>,
    pub names: Vec<&'static str>,
    server: Vec<&'static str>,
    list: Vec<&'static str>,
    context: Vec<&'static str>,
}
pub struct Reader {
    groups: [&'static [&'static str]; 9],
    finder: Words,
}
impl Reader {
    pub fn new() -> Reader {
        let [a, b, c, d] = sigs::groups();
        let cs = |v: &'static [&'static str]| if sigs::game() == Game::Cs { v } else { &[] };
        let groups = [a, b, c, d, sigs::MEMORY_API, cs(NAMES), cs(sigs::SERVER_SIDE), cs(sigs::OFFSET_LISTS), CONTEXT];
        Reader { groups, finder: Words::new(&groups.concat()) }
    }
    /// The text must be lower case.
    pub fn read(&self, low: &[u8]) -> Text {
        let mut found = vec![false; self.finder.count];
        self.finder.scan(low, &mut found);
        let mut at = 0;
        let mut next = |g: &'static [&'static str]| {
            let v = g.iter().zip(&found[at..]).filter(|x| *x.1).map(|x| *x.0).collect();
            at += g.len();
            v
        };
        let g = self.groups;
        let mut t = Text { off: next(g[0]), inter: next(g[1]), feat: next(g[2]), targ: next(g[3]), mem: next(g[4]), names: next(g[5]), server: next(g[6]), list: next(g[7]), context: next(g[8]) };
        // The CS2 names in the list all end like this.
        if !t.server.is_empty() {
            t.inter.retain(|w| !w.ends_with('0'));
        }
        // Next to the other reasons for a report, these two are reasons as well.
        if t.context.iter().filter(|w| **w != HLAE).count() >= 2 {
            t.feat.retain(|w| !["aimbot", "wallhack"].contains(w));
        }
        t
    }
}
pub fn first(v: &[&str], n: usize) -> String {
    v.iter().take(n).copied().collect::<Vec<_>>().join(", ")
}
impl Text {
    pub fn lists_cheats(&self) -> bool {
        self.names.len() >= 4
    }
    fn game_exe(&self) -> Option<&'static str> {
        self.targ.iter().copied().find(|w| ["csgo.exe", "cs2.exe"].contains(w))
    }
    /// Places in the game's memory that only a cheat needs. The names with "m_" are the game's own, and programs that
    /// read demos or run on a server hold them too, so those do not count here.
    pub fn offsets(&self) -> Option<String> {
        let off: Vec<&str> = self.off.iter().copied().filter(|w| w.starts_with("dw")).collect();
        if off.len() >= 2 {
            return Some(format!("holds CS memory offset names ({})", first(&off, 5)));
        }
        let list = self.list.first()?.trim_end_matches('/');
        (self.game_exe().is_some() || !self.mem.is_empty()).then(|| format!("loads the public list of CS memory offsets that free cheats use ({list})"))
    }
    fn read_call(&self) -> Option<&'static str> {
        self.mem.iter().copied().find(|w| ["readprocessmemory", "ntreadvirtualmemory"].contains(w))
    }
    /// A program that reads the memory of the game and names what cheats do with it.
    pub fn reads_game(&self) -> Option<String> {
        let game = self.game_exe()?;
        let feat: Vec<&str> = self.feat.iter().copied().filter(|w| !["bunnyhop", "autostrafe"].contains(w)).collect();
        let api = self.read_call()?;
        (feat.len() >= 3 && !self.lists_cheats() && !self.context.contains(&HLAE)).then(|| format!("names {game}, can read its memory ({api}) and names cheat features ({})", first(&feat, 6)))
    }
    /// A program that names the game and has the calls to put code into it.
    pub fn injects(&self) -> Option<String> {
        let game = self.game_exe()?;
        let all = ["writeprocessmemory", "createremotethread"].iter().all(|w| self.mem.contains(w));
        (all && !self.context.contains(&HLAE) && !self.lists_cheats()).then(|| format!("names {game} and holds the calls to put code into another program ({})", first(&self.mem, 5)))
    }
    /// For a file that only lies there, or a module in the game. Stricter than for a program that ran: the game's own files
    /// and server plugins hold interface names, variable names and "bunnyhop" (sv_enablebunnyhopping) too.
    pub fn judge(&self) -> Option<(Level, String)> {
        let feat: Vec<&str> = self.feat.iter().copied().filter(|w| !["bunnyhop", "autostrafe"].contains(w)).collect();
        // Interfaces only the client side of the game has.
        let client = self.inter.iter().filter(|w| w.contains("Client") || w.starts_with("VGUI") || w.starts_with("VEngineModel")).count();
        if let Some(why) = self.offsets() {
            let many = format!(", and names many cheats ({}); a scanner like this one does that too", first(&self.names, 6));
            Some(if self.lists_cheats() { (Medium, why + &many) } else { (High, why) })
        } else if let Some(why) = self.reads_game() {
            Some((High, why))
        } else if self.inter.len() >= 3 && client >= 2 && feat.len() >= 2 {
            Some((High, format!("asks the game engine for its internal interfaces ({}) and names cheat features ({})", first(&self.inter, 4), first(&feat, 6))))
        } else if self.inter.len() >= 3 && client >= 2 && feat.len() == 1 {
            Some((Medium, format!("asks the game engine for its internal interfaces ({}) and holds the word '{}'", first(&self.inter, 4), feat[0])))
        } else if !self.targ.is_empty() && feat.len() >= 3 || feat.len() == 2 && self.game_exe().is_some() && self.read_call().is_some() {
            Some((Medium, format!("names the game ({}) and cheat features ({})", first(&self.targ, 4), first(&feat, 6))))
        } else {
            None
        }
    }
}
/// Reads a program file and judges its text. Nothing when it cannot be read, is too large, or is a copy of this scanner.
pub fn judge_file(r: &Reader, path: &str) -> Option<(Level, String)> {
    if fs::metadata(path).ok()?.len() > 60 << 20 {
        return None;
    }
    let mut b = fs::read(path).ok()?;
    b.make_ascii_lowercase();
    if scanner_copy(&b) { None } else { r.read(&b).judge() }
}

const SCRIPTS: &[&str] = &[".py", ".pyw", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".ahk", ".au3", ".lua"];
/// Whether a word stands somewhere other than as an item of a quoted list, `'a', 'b', 'c'`. Scanners list what they look for.
fn used(t: &str, word: &str) -> bool {
    let quote = |c: Option<char>| matches!(c, Some('\'' | '"'));
    t.match_indices(word).any(|(i, _)| {
        let (before, after) = (&t[..i], &t[i + word.len()..]);
        let (mut b, mut a) = (before.trim_end().chars().rev(), after.chars());
        if !quote(b.next()) || !quote(a.next()) {
            return true;
        }
        b.find(|c| !c.is_whitespace()) != Some(',') && a.find(|c| !c.is_whitespace()) != Some(',')
    })
}
/// Judges a script by what it does to the game. The text must be lower case. An API only counts when it is called,
/// `name(`, so a list of such names in another scanner is no finding.
pub fn judge_script(g: Game, t: &str) -> Option<(Level, String)> {
    let targets: &[&str] = match g {
        Game::Cs => &["csgo.exe", "cs2.exe", "client_panorama.dll"],
        Game::Minecraft => &["javaw.exe"],
    };
    let any = |v: &[&'static str]| v.iter().copied().find(|w| t.contains(w));
    let game = targets.iter().copied().find(|w| t.contains(w))?;
    let begin = any(&["createremotethread(", "createremotethreadex(", "ntcreatethreadex(", "rtlcreateuserthread(", "queueuserapc(", "setthreadcontext("]);
    let write = any(&["writeprocessmemory(", "ntwritevirtualmemory("]);
    let read = any(&["readprocessmemory(", "ntreadvirtualmemory(", "import pymem", "from pymem", "import pymeow", "from pymeow", "import vmmpy", "import memprocfs"]);
    let name = |w: &str| w.trim_end_matches('(').to_string();
    if let (Some(b), Some(w)) = (begin, write) {
        return Some((High, format!("names {game}, writes into another program ({}) and starts code there ({})", name(w), name(b))));
    }
    if any(&["inject_dll(", "inject_python_interpreter("]).is_some() && read.is_some() {
        return Some((High, format!("names {game} and loads a DLL into another program")));
    }
    let [offsets, _, features, _] = sigs::groups();
    let held = |v: &[&'static str]| v.iter().copied().filter(|w| used(t, &w.to_ascii_lowercase())).collect::<Vec<_>>();
    let (off, feat) = (held(offsets), held(features));
    if (read.is_some() || write.is_some()) && off.iter().filter(|w| w.starts_with("dw")).count() >= 2 {
        return Some((High, format!("reads the memory of {game} with cheat offsets ({})", first(&off, 5))));
    }
    if (read.is_some() || write.is_some()) && g == Game::Cs {
        if let Some(l) = any(sigs::OFFSET_LISTS) {
            return Some((High, format!("reads the memory of {game} with the public list of offsets that free cheats use ({})", l.trim_end_matches('/'))));
        }
    }
    if (read.is_some() || write.is_some()) && (!off.is_empty() || !feat.is_empty()) {
        return Some((Medium, format!("names {game}, uses another program's memory and holds cheat words ({})", first(&[off, feat].concat(), 5))));
    }
    if let Some(w) = write {
        return Some((Medium, format!("names {game} and writes into another program ({})", name(w))));
    }
    // The line that starts a program has to be the one that speaks of injecting.
    let starts = |l: &str| ["subprocess.", "popen(", "os.system(", "start-process", "shellexecute", "rundll32"].iter().any(|w| l.contains(w));
    if t.contains(".dll") && t.lines().any(|l| l.contains("inject") && starts(l)) {
        return Some((Medium, format!("names {game} and starts another program to inject a DLL")));
    }
    None
}

struct Item {
    path: PathBuf,
    size: u64,
    when: Ft,
    script: bool,
}
struct Found {
    path: String,
    size: u64,
    when: Ft,
    script: bool,
    built: Ft,
    level: Level,
    why: String,
}
/// Programs unpack themselves deep into the temp folder, and so do cheats.
const TEMP_DEPTH: u32 = 12;
const READING: u64 = 16;
/// Scripts are small and come first, then the newest programs, so a time limit only costs old files. What installers
/// left deep in the temp folder can be thousands of files, so what is older than three days there comes last.
fn put_in_order(list: &mut [Item], temp: &str, now: Ft) {
    let temp = format!("{}\\", temp.trim_end_matches('\\').to_lowercase());
    list.sort_by_cached_key(|i| {
        let deep = i.path.to_string_lossy().to_lowercase().strip_prefix(&temp).is_some_and(|p| p.matches('\\').count() > 2);
        (!i.script, deep && i.when < now.saturating_sub(3 * DAY), std::cmp::Reverse(i.when))
    });
}
/// The folder a finding is listed under. All that lies below one folder in the temp folder came from one program.
fn shown_folder(path: &str, temp: &str) -> String {
    let temp = temp.trim_end_matches('\\');
    let below = path.get(temp.len()..).filter(|_| !temp.is_empty() && path[..temp.len()].eq_ignore_ascii_case(temp)).and_then(|p| p.strip_prefix('\\'));
    match below.and_then(|p| p.split_once('\\')) {
        Some((top, _)) => format!("{temp}\\{top} and its subfolders"),
        None => parent(path).into(),
    }
}
pub fn files(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Cheat text in files";
    let mut roots: Vec<(PathBuf, u32)> = vec![(c.desktop.clone().into(), 5), (c.downloads.clone().into(), 5), (c.documents.clone().into(), 5), (c.temp.clone().into(), TEMP_DEPTH),
        (c.roaming.clone().into(), 2), (c.localdata.clone().into(), 2), (c.progdata.clone().into(), 1), (c.profile.clone().into(), 1)];
    roots.extend(c.fixed_drives().map(|d| (format!("{}\\", d.letter).into(), 1)));
    let start = Instant::now();
    let list = Mutex::new(vec![]);
    let whole = walk(roots, Duration::from_secs(15), |name, path, m| {
        if m.is_dir() {
            return !is_link(m) && !["node_modules", ".git", "site-packages", "$recycle.bin", "system volume information", "windows"].contains(&name.to_lowercase().as_str());
        }
        let e = ext_of(name);
        let script = SCRIPTS.contains(&e.as_str());
        if (script && m.len() < 1 << 20) || ([".dll", ".exe", ".asi"].contains(&e.as_str()) && (8 << 10..40 << 20).contains(&m.len())) {
            // A copied file keeps its old date of change, so the later of the two dates counts.
            list.lock().unwrap().push(Item { path: path.into(), size: m.len(), when: m.last_write_time().max(m.creation_time()), script });
        }
        false
    });
    let mut list = list.into_inner().unwrap();
    put_in_order(&mut list, &c.temp, now());
    let mut seen = HashSet::new();
    list.retain(|i| seen.insert(i.path.to_string_lossy().to_lowercase()));
    let reader = Reader::new();
    let walked = start.elapsed().as_secs_f32();
    let end = Instant::now() + Duration::from_secs(READING);
    let (next, read) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let found = Mutex::new(vec![]);
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| loop {
                let Some(i) = list.get(next.fetch_add(1, Relaxed)) else { break };
                if Instant::now() > end {
                    break;
                }
                read.fetch_add(1, Relaxed);
                let Ok(mut b) = fs::read(&i.path) else { continue };
                let path = i.path.to_string_lossy().into_owned();
                let hit = if i.script {
                    let t = text_of(&b).to_lowercase();
                    if scanner_copy(t.as_bytes()) { None } else { judge_script(c.game, &t) }
                } else {
                    let built = pe_file(&b).0;
                    b.make_ascii_lowercase();
                    // The signature is only looked at when there is something to excuse.
                    let t = reader.read(&b);
                    let hit = t.judge().filter(|x| x.0 == High).or_else(|| t.injects().map(|w| (High, w))).or_else(|| t.judge()).filter(|_| !scanner_copy(&b) && !c.sig(&path).known());
                    if let Some((level, why)) = hit {
                        found.lock().unwrap().push(Found { path, size: i.size, when: i.when, script: false, built, level, why });
                    }
                    continue;
                };
                if let Some((level, why)) = hit {
                    found.lock().unwrap().push(Found { path, size: i.size, when: i.when, script: true, built: 0, level, why });
                }
            });
        }
    });
    let read = read.into_inner();
    o.note(format!("{read} of {} program files and scripts were read. Finding them took {walked:.1} s, reading {:.1} s", list.len(), start.elapsed().as_secs_f32() - walked));
    if !whole {
        o.skip(CHECK, "Not every folder was looked at within 15 seconds.");
    }
    if read < list.len() {
        o.skip(CHECK, format!("Stopped after {READING} seconds: {read} of {} program files and scripts were read. Scripts and new files came first, old files deep in the temp folder last.", list.len()));
    }
    let mut found = found.into_inner().unwrap();
    // Newest first, so the limit below only leaves out older ones.
    found.sort_by(|a, b| b.when.cmp(&a.when).then_with(|| a.path.cmp(&b.path)));
    let mut rows = vec![];
    for level in [High, Medium] {
        let mut items = vec![];
        for f in found.iter().filter(|f| f.level == level) {
            rows.push(row![fmt(f.when), level.name(), f.path, f.size.div_ceil(1024), fmt(f.built), f.why]);
            // Programs that ran were judged by the check of programs that ran.
            if !f.script && c.read.lock().unwrap().contains(&f.path.to_lowercase()) {
                continue;
            }
            let title = match (f.script, level) {
                (true, High) => "A script reaches into the game like an injector or cheat",
                (true, _) => "A script looks made for injecting into the game",
                (_, High) => "An unsigned program file holds the text of a cheat or injector",
                _ => "An unsigned program file holds some cheat-related text",
            };
            items.push(Pending { title, folder: shown_folder(&f.path, &c.temp), name: leaf(&f.path).into(), detail: format!("{} {}", f.path, f.why), when: f.when });
        }
        let n = grouped_as(o, level, CHECK, items, 30, "Each was judged by its text, not by its name.");
        if n > 30 {
            o.skip(CHECK, format!("{n} places held such files; the first 30 are listed as findings."));
        }
    }
    newest_first(&mut rows);
    o.section("Cheat text in files: programs and scripts", &["Changed", "Level", "File", "SizeKB", "Built", "Text"], rows);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn level(t: &str) -> Option<Level> {
        Reader::new().read(t.to_ascii_lowercase().as_bytes()).judge().map(|x| x.0)
    }
    #[test]
    fn reading_order() {
        let now = 1000 * DAY;
        let item = |p: &str, days: u64, script| Item { path: p.into(), size: 1, when: now - days * DAY, script };
        let mut list = vec![
            item("C:\\U\\Temp\\a\\b\\c\\old.dll", 7, false),
            item("C:\\U\\Documents\\a\\b\\c\\d\\older.dll", 400, false),
            item("C:\\U\\temp\\a\\b\\c\\d\\e\\new.dll", 1, false),
            item("C:\\U\\Temp\\near.dll", 50, false),
            item("C:\\U\\Temp\\a\\b\\c\\x.ps1", 90, true),
        ];
        put_in_order(&mut list, "C:\\U\\Temp\\", now);
        let names: Vec<_> = list.iter().map(|i| i.path.file_name().unwrap().to_str().unwrap()).collect();
        assert_eq!(names, ["x.ps1", "new.dll", "near.dll", "older.dll", "old.dll"]);
    }
    #[test]
    fn folder_shown() {
        let f = |p: &str| shown_folder(p, "C:\\U\\Temp\\");
        assert_eq!(f("c:\\u\\temp\\a\\b\\c\\x.dll"), "C:\\U\\Temp\\a and its subfolders");
        assert_eq!(f("C:\\U\\Temp\\x.dll"), "C:\\U\\Temp");
        assert_eq!(f("C:\\U\\Temporary\\a\\x.dll"), "C:\\U\\Temporary\\a");
        assert_eq!(f("D:\\é\\a\\x.dll"), "D:\\é\\a");
    }
    #[test]
    fn program_text() {
        // An internal cheat, whatever the file is called.
        assert!(level("VClient018 VEngineClient014 VClientEntityList003 aimbot triggerbot") == Some(High));
        assert!(level("dwLocalPlayer dwEntityList") == Some(High));
        // The game's own files, a server plugin, one word alone.
        assert!(level("VClient018 VEngineClient014 VClientEntityList003 sv_enablebunnyhopping m_iShotsFired m_flFlashDuration") == None);
        assert!(level("VEngineCvar007 GameMovement001 VMaterialSystem080 aimbot wallhack") == None);
        assert!(level("a guide about the aimbot") == None);
        // Reasons for reporting a player, and the same in a cheat that reports players.
        assert!(level("VClient018 VEngineClient014 VClientEntityList003 aimbot wallhack speedhack teamharm textabuse voiceabuse") == None);
        assert!(level("VClient018 VEngineClient014 VClientEntityList003 aimbot wallhack teamharm textabuse triggerbot spinbot") == Some(High));
    }
    #[test]
    fn cs2_text() {
        // Internal and external cheats for CS2, among them ones that load their offsets from the web.
        assert!(level("Source2Client002 Source2EngineToClient001 SchemaSystem_001 aimbot triggerbot") == Some(High));
        assert!(level("dwLocalPlayerPawn dwEntityList") == Some(High) && level("dwLocalPlayerPawn dwLocalPlayerController") == None);
        assert!(level("cs2.exe raw.githubusercontent.com/a2x/cs2-dumper/main/output/offsets.json") == Some(High));
        assert!(level("see github.com/a2x/cs2-dumper/ for more") == None);
        assert!(level("cs2.exe ReadProcessMemory aimbot triggerbot skinchanger") == Some(High) && level("cs2.exe ReadProcessMemory aimbot triggerbot") == Some(Medium));
        // Text of .NET programs is stored with two bytes a letter.
        let wide: Vec<u8> = "cs2.exe ReadProcessMemory aimbot triggerbot radar hack".to_lowercase().encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        assert!(Reader::new().read(&wide).judge().map(|x| x.0) == Some(High));
        // A server plugin, a movie tool, a demo reader, a statistics program.
        let kit = "SchemaSystem_001 Source2Client002 Source2EngineToClient001 NetworkClientService_001 GameResourceServiceClientV001";
        assert!(level(&format!("{kit} Source2Server001 GameResourceServiceServerV001 aimbot wallhack triggerbot")) == None);
        assert!(level(&format!("{kit} aimbot triggerbot")) == Some(High));
        assert!(level("AfxHookSource2 Source2Client002 Source2EngineToClient001 SchemaSystem_001 cs2.exe") == None);
        assert!(level("m_iShotsFired m_flFlashDuration m_vecViewOffset m_aimPunchAngle ReadProcessMemory") == None);
        assert!(level("cs2.exe ReadProcessMemory aimbot") == None);
        // Another scanner names many cheats. That is worth a look, but no proof.
        assert!(level("cs2.exe ReadProcessMemory aimbot triggerbot wallhack neverlose aimware onetap nixware") == Some(Medium));
        assert!(level("dwLocalPlayer dwEntityList neverlose aimware onetap nixware") == Some(Medium));
    }
    #[test]
    fn injectors() {
        let i = |t: &str| Reader::new().read(t.to_ascii_lowercase().as_bytes()).injects().is_some();
        assert!(i("csgo.exe VirtualAllocEx WriteProcessMemory CreateRemoteThread"));
        assert!(!i("csgo.exe WriteProcessMemory") && !i("game.exe WriteProcessMemory CreateRemoteThread"));
        assert!(!i("csgo.exe WriteProcessMemory CreateRemoteThread neverlose aimware onetap nixware"));
        assert!(!i("csgo.exe AfxHookSource.dll WriteProcessMemory CreateRemoteThread"));
    }
    #[test]
    fn scripts() {
        let s = |t: &str| judge_script(Game::Cs, &t.to_lowercase()).map(|x| x.0);
        assert!(s("find_pid('csgo.exe'); k32.WriteProcessMemory(h, a); k32.CreateRemoteThread(h, 0)") == Some(High));
        assert!(s("import pymem\npm = pymem.Pymem('cs2.exe')\ndwEntityList = 1\ndwLocalPlayer = 2") == Some(High));
        assert!(s("if name == 'csgo.exe': subprocess.run([sys.executable, inject_py, 'x.dll'])") == Some(Medium));
        assert!(s("import pyMeow as pm\nget('https://raw.githubusercontent.com/a2x/cs2-dumper/main/output/offsets.json')\nopen_process('cs2.exe')") == Some(High));
        assert!(s("get('https://github.com/a2x/cs2-dumper/') # cs2.exe") == None);
        // Another program, a word list, a launcher, a log reader.
        assert!(s("find_pid('notepad.exe'); WriteProcessMemory(h); CreateRemoteThread(h)") == None);
        assert!(s("words = ['csgo.exe', 'WriteProcessMemory', 'CreateRemoteThread', 'inject']") == None);
        assert!(s("ReadProcessMemory(h); find('csgo.exe', @('dwLocalPlayer', 'dwEntityList',\n 'aimbot', 'dwForceJump'))") == None);
        assert!(s("import pymem; 'cs2.exe'; o['dwLocalPlayer']; o.get('dwEntityList')") == Some(High));
        assert!(s("# csgo.exe, DLLs that inject.dll\nStart-Process notepad") == None);
        assert!(s("start steam://run/730 & rem csgo.exe") == None);
        assert!(s("open('console.log') # written by csgo.exe; subprocess") == None);
        // What a script does to CS is no business of a Minecraft scan.
        assert!(judge_script(Game::Minecraft, "csgo.exe writeprocessmemory( createremotethread(").is_none());
    }
}
