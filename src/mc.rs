// Checks for Minecraft Java Edition: the running game, its memory, mod files, logs and accounts.
// The command line, the logs and the account files hold login tokens, so no line of them is ever quoted.
use crate::checks::{has, is_link, newest_first, quiet, read_text, text_of, walk, yes, Rows};
use crate::native::*;
use crate::row;
use crate::scan::*;
use crate::sigs::{self, ext_of, leaf, parent, test_name, Level::*};
use crate::win::*;
use crate::zip::{gunzip, Json, Zip};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Duration;

/// Cheat clients by the package their own classes live in. One such name can stand in a block list of an honest client,
/// so it takes several different classes of a package before it counts.
const PACKAGES: &[(&str, &str)] = &[
    ("net/wurstclient/", "Wurst"), ("meteordevelopment/meteorclient/", "Meteor Client"), ("net/ccbluex/liquidbounce/", "LiquidBounce"),
    ("me/deftware/aristois/", "Aristois"), ("org/rusherhack/", "RusherHack"), ("org/bleachhack/", "BleachHack"), ("thunder/hack/", "ThunderHack"),
    ("me/zeroeightsix/kami/", "KAMI"), ("org/kamiblue/", "KAMI Blue"), ("com/lambda/client/", "Lambda"), ("cc/novoline/", "Novoline"),
    ("com/alan/clients/", "Rise"), ("wtf/moonlight/", "Moonlight"), ("today/opai/", "Opai"), ("dev/tenacity/", "Tenacity"), ("skid/krypton/", "Krypton client"),
    ("dev/krypton/", "Krypton client"), ("dev/gambleclient/", "Gamble client"),
];
/// Mod numbers of cheat clients.
const CHEAT_IDS: &[(&str, &str)] = &[
    ("wurst", "Wurst"), ("meteor-client", "Meteor Client"), ("liquidbounce", "LiquidBounce"), ("aristois", "Aristois"), ("bleachhack", "BleachHack"),
    ("thunderhack", "ThunderHack"), ("rusherhack", "RusherHack"), ("kamiblue", "KAMI Blue"), ("salhack", "SalHack"),
];
/// Mods that do one thing most servers forbid. The second value says what, the third how strongly it counts.
const DOUBTFUL: &[(&str, &str, bool)] = &[
    ("baritone", "walks and mines by itself", true), ("xray", "shows ores through walls", true), ("x-ray", "shows ores through walls", true), ("advanced-xray", "shows ores through walls", true),
    ("advanced_xray", "shows ores through walls", true), ("advanced-xray-fabric", "shows ores through walls", true), ("freecam", "lets the camera leave the player", false),
];
/// Class names of cheat modules. Checked against about 1500 ordinary mods: none of them has any.
const MODULES: &[&str] = &[
    "killaura", "aimassist", "autoclicker", "triggerbot", "autocrystal", "crystalaura", "antikb", "antiknockback", "nofall", "selfdestruct", "playeresp",
    "storageesp", "chestesp", "anchormacro", "wallhack", "aimbot", "cheststealer", "bunnyhop", "bhop", "bedaura", "tpaura", "clickaura", "criticals", "scaffoldwalk", "autoanchor",
    "hitboxes", "backtrack", "nametagesp", "autototem", "autopot", "fastplace", "noslow",
];
/// Folders that only exist where the cheat client was started, next to the mods folder.
const FOLDERS: &[(&str, &str)] = &[
    ("wurst", "Wurst"), ("meteor-client", "Meteor Client"), ("liquidbounce", "LiquidBounce"), ("aristois", "Aristois"), ("rusherhack", "RusherHack"),
    ("bleachhack", "BleachHack"), ("thunderhackrecode", "ThunderHack"), ("kamiblue", "KAMI Blue"), ("salhack", "SalHack"), ("fdpclient", "FDPClient"), ("novoline", "Novoline"),
];

/// True for the Java program of a running game. Launchers, servers and build tools are Java programs too.
pub fn is_game(p: &Proc) -> bool {
    has(&["javaw.exe", "java.exe"], &p.name.to_lowercase()) && game_line(&command_line(p.pid))
}
fn game_line(line: &str) -> bool {
    let l = line.to_lowercase();
    let any = |v: &[&str]| v.iter().any(|x| l.contains(x));
    any(&["net.minecraft.client", "--gamedir", "--accesstoken", "launchwrapper", "knotclient", "bootstraplauncher", "modlauncher", "com.moonsworth.lunar", "net.badlion",
        "org.prismlauncher.entrypoint", "org.multimc.entrypoint", "-dminecraft.launcher"]) && !any(&["server.jar", "gradle", " nogui"])
}
/// Splits a command line the way Windows does it, near enough for paths in quotes.
fn split(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut quoted) = (vec![], String::new(), false);
    for ch in line.chars() {
        match ch {
            '"' => quoted = !quoted,
            ' ' if !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}
/// Arguments worth showing: what each does, its value, and whether it counts.
fn arguments(args: &[String]) -> Vec<(&'static str, String, bool)> {
    // Agents that launchers and well known tools bring along.
    const NORMAL: &[&str] = &["theseus", "modrinth", "authlib-injector", "lunar", "badlion", "feather", "ely.by", "elyby", "tlskincape", "tlauncher", "legacylauncher", "log4j", "jmxremote", "idea_rt",
        "essential", "curseforge", "prism", "multimc", "async-profiler", "spark", "labymod", "nide8auth"];
    let mut out = vec![];
    for a in args {
        let low = a.to_lowercase();
        let after = |k: &str| low.starts_with(k).then(|| a[k.len()..].to_string());
        let normal = |v: &str| NORMAL.iter().any(|n| v.to_lowercase().contains(n));
        if let Some(v) = after("-javaagent:") {
            // What follows "=" can be a login.
            let v = v.split('=').next().unwrap_or("").to_string();
            let n = normal(&v);
            out.push(("Java agent, which can change the game while it runs", v, !n));
        } else if let Some(v) = after("-agentpath:").or_else(|| after("-agentlib:")) {
            let v = v.split('=').next().unwrap_or("").to_string();
            let n = normal(&v);
            out.push(("Native agent, which can change the game while it runs", v, !n));
        } else if let Some(v) = after("-xbootclasspath/p:").or_else(|| after("-xbootclasspath/a:")) {
            let n = normal(&v);
            out.push(("Classes put in front of Java's own", v, !n));
        } else if let Some(v) = after("-dfabric.addmods=").or_else(|| after("-dloader.addmods=")) {
            out.push(("Mods loaded from outside the mods folder", v, false));
        } else if low == "-noverify" || low == "-xverify:none" {
            out.push(("Checking of loaded classes is switched off", String::new(), false));
        }
    }
    out
}
/// Folder of the running game, if the command line gives it away.
fn game_dir(args: &[String]) -> Option<PathBuf> {
    if let Some(i) = args.iter().position(|a| a.eq_ignore_ascii_case("--gameDir")) {
        return args.get(i + 1).map(PathBuf::from);
    }
    let natives = args.iter().find_map(|a| a.strip_prefix("-Djava.library.path="))?;
    let base = Path::new(natives).parent()?;
    ["minecraft", ".minecraft"].iter().map(|n| base.join(n)).find(|p| p.is_dir())
}

pub fn process(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Minecraft process";
    let games = c.games();
    if games.is_empty() {
        o.add(Info, CHECK, "Minecraft is not running", "Start the game and scan again to check what is loaded into it. Looked for: javaw.exe and java.exe running Minecraft Java Edition.", 0);
    }
    let shell = c.procs.iter().filter(|p| p.name.eq_ignore_ascii_case("explorer.exe") && p.started > 0).map(|p| p.started).min().unwrap_or(0);
    let (mut rows, mut settings): (Rows, Rows) = (vec![], vec![]);
    for g in games {
        c.game_starts.lock().unwrap().push(g.started);
        let args = split(&command_line(g.pid));
        let dir = game_dir(&args).map_or(String::new(), |d| d.to_string_lossy().into_owned());
        o.add(Info, CHECK, format!("{} is running Minecraft (PID {})", g.name, g.pid), format!("{}{}", g.path, if dir.is_empty() { String::new() } else { format!(", game folder {dir}") }), g.started);
        if g.started > 0 && shell > g.started {
            o.add(Medium, CHECK, "explorer.exe was restarted after the game started", "Restarting Explorer wipes the program traces it holds in memory.", shell);
        }
        for (what, value, odd) in arguments(&args) {
            let hit = test_name(&value).filter(|h| h.level != Info);
            if let Some(h) = &hit {
                o.add(h.level, CHECK, matches("A start setting of the game", h), format!("{what}: {value}"), g.started);
            } else if odd {
                o.add(Medium, CHECK, format!("The game was started with a {}", what.replacen("Java agent", "Java agent of unknown origin", 1).replacen("Native agent", "native agent of unknown origin", 1).replacen("Classes put", "setting that has classes put", 1)), format!("{value}. Some launchers use such a file too; ask what it is."), g.started);
            }
            settings.push(row![g.name, what, value]);
        }
        // Java's own files, those of the game folder, and the libraries mods unpack.
        let java = parent(parent(&g.path)).to_string();
        let mods = match modules(g.pid) {
            Ok(m) => m,
            Err(e) => {
                o.skip(CHECK, format!("Could not read the module list of {}: {e}", g.name));
                continue;
            }
        };
        let mods: Vec<String> = mods.into_iter().filter(|m| !c.in_windows(m)).collect();
        c.sigs.warm(&mods);
        for m in &mods {
            let (s, low) = (c.sig(m), leaf(m).to_lowercase());
            let own = starts(m, &java);
            if own && !s.known() && !low.contains("inject") {
                continue;
            }
            // Mouse and keyboard hooks for Java. Java clickers are built on it, a few chat and voice mods too.
            let hook = low.starts_with("jnativehook");
            let natives = m.to_lowercase().contains("natives") || ["lwjgl", "glfw", "openal", "jemalloc", "jna", "jnidispatch", "jansi", "sqlite", "netty", "opus", "rnnoise", "speex", "imgui", "discord", "text2speech",
                "sapiwrapper", "java-objc", "jinput", "jcef", "libcef", "webp", "zstd", "lz4", "freetype", "shaderc", "spvc", "nanovg", "stb", "tinyfd", "xxhash"].iter().any(|n| low.contains(n));
            match test_name(m) {
                Some(h) if h.level == High => o.add(High, CHECK, matches("Module name", &h), &m[..], 0),
                _ if hook => o.add(Medium, CHECK, "A Java library that reads and presses mouse buttons is loaded in the game", format!("{m}. Auto clickers written in Java use JNativeHook, and so do a few voice mods. Ask which mod brings it."), 0),
                _ if !s.known() && !natives && !own && (c.loose(m) || c.gone(m)) => o.add(Medium, CHECK, "An unsigned DLL from a user folder is loaded in the game", format!("{m} (signature: {}){}. Injected clients look like this.", s.status, gone_text(c.gone(m))), 0),
                _ => {}
            }
            if !s.known() || hook {
                rows.push(row![g.name, m, s.status, if natives { "library of the game or a mod" } else { "" }]);
            }
        }
    }
    // Settings that reach every Java program without showing on its command line.
    for (root, key, who) in [(HKCU, "Environment", "this user"), (HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", "all users")] {
        for n in ["JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"] {
            let v = reg_str(root, key, n);
            if v.is_empty() {
                continue;
            }
            let odd = arguments(&split(&v)).iter().any(|a| a.2);
            o.add(if odd { Medium } else { Info }, CHECK, format!("A hidden setting is added to every Java program ({n})"), format!("For {who}: {v}{}", if odd { ". It loads code into the game without showing on its command line." } else { "" }), 0);
            settings.push(row!["Windows setting", n, v]);
        }
    }
    for p in c.procs.iter().filter(|p| has(&["javaw.exe", "java.exe"], &p.name.to_lowercase()) && !c.games().iter().any(|g| g.pid == p.pid)) {
        let args = split(&command_line(p.pid));
        let Some(jar) = args.iter().position(|a| a == "-jar").and_then(|i| args.get(i + 1)) else { continue };
        match test_name(jar).filter(|h| h.level != Info) {
            Some(h) => o.add(h.level, CHECK, matches("A running Java program", &h), &jar[..], p.started),
            None => o.add(Info, CHECK, "Another Java program is running", format!("{jar}. Launchers and servers are Java programs too; so are some auto clickers."), p.started),
        }
        settings.push(row![p.name, "Other Java program", jar]);
    }
    o.section("Minecraft process: DLLs that are not signed", &["Process", "Module", "Signature", "Note"], rows);
    o.section("Minecraft process: start settings worth a look", &["Process", "Setting", "Value"], settings);
}

pub fn memory(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Minecraft memory";
    let games = c.games();
    if games.is_empty() {
        return o.skip(CHECK, "Minecraft is not running.");
    }
    let mut rows = vec![];
    for g in games {
        let tag = format!("{} (PID {})", g.name, g.pid);
        // 1. Classes of cheat clients. Java keeps the name of every class it has loaded.
        let names: Vec<&str> = PACKAGES.iter().map(|p| p.0).collect();
        match names_in_process(g.pid, &names, Duration::from_secs(40)) {
            Err(e) => {
                o.skip(CHECK, format!("{tag}: {e}"));
                continue;
            }
            Ok((found, whole, mb)) => {
                o.note(format!("{tag}: {mb} MB read, classes seen per package: {:?}", found.iter().map(|f| f.len()).collect::<Vec<_>>()));
                if !whole {
                    o.skip(CHECK, format!("{tag}: stopped after 40 seconds; {mb} MB were read."));
                }
                for ((pack, client), f) in PACKAGES.iter().zip(&found).filter(|x| !x.1.is_empty()) {
                    let mut some: Vec<&str> = f.iter().map(|s| s.as_str()).collect();
                    some.sort();
                    let text = format!("{tag} holds {} class names from {pack}, for example {}", some.len(), some.iter().take(4).copied().collect::<Vec<_>>().join(", "));
                    if some.len() >= 8 {
                        o.add(High, CHECK, format!("The cheat client {client} is in the memory of the game"), text, g.started);
                    } else {
                        o.add(Info, CHECK, format!("The name of the cheat client {client} stands in the memory of the game"), format!("{text}. So few names come from a block list or a log, not from the client itself."), g.started);
                    }
                    rows.push(row![tag, client, some.len(), some.iter().take(12).copied().collect::<Vec<_>>().join(", ")]);
                }
            }
        }
        // 2. Injected code: Java makes executable memory all the time, but never puts a Windows program or a menu into it.
        let words = Words::new(sigs::MEM_MARKERS);
        match scan_memory(g.pid, &words, Duration::from_secs(30)) {
            Err(e) => o.skip(CHECK, format!("{tag}: {e}")),
            Ok(r) => {
                if r.timed_out {
                    o.skip(CHECK, format!("{tag}: the search for injected code stopped after 30 seconds."));
                }
                for a in &r.allocs {
                    let place = format!("{tag} at 0x{:X}: {} KB executable, protection {}", a.base, a.exec / 1024, a.prot);
                    if !a.pe.is_empty() {
                        o.add(High, CHECK, "A program image sits in game memory outside the module list (manual map)", format!("{place}. {}", a.pe), g.started);
                    } else if !a.found.is_empty() {
                        o.add(High, CHECK, "Menu framework (ImGui) text found in executable game memory outside any module", place, g.started);
                    }
                }
                for (_, _, file) in r.unlisted {
                    let p = c.device_path(&file);
                    if !p.is_empty() && !c.in_windows(&p) && (c.gone(&p) || !c.sig(&p).known()) {
                        o.add(Medium, CHECK, "An unsigned or deleted file is mapped into the game but missing from its module list", format!("{tag}: {p}{}", gone_text(c.gone(&p))), g.started);
                    }
                }
            }
        }
    }
    o.section("Minecraft memory: names of cheat clients", &["Process", "Client", "Classes", "Examples"], rows);
}

// ---------------------------------------------------------------- mod files
#[derive(Default, Clone)]
struct Mod {
    id: String,
    version: String,
    /// Clients whose package has at least five classes in here.
    clients: Vec<&'static str>,
    modules: Vec<String>,
    classes: usize,
    short: usize,
    meta: bool,
    inner: Vec<String>,
}
fn look(z: &Zip, depth: u32, seen: &Mutex<HashSet<(String, u32)>>) -> Mod {
    let mut m = Mod::default();
    let mut packs = vec![0usize; PACKAGES.len()];
    for it in &z.items {
        let low = it.name.to_lowercase();
        if let Some(n) = low.strip_suffix(".class") {
            m.classes += 1;
            let name = n.rsplit('/').next().unwrap_or(n).split('$').next().unwrap_or("");
            m.short += (name.chars().count() <= 2) as usize;
            if MODULES.contains(&name) && !m.modules.iter().any(|x| x == name) {
                m.modules.push(name.into());
            }
            for (i, p) in PACKAGES.iter().enumerate() {
                packs[i] += low.starts_with(p.0) as usize;
            }
        }
        m.meta |= ["mcmod.info", "litemod.json", "quilt.mod.json", "meta-inf/mods.toml", "meta-inf/neoforge.mods.toml", "fabric.mod.json"].contains(&low.as_str()) || low.ends_with("mixins.json") || low.starts_with("net/minecraft/client/main/");
    }
    if let Some(j) = z.text("fabric.mod.json").and_then(|t| Json::parse(&t)) {
        m.id = j.get("id").text().to_string();
        m.version = j.get("version").text().to_string();
    } else if let Some(t) = z.text("META-INF/mods.toml").or_else(|| z.text("META-INF/neoforge.mods.toml")) {
        m.id = t.lines().find_map(|l| l.trim().strip_prefix("modId").and_then(|r| r.trim_start().strip_prefix('=')).map(|v| v.split('#').next().unwrap_or("").trim().trim_matches(['"', '\'']).to_string())).unwrap_or_default();
    } else if let Some(t) = z.text("mcmod.info") {
        let j = Json::parse(&t);
        let first = j.as_ref().and_then(|j| j.items().into_iter().next());
        // Either a list of mods, or a list inside "modList".
        let one = match j.as_ref().map(|j| j.get("modList")) {
            Some(Json::List(v)) => v.first(),
            _ => first,
        };
        m.id = one.map_or(String::new(), |x| x.get("modid").text().to_string());
        m.version = one.map_or(String::new(), |x| x.get("version").text().to_string());
    }
    m.clients = PACKAGES.iter().zip(&packs).filter(|x| *x.1 >= 5).map(|x| x.0 .1).collect();
    // Mods packed into mods. The common ones are in every second file, so each is read once.
    if depth < 2 {
        for it in z.items.iter().filter(|i| i.name.to_lowercase().ends_with(".jar") && i.size < 48 << 20).take(120) {
            m.inner.push(it.name.rsplit('/').next().unwrap_or("").into());
            if !seen.lock().unwrap().insert((it.name.clone(), it.crc)) {
                continue;
            }
            let Some(sub) = z.read(it, 48 << 20).and_then(Zip::from_bytes).map(|z| look(&z, depth + 1, seen)) else { continue };
            m.clients.extend(sub.clients);
            m.modules.extend(sub.modules);
            if CHEAT_IDS.iter().any(|x| x.0 == sub.id) || DOUBTFUL.iter().any(|x| x.0 == sub.id) {
                m.inner.push(format!("id:{}", sub.id));
            }
        }
    }
    m
}
struct Jar {
    path: String,
    size: u64,
    made: Ft,
    from: String,
    what: Option<Mod>,
    program: bool,
}
/// Where launchers keep their game folders.
fn roots(c: &Ctx) -> Vec<PathBuf> {
    let (r, p, l) = (&c.roaming, &c.profile, &c.localdata);
    let mut v: Vec<String> = [".minecraft", "PrismLauncher\\instances", "PolyMC\\instances", "MultiMC\\instances", "ModrinthApp\\profiles", "com.modrinth.theseus\\profiles", "gdlauncher_next\\instances",
        "gdlauncher_carbon\\data\\instances", "ATLauncher\\instances", ".technic\\modpacks", ".feather", "Badlion Client", ".tlauncher", ".sklauncher"].iter().map(|x| format!("{r}\\{x}")).collect();
    v.extend(["curseforge\\minecraft\\Instances", ".lunarclient\\offline", ".lunarclient\\profiles", ".feather"].iter().map(|x| format!("{p}\\{x}")));
    v.extend([format!("{}\\Curse\\Minecraft\\Instances", c.documents), format!("{l}\\ATLauncher\\instances")]);
    for d in c.fixed_drives() {
        v.extend(["MultiMC\\instances", "PrismLauncher\\instances", "curseforge\\minecraft\\Instances"].iter().map(|x| format!("{}\\{x}", d.letter)));
    }
    let mut v: Vec<PathBuf> = v.into_iter().map(PathBuf::from).collect();
    v.extend(c.games().iter().filter_map(|g| game_dir(&split(&command_line(g.pid)))));
    v.retain(|p| p.is_dir());
    v
}
/// The mods a Fabric log lists at the start of a game: "\t- sodium 0.6.0". Nested ones are left out.
fn loaded(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut on = false;
    for l in text.lines() {
        if l.contains(": Loading ") && l.trim_end().ends_with("mods:") {
            on = true;
            out.clear();
        } else if on {
            let t = l.trim_start();
            if let Some(x) = t.strip_prefix("- ").filter(|_| l.starts_with(['\t', ' '])) {
                out.push(x.split_whitespace().next().unwrap_or("").to_string());
            } else if !(t.starts_with("|--") || t.starts_with("\\--")) {
                on = false;
            }
        }
    }
    out
}
/// Cheat clients that a log or crash report names. Chat is left out: anybody can write a name there.
fn in_log(text: &str) -> Vec<&'static str> {
    let mut hits: BTreeMap<&str, usize> = BTreeMap::new();
    for l in text.lines().filter(|l| !l.contains("[CHAT]")) {
        // Class names with dots or slashes, as in error lines.
        let low = l.to_lowercase().replace('/', ".");
        for (p, client) in PACKAGES {
            if low.contains(&p.replace('/', ".")) {
                *hits.entry(client).or_default() += 1;
            }
        }
    }
    hits.into_iter().filter(|x| x.1 >= 3).map(|x| x.0).collect()
}

pub fn mods(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Minecraft mods";
    let roots = roots(c);
    if roots.is_empty() {
        return o.skip(CHECK, "No Minecraft folder was found in the usual places.");
    }
    // 1. Mod files, game versions, logs and folders of clients.
    let (files, logs, dirs) = (Mutex::new(vec![]), Mutex::new(vec![]), Mutex::new(vec![]));
    let done = walk(roots.iter().map(|r| (r.clone(), 6)).collect(), Duration::from_secs(30), |name, path, m| {
        let low = name.to_lowercase();
        let up = path.parent().and_then(|p| p.file_name()).map_or(String::new(), |x| x.to_string_lossy().to_lowercase());
        if m.is_dir() {
            if let Some((_, client)) = FOLDERS.iter().find(|f| f.0 == low) {
                dirs.lock().unwrap().push((path.to_string_lossy().into_owned(), *client, m.last_write_time()));
            }
            return !has(&["assets", "libraries", "saves", "screenshots", "textures", "cache", "jre", "java", "resourcepacks", "shaderpacks", "config", "defaultconfigs", "replay_recordings", "schematics",
                "journeymap", "natives", "telemetry", "node_modules", "runtime", "webcache2", "licenses", ".mixin.out"], &low) && !is_link(m);
        }
        let inside = path.components().any(|p| has(&["mods", "user-mods", "versions", "coremods"], &p.as_os_str().to_string_lossy().to_lowercase()));
        if inside && [".jar", ".jar.disabled", ".litemod", ".jar.old", ".jar.bak"].iter().any(|e| low.ends_with(e)) {
            files.lock().unwrap().push((path.to_path_buf(), m.clone()));
        } else if (up == "logs" && (low.ends_with(".log") || low.ends_with(".log.gz"))) || (up == "crash-reports" && low.ends_with(".txt")) || (low.starts_with("hs_err_pid") && low.ends_with(".log")) {
            logs.lock().unwrap().push((path.to_path_buf(), m.clone()));
        }
        false
    });
    if !done {
        o.skip(CHECK, "Stopped listing files after 30 seconds; not every mod was looked at.");
    }
    let mut files = files.into_inner().unwrap();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let (next, seen, out) = (AtomicUsize::new(0), Mutex::new(HashSet::new()), Mutex::new(vec![]));
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Relaxed);
                let Some((p, m)) = files.get(i) else { break };
                let zone = std::fs::read(format!("{}:Zone.Identifier", p.display())).map(|b| text_of(&b)).unwrap_or_default();
                let mut from: Vec<&str> = zone.lines().filter_map(|l| l.strip_prefix("HostUrl=").or_else(|| l.strip_prefix("ReferrerUrl=")))
                    .filter_map(|u| u.split_once("://")).map(|u| u.1.split(['/', '?', '#']).next().unwrap_or("")).filter(|h| !h.is_empty()).collect();
                from.dedup();
                let mut head = [0u8; 2];
                let _ = std::fs::File::open(p).and_then(|mut f| std::io::Read::read(&mut f, &mut head));
                let what = Zip::open(p).map(|z| look(&z, 0, &seen));
                out.lock().unwrap().push(Jar { path: p.to_string_lossy().into_owned(), size: m.len(), made: m.creation_time(), from: from.join(", "), what, program: &head == b"MZ" });
            });
        }
    });
    let mut jars = out.into_inner().unwrap();
    jars.sort_by(|a, b| a.path.cmp(&b.path));
    o.note(format!("{} game folders, {} mod and version files", roots.len(), jars.len()));

    let (mut rows, mut nameless, mut fails) = (vec![], vec![], 0);
    // One mod is often in several game folders; that is one finding.
    let mut doubtful: BTreeMap<(&str, &str, bool), Vec<String>> = BTreeMap::new();
    let mut ids: HashMap<String, HashSet<String>> = HashMap::new();
    for j in &jars {
        let name = leaf(&j.path);
        let folder = parent(&j.path).to_string();
        let mut note = vec![];
        if let Some(w) = sigs::domain_hit(&j.from) {
            o.add(High, CHECK, format!("A mod was downloaded from a site matching '{w}'"), format!("{} (from {})", j.path, j.from), j.made);
            note.push("from a cheat site".into());
        }
        let Some(m) = &j.what else {
            if j.program {
                o.add(Medium, CHECK, "A Windows program is stored as a mod file", format!("{}. A mod is an archive, never a program.", j.path), j.made);
            } else if j.size > 0 {
                fails += 1;
            }
            rows.push(row![fmt(j.made), j.path, "", "", j.from, "not a readable archive"]);
            continue;
        };
        ids.entry(folder.to_lowercase()).or_default().insert(m.id.to_lowercase());
        let inner = |id: &str| m.inner.iter().any(|x| x.strip_prefix("id:") == Some(id));
        let named = test_name(name);
        let client = m.clients.first().copied().or_else(|| CHEAT_IDS.iter().find(|x| x.0 == m.id.to_lowercase() || inner(x.0)).map(|x| x.1));
        if let Some(k) = client {
            o.add(High, CHECK, format!("The cheat client {k} is stored as a mod or game version"), format!("{}{}", j.path, if m.id.is_empty() { String::new() } else { format!(" (mod id {})", m.id) }), j.made);
            note.push(format!("cheat client {k}"));
        } else if m.modules.len() >= 3 {
            o.add(High, CHECK, "A mod holds several cheat modules", format!("{}: {}. The names of its classes give them away, whatever the file is called.", j.path, m.modules.iter().take(8).cloned().collect::<Vec<_>>().join(", ")), j.made);
        } else if let Some(h) = named.filter(|h| h.level != Info) {
            o.add(h.level, CHECK, matches("Name of a mod file", &h), &j.path[..], j.made);
        } else if !m.modules.is_empty() {
            o.add(Medium, CHECK, "A mod holds a class named like a cheat module", format!("{}: {}", j.path, m.modules.join(", ")), j.made);
        }
        if !m.modules.is_empty() {
            note.push(format!("cheat modules: {}", m.modules.join(", ")));
        }
        if let Some(d) = DOUBTFUL.iter().find(|d| d.0 == m.id.to_lowercase() || inner(d.0)) {
            doubtful.entry(*d).or_default().push(j.path.clone());
            note.push(d.1.into());
        }
        let hidden = m.classes >= 20 && m.short * 2 > m.classes;
        if !m.meta && m.classes > 0 && !j.path.to_lowercase().contains("\\versions\\") {
            nameless.push(j.path.clone());
            note.push("does not say which mod it is".into());
        }
        if hidden {
            note.push(format!("{}% of its classes have scrambled names", m.short * 100 / m.classes));
        }
        rows.push(row![fmt(j.made), j.path, m.id, m.version, j.from, note.join("; ")]);
    }
    for ((id, what, strong), v) in doubtful {
        let more = if v.len() > 1 { format!(" and in {} more place(s)", v.len() - 1) } else { String::new() };
        o.add(if strong { Medium } else { Info }, CHECK, format!("The mod {id} is installed, which {what}"), format!("{}{more}. Many servers forbid it; check the rules of yours.", v[0]), 0);
    }
    if fails > 0 {
        o.skip(CHECK, format!("{fails} mod file(s) are damaged or no archive."));
    }
    quiet(o, CHECK, "mod file(s) do not say which mod they are", nameless, "Old mods and helper libraries look like this, and so does a client that was renamed.");
    let mut dirs = dirs.into_inner().unwrap();
    dirs.sort();
    let mut folders = vec![];
    for (p, client, when) in dirs {
        o.add(High, CHECK, format!("Folder of the cheat {client} in a game folder"), format!("{p}. The client creates it when it is started, and it stays when the client is deleted."), when);
        folders.push(row![fmt(when), p, client]);
    }

    // 2. Is the game itself the one Mojang ships?
    let mut versions = vec![];
    for j in jars.iter().filter(|j| j.path.to_lowercase().contains("\\versions\\")) {
        let Some(v) = Json::parse(&read_text(Path::new(&j.path).with_extension("json"))) else { continue };
        let want = v.get("downloads").get("client");
        let sha = want.get("sha1").text().to_lowercase();
        // Only plain versions: launchers change the file for those of mod loaders.
        if sha.len() != 40 || v.get("inheritsFrom") != &Json::Null || j.size > 200 << 20 {
            continue;
        }
        let same = matches!(want.get("size"), Json::Num(n) if *n as u64 == j.size) && std::fs::read(&j.path).is_ok_and(|b| sha1(&b) == sha);
        if !same {
            o.add(Medium, CHECK, "A game file differs from the one Mojang ships", format!("{}. Its own version list names another content. Cheats are built into this file (\"Java edit\"); some launchers and very old mods change it too.", j.path), j.made);
        }
        versions.push(row![leaf(&j.path), j.path, yes(same)]);
    }

    // 3. Logs of past games.
    let mut logs: Vec<_> = logs.into_inner().unwrap().into_iter().filter(|l| l.0.file_name().is_some_and(|n| n.eq_ignore_ascii_case("latest.log")) || l.1.last_write_time() + 30 * DAY > c.now).collect();
    logs.sort_by_key(|l| std::cmp::Reverse(l.1.last_write_time()));
    let all = logs.len();
    logs.truncate(150);
    if all > logs.len() {
        o.note(format!("{all} logs, the newest 150 were read"));
    }
    o.note(format!("{} logs and crash reports read", logs.len()));
    let (next, told) = (AtomicUsize::new(0), Mutex::new(vec![]));
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Relaxed);
                let Some((p, m)) = logs.get(i) else { break };
                if m.len() > 64 << 20 {
                    continue;
                }
                let b = std::fs::read(p).unwrap_or_default();
                let b = if ext_of(&p.to_string_lossy()) == ".gz" { gunzip(&b, 48 << 20) } else { b };
                let t = String::from_utf8_lossy(&b);
                told.lock().unwrap().push((i, loaded(&t), in_log(&t)));
            });
        }
    });
    let mut told = told.into_inner().unwrap();
    told.sort_by_key(|t| t.0);
    let (mut lrows, mut once) = (vec![], HashSet::new());
    let running = c.games().iter().map(|g| g.started).filter(|t| *t > 0).min().unwrap_or(0);
    for (i, list, named) in told {
        let (p, when) = (logs[i].0.to_string_lossy().into_owned(), logs[i].1.last_write_time());
        let game = parent(parent(&p)).to_string();
        let mut cheats: Vec<&str> = CHEAT_IDS.iter().filter(|x| list.iter().any(|l| l.eq_ignore_ascii_case(x.0))).map(|x| x.1).chain(named).collect();
        cheats.sort();
        cheats.dedup();
        for k in &cheats {
            if once.insert(format!("{k}|{game}")) {
                o.add(High, CHECK, format!("A game log shows the cheat client {k}"), format!("{p}. The game wrote it while running with the client, so it stays when the client is deleted."), when);
            }
        }
        // What the last game loaded and is no longer in the folder.
        let mut missing = vec![];
        if leaf(&p).eq_ignore_ascii_case("latest.log") && !list.is_empty() {
            if let Some(here) = ids.get(&format!("{game}\\mods").to_lowercase()) {
                missing = list.iter().filter(|l| !has(&["java", "minecraft", "fabricloader", "quilt_loader", "mixinextras", "essential", "essential-container", "essential-loader"], l) && !here.contains(&l.to_lowercase())).cloned().collect();
            }
            if !missing.is_empty() && when >= c.since {
                let now = running > 0 && when >= running;
                let text = format!("{}: {}. {}", game, missing.iter().take(12).cloned().collect::<Vec<_>>().join(", "), if now { "They were taken away while the game is running, or are loaded from another place." } else { "Mods are often updated or removed after playing; the names show whether that matters." });
                o.add(if now { Medium } else { Info }, CHECK, format!("{} mod(s) the last game loaded are not in its folder any more", missing.len()), text, when);
            }
        }
        if !cheats.is_empty() || !missing.is_empty() || when >= c.since {
            lrows.push(row![fmt(when), p, list.len(), cheats.join(", "), missing.join(", ")]);
        }
    }
    newest_first(&mut rows);
    newest_first(&mut lrows);
    o.section("Minecraft mods and game versions", &["Added", "File", "ModId", "Version", "From", "Note"], rows);
    o.section("Minecraft mods: folders of cheat clients", &["LastChanged", "Folder", "Client"], folders);
    o.section("Minecraft mods: plain game versions", &["Version", "File", "SameAsMojang"], versions);
    o.section("Minecraft logs", &["When", "Log", "ModsLoaded", "CheatClient", "LoadedButNotInFolder"], lrows);
}

/// Player names stored by launchers. The same files hold login tokens; only the name and the public number are taken out.
pub fn accounts(c: &Ctx, o: &mut Out) {
    const CHECK: &str = "Minecraft accounts";
    fn dig(j: &Json, out: &mut Vec<(String, String)>, depth: u32) {
        for key in ["minecraftProfile", "profile", "minecraft_profile"] {
            let p = j.get(key);
            let (n, id) = (p.get("name").text(), p.get("id").text());
            if !n.is_empty() && n.len() <= 16 && id.replace('-', "").len() == 32 {
                out.push((n.into(), id.into()));
            }
        }
        if depth < 5 {
            for x in j.items() {
                dig(x, out, depth + 1);
            }
        }
    }
    let (r, p) = (&c.roaming, &c.profile);
    let mut rows: Rows = vec![];
    for (launcher, file) in [
        ("Minecraft Launcher", format!("{r}\\.minecraft\\launcher_accounts.json")), ("Minecraft Launcher", format!("{r}\\.minecraft\\launcher_accounts_microsoft_store.json")),
        ("Prism Launcher", format!("{r}\\PrismLauncher\\accounts.json")), ("MultiMC", format!("{r}\\MultiMC\\accounts.json")), ("PolyMC", format!("{r}\\PolyMC\\accounts.json")),
        ("Lunar Client", format!("{p}\\.lunarclient\\settings\\game\\accounts.json")), ("Feather", format!("{r}\\.feather\\accounts.json")), ("Feather", format!("{p}\\.feather\\accounts.json")),
        ("ATLauncher", format!("{r}\\ATLauncher\\configs\\accounts.json")),
    ] {
        let Some(j) = Json::parse(&read_text(&file)) else { continue };
        let mut found = vec![];
        dig(&j, &mut found, 0);
        let when = std::fs::metadata(&file).map_or(0, |m| m.last_write_time());
        for (name, id) in found {
            if !rows.iter().any(|x| x[0] == name && x[2] == launcher) {
                rows.push(row![name, id, launcher, fmt(when)]);
            }
        }
    }
    let mut names: Vec<&str> = rows.iter().map(|r| r[0].as_str()).collect();
    names.sort();
    names.dedup();
    if !names.is_empty() {
        o.add(Info, CHECK, format!("{} Minecraft account(s) are stored on this PC", names.len()), format!("{}. Compare them with your ban list.", names.join(", ")), 0);
    }
    o.section("Minecraft accounts", &["Name", "Id", "Launcher", "FileChanged"], rows);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(s: &str) -> Vec<String> {
        split(s)
    }
    #[test]
    fn command_lines() {
        assert!(game_line("\"C:\\j\\javaw.exe\" -Xmx4G net.minecraft.client.main.Main --gameDir C:\\x --accessToken abc"));
        assert!(!game_line("java -jar minecraft_server.jar nogui --gameDir x") && !game_line("javaw -jar TLauncher.jar"));
        let a = args("javaw -javaagent:\"C:\\a b\\evil.jar\"=secret -javaagent:C:\\u\\authlib-injector.jar=https://x -noverify --gameDir \"C:\\my game\" --accessToken abc");
        let v = arguments(&a);
        assert_eq!(v.iter().map(|x| (x.1.as_str(), x.2)).collect::<Vec<_>>(), vec![("C:\\a b\\evil.jar", true), ("C:\\u\\authlib-injector.jar", false), ("", false)]);
        assert_eq!(game_dir(&a), Some(PathBuf::from("C:\\my game")));
    }
    #[test]
    fn log_lists() {
        let t = "[1] [main/INFO]: Loading 3 mods:\n\t- wurst v7.1\n\t   \\-- inner 1.0\n\t- java 21\n[2] [main/INFO]: x\n\t- not a mod";
        assert_eq!(loaded(t), vec!["wurst", "java"]);
        // Chat never counts, and neither does a single mention.
        let chat = "[1] [CHAT] net.wurstclient.WurstClient\n".repeat(9);
        assert!(in_log(&chat).is_empty() && in_log("at net.wurstclient.X").is_empty());
        assert_eq!(in_log(&"\tat net.wurstclient.hacks.KillauraHack.onUpdate\n".repeat(3)), vec!["Wurst"]);
    }
    #[test]
    fn hashes() {
        assert_eq!(sha1(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }
}
