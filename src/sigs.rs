// Names, words and folders that give cheats away. Edit these lists to add or remove some.

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    High,
    Medium,
    Info,
}
impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::High => "High",
            Level::Medium => "Medium",
            Level::Info => "Info",
        }
    }
}

/// The game a scan is for. Each has its own cheats, words and checks; the Windows side is the same for all.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Game {
    #[default]
    Cs,
    Minecraft,
}
impl Game {
    pub const ALL: [Game; 2] = [Game::Cs, Game::Minecraft];
    pub fn name(self) -> &'static str {
        match self {
            Game::Cs => "CS:GO legacy and CS2",
            Game::Minecraft => "Minecraft Java Edition",
        }
    }
    pub fn short(self) -> &'static str {
        match self {
            Game::Cs => "CS",
            Game::Minecraft => "Minecraft",
        }
    }
    /// The word for it on the command line.
    pub fn code(self) -> &'static str {
        match self {
            Game::Cs => "cs",
            Game::Minecraft => "minecraft",
        }
    }
    pub fn from_code(s: &str) -> Option<Game> {
        match s.to_lowercase().as_str() {
            "cs" | "csgo" | "cs2" => Some(Game::Cs),
            "mc" | "minecraft" => Some(Game::Minecraft),
            _ => None,
        }
    }
}
static GAME: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
pub fn set_game(g: Game) {
    GAME.store(g as u8, std::sync::atomic::Ordering::Relaxed);
}
pub fn game() -> Game {
    Game::ALL[GAME.load(std::sync::atomic::Ordering::Relaxed) as usize]
}

/// Injectors and driver mappers that are used on any game. Matched anywhere in a path: High.
pub const STRONG_ANY: &[&str] = &["kdmapper", "extremeinjector", "extreme injector", "xenos64", "xenos.exe", "gh injector", "guidedhacking injector"];
/// Names that are almost only used by Minecraft cheats. Clients named after an everyday word (Vape, Drip, Sigma, Impact)
/// only count together with the word "client" or another giveaway.
pub const STRONG_MC: &[&str] = &[
    "liquidbounce", "ccbluex", "wurstclient", "wurst-client", "wurst client", "meteor-client", "meteorclient", "meteor client", "meteordevelopment",
    "aristois", "rusherhack", "bleachhack", "thunderhack", "kamiblue", "kami-blue", "salhack", "impactclient", "impact client", "sigmaclient",
    "sigma client", "futureclient", "future client", "inertiaclient", "inertia client", "novoline", "fdpclient", "fdp-client", "fdp client", "ravenbs",
    "raven-bs", "tenacityclient", "riseclient", "rise client", "astolfoclient", "astolfo client", "vapeclient", "vape client", "vape v4", "vape lite",
    "vapelite", "vape.gg", "doomsdayclient", "doomsday client", "slinkyclient", "slinky client", "dripclient", "drip client", "drip lite", "driplite",
    "whiteoutclient", "whiteout client", "grimclient", "prestigeclient", "prestige client", "198macros", "moonlightclient", "entropyclient",
    "pandaware", "zeroday client",
];
/// Names that are almost only used by CS cheats. Matched anywhere in a path: High.
pub const STRONG: &[&str] = &[
    "neverlose", "nixware", "aimware", "gamesense", "onetap", "memesense", "plaguecheat", "interwebz", "iniuria", "pellix",
    "exloader", "legendware", "ev0lve", "rifk7", "spirthack",
    // Cheats from ExLoader's own CS list.
    "rawetrip", "ilikefeet", "cshskins", "ryzextr", "dunecore", "sharkhack", "exhack", "en1gma", "osiriscs2", "yeahnot",
    "fluidaim", "csgosimple",
    // Other known CS cheats and injectors.
    "undetek", "ezfrags", "interium", "valthrun", "aimstar", "skript.gg", "engineowning", "hazedumper",
    "sharpmonoinjector", "cs2_external", "cs2-external", "familyhook", "millionware", "sobakware", "dopium", "vredux", "inbaranium",
    "banmemaybe", "skeet.cc",
    // Free and open source cheats for CS:GO and CS2.
    "dragonburn-kernel", "dragonburn-kmd", "dragonburn-usermode", "osirisandextra", "bakaware", "templeware", "templecheats",
    "aegiscs2", "pureliquid-cs2", "titled-gui-cs2", "potatoinjector",
    "potato-injector", "cs2-trusted-injector", "cozinha_loader", "aimtux", "aqhaxcsgo", "aqhax-csgo", "mixsoftcfg", "spyexternal", "plagueware",
    "haskihook", "sakuracsgo", "stuffwaffe", "kaaba.su", "skydome.pw", "fecurity", "aimyolo",
    "supremacy-reborn", "bartis_internal",
];
/// Words with hardly any harmless use, matched anywhere in a name: Medium.
pub const SURE: &[&str] = &[
    "aimbot", "wallhack", "triggerbot", "ragebot", "legitbot", "norecoil", "no recoil", "skinchanger", "skin changer", "spinbot",
    "multihack", "glow esp", "hwid spoofer", "hwidspoofer", "ssbypass", "ss bypass", "anti-ss", "stringcleaner", "string cleaner",
    "tracecleaner", "trace cleaner", "stealth-tool",
];
/// Words with many harmless uses. Alone they count for little: a folder or an archive becomes Info, a program becomes
/// Medium only when it is unsigned or gone. Next to a game word (see CONTEXT) they become Medium.
pub const BOUNDED: &[&str] = &["xenos", "hack", "hacks", "bhop", "esp", "antiss"];
const BOUNDED_CS: &[&str] = &["midnight", "fatality", "primordial", "plague", "osiris", "skeet", "weave", "xone", "goesp", "dexterion", "dragonburn", "vireless", "compkiller", "cs2-dumper", "cs2_dumper", "cs2-webradar", "cs2_webradar", "nullhooks"];
/// Words that only matter for Minecraft, where a clicker alone is a cheat. Matched anywhere in a name: Medium.
const SURE_MC: &[&str] = &["killaura", "kill aura", "autoclicker", "auto clicker", "auto-clicker", "autoclick", "ghost client", "ghostclient", "crystalaura", "crystal aura", "autocrystal", "aimassist", "aim assist"];
const EVERYDAY_MC: &[&str] = &["vape", "drip", "slinky", "whiteout", "doomsday", "astolfo", "seppuku", "raven", "sigma", "undetected", "wurst", "xray", "x-ray"];
const CONTEXT_MC: &[&str] = &["minecraft", "hypixel", "bedwars", "crystalpvp", "crystal pvp", "1.8.9", "1.7.10", "hacked client", "unknowncheats"];
pub const ANYWHERE: &[&str] = &[
    "cheat", "injector", "spoofer", "bunnyhop", "processhacker", "process hacker", "bypass", "selfdestruct",
];
/// The same, but only at the start of a name.
pub const PREFIX: &[&str] = &["loader"];
/// Cheats named after everyday words. They mean nothing without a game word next to them.
pub const EVERYDAY: &[&str] = &[
    "pandora", "kaaba", "nemesis", "alphen", "airflow", "supremacy", "enrage", "nonagon", "icebox", "moneybot", "monobot", "perium",
    "enigma", "grimace", "vantix", "luno", "extender", "evolve", "morion", "luckycharms", "mercury", "hydra", "loader", "external",
    "internal", "cracked", "crack", "undetected", "asphyxia", "axion", "andromeda", "vesta", "lethality", "dainsleif", "deadcell",
];
/// Words that say the name is about this game or about cheating in it.
pub const CONTEXT: &[&str] = &["csgo", "cs2", "cs go", "cs-go", "cs_go", "cs:go", "counter-strike", "counter strike", "counterstrike", "hvh", "desync", "unknowncheats"];
/// Harmless things that contain one of the words above. They are cut out of a name before it is looked at.
pub const HARMLESS: &[&str] = &[
    "anticheat", "anti-cheat", "anti cheat", "anti_cheat", "cheat sheet", "cheatsheet", "cheat-sheet", "cheat_sheet", "cheat code", "cheats on",
    "cheatson", "esp32", "esp-32", "esp_32", "esp8266", "esp-idf", "esp_idf", "esp-prog", "life hack", "lifehack", "growth hack", "hack-regular", "hack-bold",
    "hack-italic", "hack-v", "hack nerd", "hack font", "hack week", "hack the box", "dependency injector", "dependency-injector",
    "dependencyinjector", "simpleinjector.dll", "simpleinjector.integration", "simpleinjector.packaging", "midnight commander", "midnight club", "plague inc", "mortal kombat",
];
/// Memory editors and process tools. Not made for this game, but used on it, so they are shown as Info.
pub const TOOLS: &[&str] = &["cheat engine", "cheatengine", "cheat_engine", "cheat-engine", "processhacker", "process hacker"];
/// SteelSeries ships a legitimate product called GameSense.
pub const IGNORE: &[&str] = &["steelseries"];
pub const DOMAINS: &[&str] = &["midnight.im", "fatality.win", "primordial.dev", "skeet.cc", "xone.fun", "evolve.xyz", "arctic.tech", "clarity.tk", "azura.uno"];
/// Screenshare tools. Blocking them takes a deliberate step.
pub const SS_SITES: &[&str] = &["detect.ac", "echo.ac", "avenge.ac", "paladin.ac", "pid.ac", "anticheat.ac"];
/// Forums. The first two deal with many games, the next two with Counter-Strike. After them shops with cheats for many
/// games: what somebody got there may be for another one.
pub const DOMAINS_INFO: &[&str] = &["unknowncheats.me", "guidedhacking.com", "yougame.biz", "hackvshack.net",
    "battlelog.co", "skycheats.com", "lavicheats.com", "iwantcheats.net", "cosmocheats.com", "wallhax.com", "cheatermad.com", "cheater.fun", "privatecheatz.com"];
pub const DOMAINS_MC: &[&str] = &[
    "vape.gg", "wurstclient.net", "meteorclient.com", "liquidbounce.net", "aristois.net", "rusherhack.org", "impactclient.net", "futureclient.net",
    "riseclient.com", "intent.store", "prestigeclient.vip", "198macros.com", "bobertmacros.store", "nuxor.org", "karma.rip", "asteria.rip",
];
/// Signed drivers with holes that cheat driver mappers use, and Cheat Engine's own driver. Hardly any normal PC loads them.
pub const DRIVERS: &[&str] = &["iqvw64e.sys", "capcom.sys", "dbk64.sys", "dbk32.sys"];
/// The same kind of driver, but shipped with common programs (mainboard, lighting, overclocking tools, one game).
pub const DRIVERS_COMMON: &[&str] = &[
    "gdrv.sys", "dbutil_2_3.sys", "rtcore64.sys", "winring0x64.sys", "winring0.sys", "mhyprot2.sys", "asio3.sys", "eneio64.sys", "inpoutx64.sys",
    "msio64.sys", "kprocesshacker.sys",
];
/// Hardware monitors put their driver into the Temp folder for as long as they run.
pub const DRIVERS_TEMP: &[&str] = &["cpuz", "hwinfo", "gpu-z", "gpuz", "aida64", "kerneld", "occt", "procexp", "procmon", "rwdrv", "speedfan", "libre", "openhardware"];

// Text looked for in executable game memory that belongs to no module.
pub const MEM_MARKERS: &[&str] = &["dear imgui", "imgui.ini", "imgui_log.txt"];
pub const MEM_GENERIC: &[&str] = &[
    "aimbot", "triggerbot", "wallhack", "ragebot", "legitbot", "antiaim", "anti-aim", "backtrack", "skinchanger", "bunnyhop",
    "autostrafe", "doubletap", "fakelag", "silent aim", "spinbot", "noflash", "resolver",
];
pub const DOS_STUB: &str = "this program cannot be run in dos mode";

// Text that only makes sense in a program built for this game.
pub const OFFSETS: &[&str] = &[
    "dwLocalPlayer", "dwEntityList", "dwGlowObjectManager", "dwForceJump", "dwForceAttack", "dwClientState_ViewAngles", "dwViewMatrix",
    "dwRadarBase", "m_iCrosshairId", "m_flFlashMaxAlpha", "m_flFlashDuration", "m_bSpottedByMask", "m_aimPunchAngle", "m_iGlowIndex",
    "m_dwBoneMatrix", "m_iShotsFired", "m_vecViewOffset",
    // CS2. Its dwLocalPlayerPawn and dwLocalPlayerController hold the first name of this list.
    "dwCSGOInput", "dwGameEntitySystem", "dwPlantedC4", "dwViewAngles", "dwGameRules",
];
/// Public lists of memory offsets that free cheats load when they start, so they keep working after a game update.
pub const OFFSET_LISTS: &[&str] = &["cs2-dumper/", "hazedumper/"];
pub const INTERFACES: &[&str] = &[
    "VClient018", "VEngineClient014", "VClientEntityList003", "VGUI_Panel009", "VEngineModel016", "EngineTraceClient004",
    "VModelInfoClient004", "VClientPrediction001", "VDebugOverlay004", "VMaterialSystem080", "GameMovement001", "VEngineCvar007",
    "VGUI_Surface031",
    // CS2. Server plugins hold these too, together with the ones in SERVER_SIDE.
    "Source2Client0", "Source2EngineToClient0", "GameResourceServiceClientV0", "NetworkClientService_0", "SchemaSystem_0",
];
/// CS2 names of the server's side. The kit that server plugins are built with holds all names of the game, a cheat only
/// the few it uses, and none of these.
pub const SERVER_SIDE: &[&str] = &["Source2Server0", "Source2GameClients0", "GameResourceServiceServerV0"];
pub const FEATURES: &[&str] = &[
    "aimbot", "triggerbot", "wallhack", "ragebot", "legitbot", "antiaim", "anti-aim", "skinchanger", "bunnyhop", "autostrafe",
    "fakelag", "silent aim", "spinbot", "glow esp", "no recoil", "norecoil", "radar hack",
    "knifebot",
];
pub const TARGETS: &[&str] = &["csgo.exe", "cs2.exe", "client_panorama.dll", "counter-strike: global offensive", "valve001"];
pub const FEATURES_MC: &[&str] = &[
    "killaura", "kill aura", "aimassist", "aim assist", "autoclicker", "auto clicker", "triggerbot", "trigger bot", "crystalaura", "autocrystal", "antiknockback",
    "chestesp", "playeresp", "bunnyhop", "aimbot", "self destruct", "selfdestruct", "jitter click", "jitterclick", "wtap", "fastplace", "autototem", "scaffold",
];
pub const TARGETS_MC: &[&str] = &["javaw.exe", "net/minecraft/", "net.minecraft.", "lunar client", "badlion client", "lwjgl"];
/// Word groups for reading programs: memory offsets, engine interfaces, features, names of the game.
pub fn groups() -> [&'static [&'static str]; 4] {
    match game() {
        Game::Cs => [OFFSETS, INTERFACES, FEATURES, TARGETS],
        Game::Minecraft => [&[], &[], FEATURES_MC, TARGETS_MC],
    }
}
pub const MEMORY_API: &[&str] = &[
    "jni_getcreatedjavavms",
    "writeprocessmemory", "readprocessmemory", "createremotethread", "virtualallocex", "ntwritevirtualmemory", "ntreadvirtualmemory",
];

/// File types the name scan looks at.
const EXTS: &[&str] = &[".exe", ".dll", ".sys", ".zip", ".rar", ".7z", ".msi", ".scr", ".jar"];
pub fn exts() -> &'static [&'static str] {
    // Java programs only matter where the game is one.
    if game() == Game::Minecraft { EXTS } else { &EXTS[..EXTS.len() - 1] }
}
pub const MEDIA: &[&str] = &[
    ".vmt", ".vtf", ".svg", ".ico", ".mp4", ".mkv", ".avi", ".mov", ".webm", ".flv", ".mp3", ".wav", ".ogg", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp",
];
pub const GAME_IDS: &[&str] = &["4465480", "730"];

/// A folder a cheat creates for its settings, scripts or files.
pub struct CheatDir {
    pub cheat: &'static str,
    pub game: &'static str,
    pub path: &'static str,
    /// Empty: the folder alone is enough for High. Otherwise High only if one of these is inside, else Medium,
    /// because something harmless could use the same folder name.
    pub needs: &'static [&'static str],
}
const fn dir(cheat: &'static str, game: &'static str, path: &'static str, needs: &'static [&'static str]) -> CheatDir {
    CheatDir { cheat, game, path, needs }
}
const GO: &str = "CS:GO legacy";
const CS2: &str = "CS2";
// Paths taken from ExLoader's own cheat list (each cheat names the folders it uses there).
pub const CHEAT_DIRS: &[CheatDir] = &[
    dir("ExLoader", "several games", "%APPDATA%\\com.swiftsoft\\ExLoader", &[]),
    dir("ExLoader", "several games", "%LOCALAPPDATA%\\com.swiftsoft\\ExLoader", &[]),
    dir("ExLoader", "several games", "%ProgramFiles%\\ExLoader", &[]),
    dir("Osiris", GO, "%DOCUMENTS%\\Osiris", &[]),
    dir("Osiris v2", CS2, "%APPDATA%\\OsirisCS2", &[]),
    dir("Qo0", GO, "%DOCUMENTS%\\.qo0", &[]),
    dir("YeahNOT", GO, "%DOCUMENTS%\\.yeahnot", &[]),
    dir("YeahNOT", GO, "%DOCUMENTS%\\.yeah", &[]),
    dir("RaweTrip", GO, "%APPDATA%\\rawetripp", &[]),
    dir("Aimware", GO, "%APPDATA%\\Aimware", &[]),
    dir("Alphen", GO, "%APPDATA%\\Alphen", &["configs", "scripts"]),
    dir("ILikeFeet", GO, "%DOCUMENTS%\\iLikeFeet.xyz", &[]),
    dir("cshSkins", GO, "%APPDATA%\\cshSkins", &[]),
    dir("RyzeXTR", GO, "%APPDATA%\\ryzextr", &[]),
    dir("Gamesense/Skeet", GO, "%SystemDrive%\\gamesense", &[]),
    dir("Luno", GO, "%SystemDrive%\\Luno", &["configs", "config"]),
    dir("Extender", GO, "%LOCALAPPDATA%\\msi\\drivers\\arm", &["\u{0}"]),
    dir("XONE", CS2, "%SystemDrive%\\XONE", &["config"]),
    dir("SharkHack", CS2, "%SystemDrive%\\SharkHack", &[]),
    dir("Vantix", CS2, "%SystemDrive%\\Vantix", &["configs"]),
    dir("DuneCore", CS2, "%APPDATA%\\dunecore", &[]),
    dir("Enigma", CS2, "%SystemDrive%\\en1gma-tech", &[]),
    dir("ExHack", CS2, "%SystemDrive%\\ExHack", &[]),
    // Free cheats, from the paths in their public source.
    dir("DragonBurn", CS2, "%DOCUMENTS%\\DragonBurn", &["Data", "default.cfg"]),
    dir("Asphyxia", CS2, "%DOCUMENTS%\\.asphyxia", &[]),
    dir("Axion", CS2, "%DOCUMENTS%\\.cs2\\settings", &["\u{0}"]),
    dir("Vireless", CS2, "%DOCUMENTS%\\Vireless", &["Offsets"]),
    dir("Titled GUI", CS2, "%DOCUMENTS%\\Titled\\CS2\\External", &[]),
    dir("ProExt", CS2, "%DOCUMENTS%\\ProExt", &["default.conf.json"]),
    dir("Aegis", CS2, "%LOCALAPPDATA%\\AegisCS2", &[]),
    dir("Dexterion", CS2, "%SystemDrive%\\Dexterion", &["Config"]),
    dir("GOESP", GO, "%DOCUMENTS%\\GOESP", &[]),
    dir("NullHooks", GO, "%DOCUMENTS%\\NullHooks", &[]),
    dir("Bartis internal", GO, "%DOCUMENTS%\\Bartis_internal", &[]),
    dir("Dainsleif", GO, "%PUBLIC%\\Documents\\Dainsleif", &["savedata.toml", "offsets.toml"]),
    dir("Plagueware", GO, "%APPDATA%\\Plagueware", &[]),
    dir("MixSoft", GO, "%LOCALAPPDATA%\\MixSoftCFG", &[]),
    dir("AqHax", GO, "%LOCALAPPDATA%\\AqHaxCSGO", &[]),
];
/// Folders cheats create inside the game folder. The two short ones need a script folder inside to count as High.
pub const GAME_SUBDIRS: &[(&str, &str)] = &[
    ("nl", "Neverlose"), ("ot", "Onetap"), ("neverlose", "Neverlose"), ("onetap", "Onetap"), ("gamesense", "Gamesense/Skeet"),
    ("skeet", "Gamesense/Skeet"), ("fatality", "Fatality"), ("primordial", "Primordial"), ("airflow", "Airflow"),
    ("legendware", "Legendware"), ("pandora", "Pandora"), ("nixware", "Nixware"), ("aimware", "Aimware"), ("weave", "Weave"),
    ("ev0lve", "ev0lve"), ("plague", "Plague"), ("rawetrip", "RaweTrip"), ("rawetripp", "RaweTrip"), ("osiris", "Osiris"),
];
/// Folders found in clean installs of both games, plus the ones the game and local servers create later.
pub const GAME_NORMAL: &[&str] = &[
    "bin", "csgo", "directx_installer", "emptysteamdepot", "platform", "core", "game", "content", "cache", "cfg", "expressions", "maps",
    "materials", "models", "panorama", "particles", "resource", "scenes", "screenshots", "scripts", "sound", "csgo_community_addons",
    "csgo_core", "csgo_imported", "csgo_lv", "_iconcache", "replays", "rpt", "save", "addons", "download", "downloads", "downloadlists",
    "logs", "custom", "media", "shaders", "reslists", "bots", "steamapps", "workshop", "overviews", "csgo_addons", "sdktools", "soundevents",
    "characters", "weapons", "economy", "stickers", "soundcache", "backup", "ugc", "mapsrc", "crashes",
];

#[derive(Clone)]
pub struct Hit {
    pub level: Level,
    pub word: String,
    /// The word has many harmless uses and nothing in the name says it is about the game.
    pub soft: bool,
    /// Medium only because a game word stands next to it.
    pub context: bool,
}
pub fn is_program(name: &str) -> bool {
    [".exe", ".dll", ".sys", ".scr", ".com"].contains(&ext_of(name).as_str())
}

pub fn ext_of(name: &str) -> String {
    let leaf = leaf(name);
    leaf.rfind('.').map_or(String::new(), |i| leaf[i..].to_lowercase())
}
pub fn leaf(path: &str) -> &str {
    let p = path.trim_end_matches('\\');
    p.rfind('\\').map_or(p, |i| &p[i + 1..])
}
pub fn parent(path: &str) -> &str {
    let p = path.trim_end_matches('\\');
    p.rfind('\\').map_or("", |i| &p[..i])
}
fn earliest<'a>(text: &str, words: &[&'a str]) -> Option<(usize, &'a str)> {
    // "contains" is many times faster than "find" on short text, and nearly every name holds none of the words.
    words.iter().filter(|w| text.contains(**w)).filter_map(|w| text.find(w).map(|i| (i, *w))).min_by_key(|x| x.0)
}
fn letter(b: Option<&u8>) -> bool {
    b.is_some_and(|c| c.is_ascii_lowercase())
}

fn whole(b: &[u8], i: usize, n: usize) -> bool {
    !(i > 0 && letter(b.get(i - 1))) && !letter(b.get(i + n))
}
/// Weak words in one name (already lower case). Returns the leftmost one, the surest kind first, and that kind.
fn weak(name: &str, g: Game) -> Option<(String, Kind)> {
    let mc = g == Game::Minecraft;
    let mut name = name.to_string();
    for t in TOOLS {
        if name.contains(t) {
            return Some((t.to_string(), Kind::Tool));
        }
    }
    for h in HARMLESS {
        if name.contains(h) {
            name = name.replace(h, "|");
        }
    }
    let name = name.as_str();
    // A name that speaks of the other game says nothing about this one. ("docs2" does not speak of CS2.)
    let other: &[&str] = if mc { &["csgo", "cs2", "cs:go", "counter-strike", "counterstrike"] } else { &["minecraft"] };
    let own: &[&str] = if mc { &["minecraft"] } else { &["csgo", "cs2", "counter-strike", "counterstrike"] };
    let speaks = |v: &[&str]| v.iter().any(|w| name.match_indices(w).any(|x| !(w.len() == 3 && x.0 > 0 && letter(name.as_bytes().get(x.0 - 1)))));
    if speaks(other) && !speaks(own) {
        return None;
    }
    if let Some((_, w)) = earliest(name, SURE).or_else(|| earliest(name, SURE_MC).filter(|_| mc)) {
        return Some((w.into(), Kind::Sure));
    }
    let b = name.as_bytes();
    let mut all: Vec<(usize, String)> = vec![];
    for w in BOUNDED.iter().chain(if mc { &[] } else { BOUNDED_CS }) {
        all.extend(name.match_indices(w).find(|x| whole(b, x.0, w.len())).map(|x| (x.0, w.to_string())));
    }
    for w in ANYWHERE {
        all.extend(name.find(w).map(|i| (i, w.to_string())));
    }
    for w in PREFIX {
        if name.starts_with(w) && !letter(b.get(w.len())) {
            all.push((0, w.to_string()));
        }
    }
    // Russian: "chit" (cheat) with its endings as a whole word, "inzhektor", "aimbot".
    let cyr = |c: char| ('\u{0400}'..='\u{04FF}').contains(&c);
    for (i, w) in name.match_indices("чит") {
        let tail: String = name[i + w.len()..].chars().take_while(|c| cyr(*c)).collect();
        if !name[..i].chars().next_back().is_some_and(cyr) && ["", "ы", "ов", "ер", "еры"].contains(&tail.as_str()) {
            return Some((format!("чит{tail}"), Kind::Sure));
        }
    }
    for w in ["инжектор", "аимбот"] {
        if name.contains(w) {
            return Some((w.into(), Kind::Sure));
        }
    }
    all.sort();
    // A game word: "csgo" anywhere, "cs2" not at the end of another word ("docs2").
    let (context, everyday) = if mc { (CONTEXT_MC, EVERYDAY_MC) } else { (CONTEXT, EVERYDAY) };
    let game = context.iter().any(|w| name.match_indices(w).any(|x| !(w.len() == 3 && x.0 > 0 && letter(b.get(x.0 - 1)))));
    if game {
        if let Some(x) = all.into_iter().next() {
            return Some((x.1, Kind::Context));
        }
        return everyday.iter().find(|w| name.match_indices(**w).any(|x| whole(b, x.0, w.len()))).map(|w| (w.to_string(), Kind::Context));
    }
    all.into_iter().next().map(|x| (x.1, Kind::Soft))
}
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Sure,
    Context,
    Soft,
    Tool,
}

/// Strong names are matched against the whole path, weak words only against the last part.
pub fn test_name(text: &str) -> Option<Hit> {
    test_for(game(), text)
}
fn strong(g: Game, low: &str) -> Option<(usize, &'static str)> {
    let own = if g == Game::Minecraft {
        // Client names are ordinary words put together, so they only count at the start of a word: every Windows has an
        // "EnterpRISECLIENTSync", which it also shortens to "e..riseclientsync".
        let b = low.as_bytes();
        STRONG_MC.iter().filter(|w| low.contains(**w)).filter_map(|w| low.match_indices(w).find(|x| !(x.0 > 0 && b[x.0 - 1].is_ascii_alphabetic() || low[..x.0].ends_with(".."))).map(|x| (x.0, *w))).min_by_key(|x| x.0)
    } else {
        earliest(low, STRONG)
    };
    [own, earliest(low, STRONG_ANY)].into_iter().flatten().min_by_key(|x| x.0)
}
pub fn strong_words() -> Vec<&'static str> {
    [if game() == Game::Minecraft { STRONG_MC } else { STRONG }, STRONG_ANY].concat()
}
pub fn test_for(g: Game, text: &str) -> Option<Hit> {
    if text.is_empty() {
        return None;
    }
    let full = text.to_lowercase();
    // The Windows user name is part of every path below the profile and says nothing about a program.
    let low = match full.find("\\users\\") {
        Some(i) => {
            let rest = i + "\\users\\".len();
            full[rest..].find('\\').map_or(&full[..i], |z| &full[rest + z..])
        }
        None => &full[..],
    };
    let cut = low.trim_end_matches('\\').rfind('\\');
    // A clip or picture named after a cheat is a recording, not a program, so it only counts as Info.
    let media = MEDIA.contains(&ext_of(low).as_str());
    if let Some((i, word)) = strong(g, low) {
        if !IGNORE.iter().any(|w| low.contains(w)) {
            let own = cut.is_none_or(|c| i > c);
            return Some(Hit { level: if media && own { Level::Info } else { Level::High }, word: word.into(), soft: false, context: false });
        }
    }
    let (word, kind) = weak(cut.map_or(low, |c| &low[c + 1..]), g)?;
    let level = match kind {
        _ if media => Level::Info,
        Kind::Sure | Kind::Context => Level::Medium,
        Kind::Soft if is_program(low) => Level::Medium,
        _ => Level::Info,
    };
    Some(Hit { level, word, soft: matches!(kind, Kind::Soft | Kind::Tool), context: kind == Kind::Context })
}
/// A site from the list, or a page below it. "arctic.tech" must not match "antarctic.tech".
pub fn site(text: &str, sites: &[&str]) -> Option<String> {
    let low = text.to_lowercase();
    let edge = |c: Option<char>| !c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-');
    sites.iter().find(|w| low.match_indices(**w).any(|(i, _)| edge(low[..i].chars().next_back()) && edge(low[i + w.len()..].chars().next()))).map(|w| w.to_string())
}
pub fn domain_hit(text: &str) -> Option<String> {
    domain_for(game(), text)
}
pub fn domain_for(g: Game, text: &str) -> Option<String> {
    let low = text.to_lowercase();
    strong(g, &low).filter(|_| !IGNORE.iter().any(|w| low.contains(w))).map(|x| x.1.to_string()).or_else(|| site(text, if g == Game::Minecraft { DOMAINS_MC } else { DOMAINS }))
}
pub fn domain_info(text: &str) -> Option<String> {
    site(text, if game() == Game::Minecraft { &DOMAINS_INFO[..2] } else { DOMAINS_INFO })
}
pub fn has_strong(text: &str) -> bool {
    let low = text.to_lowercase();
    strong(game(), &low).is_some()
}
/// Characters that make a file name look empty or different from what it is. Spaces of other widths and the joiners used by
/// emoji and some scripts are ordinary text, so they only count when nothing else is left of the name.
pub fn invisible(text: &str) -> bool {
    let hidden = |c: u32| c < 0x20 || matches!(c, 0x115F | 0x1160 | 0x200B | 0x202D | 0x202E | 0x2060..=0x2064 | 0x2800 | 0x3164 | 0xFFA0);
    let space = |c: u32| matches!(c, 0x20 | 0xA0 | 0x2000..=0x200F | 0x2028..=0x202F | 0x205F | 0x3000 | 0xFEFF);
    let name = leaf(text);
    let stem = &name[..name.len() - ext_of(name).len().min(name.len())];
    text.chars().any(|c| hidden(c as u32)) || (!stem.is_empty() && stem.chars().all(|c| hidden(c as u32) || space(c as u32)))
}
/// Programs started straight out of an archive (WinRAR, 7-Zip, Explorer's zip folders old and new).
pub fn from_archive(path: &str) -> bool {
    let low = parent(path).to_lowercase();
    low.split('\\').any(|p| {
        p.starts_with("rar$ex")
            || p.starts_with("7zo")
            || (p.ends_with(".zip") && p.strip_prefix("temp").is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()) && r.contains('_')))
            || (p.contains(".zip.") && p.as_bytes().get(36) == Some(&b'_') && p.as_bytes().get(8) == Some(&b'-'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn t(s: &str) -> String {
        test_for(Game::Cs, s).map_or("-".into(), |h| format!("{}:{}", h.level.name(), h.word))
    }
    #[test]
    fn names() {
        for (text, want) in [
            ("C:\\Program Files\\ExLoader\\random.exe", "High:exloader"),
            ("C:\\x\\EasyAntiCheat.exe", "-"),
            ("C:\\x\\anti-cheat.exe", "-"),
            ("C:\\x\\Cheat_Engine.zip", "Info:cheat_engine"),
            ("C:\\x\\CheatEngine76.exe", "Info:cheatengine"),
            ("C:\\cheat\\notes.exe", "-"),
            ("C:\\SteelSeries\\GameSense\\a.exe", "-"),
            ("C:\\clips\\neverlose.mp4", "Info:neverlose"),
            ("C:\\neverlose\\a.mp4", "High:neverlose"),
            // The Windows user name must not flag every file of that person.
            ("C:\\Users\\onetap\\Desktop\\game.exe", "-"),
            ("C:\\Users\\onetap\\Desktop\\neverlose.exe", "High:neverlose"),
            ("loader.exe", "Medium:loader"),
            ("loader2", "Info:loader"),
            ("csgo loader.zip", "Medium:loader"),
            ("loaders.exe", "-"),
            ("bootloader.exe", "-"),
            ("espresso.exe", "-"),
            ("esp32-firmware.zip", "-"),
            ("my esp.exe", "Medium:esp"),
            ("cs2 esp.rar", "Medium:esp"),
            ("Hack-v3.003-ttf.zip", "-"),
            ("hackathon.exe", "-"),
            ("process-injector", "Info:injector"),
            ("CreativeCheatsOn", "-"),
            ("git-cheat-sheet.zip", "-"),
            ("CHEATER", "Info:cheat"),
            ("fatality_desync.zip", "Medium:fatality"),
            ("Mortal Kombat Fatality.zip", "Info:fatality"),
            ("Pandora.exe", "-"),
            ("pandora_hvh.dll", "Medium:pandora"),
            ("csgocheat.dll", "Medium:cheat"),
            ("docs2 loader.zip", "-"),
            ("Terms of Service Bypass.rar", "Info:bypass"),
            ("SimpleInjector.Integration.AspNetCore.dll", "-"),
            ("SimpleInjector.dll", "-"),
            ("SimpleInjector.exe", "Medium:injector"),
            ("free aimbot.zip", "Medium:aimbot"), ("minecraft aimbot.zip", "-"), ("csgo-legacy-wallhack", "Medium:wallhack"),
            ("familyhook2025.dll", "High:familyhook"),
            ("DragonBurn.exe", "Medium:dragonburn"), ("DragonBurn.dmg", "Info:dragonburn"), ("DragonBurn-kernel.exe", "High:dragonburn-kernel"),
            ("asphyxia-cs2-main.zip", "Medium:asphyxia"), ("anubis-csgo smokes.zip", "-"), ("cs2_webradar.exe", "Medium:cs2_webradar"), ("NullHooks", "Info:nullhooks"), ("Asphyxia.mp3", "-"), ("cs2-dumper.exe", "Medium:cs2-dumper"), ("dumper.exe", "-"), ("cs2 demo dumper.exe", "-"),
            ("GOESP.dll", "Medium:goesp"), ("algoespecial.exe", "-"), ("de_anubis_cs2.zip", "-"), ("Axion.exe", "-"),
            ("Чит EXTERNAL.rar", "Medium:чит"),
            ("читать.exe", "-"),
            ("Читы для кс.zip", "Medium:читы"),
            ("C:\\XONE\\hl_undetek-v9.exe", "High:undetek"),
        ] {
            assert_eq!(t(text), want, "{text}");
        }
    }
    #[test]
    fn minecraft_names() {
        for (text, want) in [
            ("LiquidBounce-b84.jar", "High:liquidbounce"), ("C:\\x\\meteor-client-0.5.8.jar", "High:meteor-client"), ("Vape V4.exe", "High:vape v4"),
            ("OP Auto Clicker 3.0.exe", "Medium:auto clicker"), ("AutoClicker.exe", "Medium:autoclicker"), ("vape 1.8.9.zip", "Medium:vape"),
            // Ordinary mods, launchers and words.
            ("krypton-0.2.9.jar", "-"), ("Lunar Client.exe", "-"), ("sigma lens.exe", "-"), ("vape shop.pdf", "-"), ("meteor.exe", "-"),
            ("Microsoft-Windows-EnterpriseClientSync-Host-Package~amd64.cat", "-"), ("amd64_microsoft-windows-e..riseclientsync-host_31bf.manifest", "-"),
            ("bratwurst.exe", "-"), ("minecraft_1.8.9.jar", "-"), ("fabric-loader-0.18.4.jar", "-"), ("raven.exe", "-"), ("future.exe", "-"),
            // A CS cheat is not looked for in a Minecraft check, an injector always is.
            ("csgo-legacy-wallhack", "-"), ("cs2 triggerbot.zip", "-"), ("docs2 aimbot.zip", "Medium:aimbot"), ("minecraft csgo aimbot.zip", "Medium:aimbot"),
            ("neverlose.exe", "-"), ("midnight.exe", "-"), ("Extreme Injector v3.exe", "High:extreme injector"),
        ] {
            assert_eq!(test_for(Game::Minecraft, text).map_or("-".into(), |h| format!("{}:{}", h.level.name(), h.word)), want, "{text}");
        }
        for text in ["LiquidBounce-b84.jar", "AutoClicker.exe", "Vape V4.exe"] {
            assert_eq!(t(text), "-", "{text}");
        }
        assert!(domain_for(Game::Minecraft, "www.vape.gg").is_some() && domain_for(Game::Cs, "www.vape.gg").is_none());
    }
    /// The journal holds millions of names, so one test has to take about a microsecond.
    #[test]
    #[ignore]
    fn speed() {
        for g in Game::ALL {
            let t = std::time::Instant::now();
            let n = (0..200_000).filter(|i| strong(g, &format!("microsoft-windows-client-package~{i}.cat")).is_some()).count();
            println!("{} {:.2} s for 200000 names", g.name(), t.elapsed().as_secs_f64());
            assert!(n == 0 && (cfg!(debug_assertions) || t.elapsed().as_secs_f64() < 1.5));
        }
    }
    #[test]
    fn hidden_names() {
        for (n, want) in [("leading\u{FEFF}.h", false), ("module\u{3000}separator.prx", false), ("\u{A0}.exe", true), ("a\u{200B}b.exe", true),
            ("\u{3164}", true), ("notes.txt", false), ("party \u{1F468}\u{200D}\u{1F4BB}.zip", false), ("gnp\u{202E}exe.scr", true), (".gitignore", false)]
        {
            assert_eq!(invisible(n), want, "{n:?}");
        }
    }
    #[test]
    fn domains() {
        assert!(domain_hit("cdn.arctic.tech").is_some() && domain_hit("antarctic.tech").is_none());
        assert!(domain_hit("neverlose.cc").is_some() && domain_hit("gamesense.steelseries.com").is_none());
        assert!(domain_info("www.unknowncheats.me").is_some());
        assert!(domain_info("www.battlelog.co").is_some() && domain_info("battlelog.com").is_none() && domain_hit("battlelog.co").is_none());
    }
    #[test]
    fn archives() {
        assert!(from_archive("C:\\T\\Rar$EXa1.2\\a.exe"));
        assert!(from_archive("C:\\T\\Temp1_x.zip\\a.exe"));
        assert!(from_archive("C:\\T\\a36374e4-bbac-4aec-b0e4-7acfbe22d0d1_ExLoader_Installer.zip.0d1\\a.exe"));
        assert!(!from_archive("C:\\T\\RarSFX0\\a.exe"));
        assert!(!from_archive("C:\\T\\x.zip\\a.exe"));
    }
}
