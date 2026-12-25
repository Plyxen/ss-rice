// The low-level readers: game memory, handles, overlays, Prefetch, change journal, event logs.
use crate::sigs::{self, ext_of, invisible};
use crate::win::*;
use std::collections::{HashMap, HashSet};
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Wdk::Storage::FileSystem::{RtlDecompressBufferEx, RtlGetCompressionWorkSpaceSize};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::EventLog::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::ProcessStatus::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const VM_ACCESS: u32 = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;

// ---------------------------------------------------------------- word search
/// Finds many words at once, as plain text and as two-byte text. The buffer must be lower case, a word two letters or more.
pub struct Words {
    pats: Vec<Vec<u8>>,
    /// For every pair of bytes a word can start with, its place in `lists`; 0 for all others.
    start: Vec<u16>,
    lists: Vec<Vec<usize>>,
    pub count: usize,
}
impl Words {
    pub fn new(words: &[&str]) -> Words {
        let mut pats = vec![];
        for word in words {
            let low = word.to_ascii_lowercase();
            pats.push(low.as_bytes().to_vec());
            pats.push(low.encode_utf16().flat_map(|c| c.to_le_bytes()).collect());
        }
        let (mut start, mut lists) = (vec![0u16; 1 << 16], vec![vec![]]);
        for (i, p) in pats.iter().enumerate() {
            let at = &mut start[p[0] as usize | (p[1] as usize) << 8];
            if *at == 0 {
                *at = lists.len() as u16;
                lists.push(vec![]);
            }
            lists[*at as usize].push(i);
        }
        Words { pats, start, lists, count: words.len() }
    }
    pub fn scan(&self, buf: &[u8], found: &mut [bool]) {
        for (i, two) in buf.windows(2).enumerate() {
            let at = self.start[two[0] as usize | (two[1] as usize) << 8];
            if at == 0 {
                continue;
            }
            for &k in &self.lists[at as usize] {
                if !found[k / 2] && buf[i..].starts_with(&self.pats[k]) {
                    found[k / 2] = true;
                }
            }
        }
    }
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}
fn open_process(pid: u32, access: u32) -> Result<Handle, String> {
    let h = unsafe { OpenProcess(access, 0, pid) };
    if h.is_null() {
        Err(format!("OpenProcess failed (Win32 error {})", unsafe { GetLastError() }))
    } else {
        Ok(Handle(h))
    }
}
fn read_mem(h: &Handle, addr: usize, buf: &mut [u8]) -> usize {
    let mut n = 0;
    let ok = unsafe { ReadProcessMemory(h.0, addr as *const _, buf.as_mut_ptr() as *mut _, buf.len(), &mut n) };
    if ok == 0 {
        0
    } else {
        n
    }
}
fn regions(h: &Handle) -> impl Iterator<Item = MEMORY_BASIC_INFORMATION> + '_ {
    let mut addr = 0usize;
    std::iter::from_fn(move || unsafe {
        let mut m: MEMORY_BASIC_INFORMATION = zeroed();
        if VirtualQueryEx(h.0, addr as *const _, &mut m, size_of::<MEMORY_BASIC_INFORMATION>()) == 0 || m.RegionSize == 0 {
            return None;
        }
        let next = m.BaseAddress as usize + m.RegionSize;
        if next <= addr {
            return None;
        }
        addr = next;
        Some(m)
    })
}
fn readable(p: u32) -> bool {
    p & 0x101 == 0 && p & 0xFF != 0
}

/// Full paths of the modules in a process (32-bit ones too).
pub fn modules(pid: u32) -> Result<Vec<String>, String> {
    let h = open_process(pid, VM_ACCESS)?;
    let mut out = vec![];
    for m in module_bases(&h) {
        let mut b = [0u16; 1024];
        if unsafe { K32GetModuleFileNameExW(h.0, m as *mut _, b.as_mut_ptr(), 1024) } > 0 {
            out.push(from_w(&b));
        }
    }
    Ok(out)
}
/// The bytes of one module as they are in memory now, at most `most` of them; parts that cannot be read are left out.
pub fn module_image(pid: u32, path: &str, most: usize) -> Vec<u8> {
    let Ok(h) = open_process(pid, VM_ACCESS) else { return vec![] };
    let named = |m: usize| {
        let mut b = [0u16; 1024];
        unsafe { K32GetModuleFileNameExW(h.0, m as *mut _, b.as_mut_ptr(), 1024) > 0 && from_w(&b).eq_ignore_ascii_case(path) }
    };
    let Some(base) = module_bases(&h).into_iter().find(|m| named(*m)) else { return vec![] };
    let mut out = vec![];
    for r in regions(&h).filter(|r| r.AllocationBase as usize == base && r.State == MEM_COMMIT && readable(r.Protect)) {
        let (at, size) = (out.len(), r.RegionSize.min(most - out.len()));
        out.resize(at + size, 0);
        let n = read_mem(&h, r.BaseAddress as usize, &mut out[at..]);
        out.truncate(at + n);
    }
    out
}
fn module_bases(h: &Handle) -> Vec<usize> {
    let mut mods = vec![0usize; 4096];
    let mut need = 0u32;
    if unsafe { K32EnumProcessModulesEx(h.0, mods.as_mut_ptr() as *mut _, (mods.len() * 8) as u32, &mut need, 3) } == 0 {
        return vec![];
    }
    mods.truncate(need as usize / 8);
    mods
}

// ---------------------------------------------------------------- game memory
pub struct Alloc {
    pub base: usize,
    pub kind: &'static str,
    pub committed: usize,
    pub exec: usize,
    pub prot: String,
    pub pe: String,
    pub found: Vec<usize>,
}
#[derive(Default)]
pub struct MemReport {
    pub timed_out: bool,
    pub modules_known: bool,
    pub allocs: Vec<Alloc>,
    /// Mapped program images missing from the module list: address, size, file.
    pub unlisted: Vec<(usize, usize, String)>,
}
fn pe_info(h: &Handle, addr: usize) -> String {
    let mut b = [0u8; 0x1000];
    let n = read_mem(h, addr, &mut b);
    if n < 0x200 || &b[..2] != b"MZ" {
        return String::new();
    }
    let pe = u32_at(&b, 0x3C) as usize;
    if pe == 0 || pe > n - 0x100 || &b[pe..pe + 4] != b"PE\0\0" {
        return "MZ header without a PE header".into();
    }
    let arch = match u16_at(&b, pe + 4) {
        0x14C => "x86",
        0x8664 => "x64",
        _ => "other",
    };
    let kind = if u16_at(&b, pe + 22) & 0x2000 != 0 { "DLL" } else { "EXE" };
    format!("PE {arch} {kind}, image size {} KB", u32_at(&b, pe + 80) / 1024)
}
pub fn scan_memory(pid: u32, words: &Words, limit: Duration) -> Result<MemReport, String> {
    struct A {
        kind: u32,
        committed: usize,
        exec: usize,
        prots: Vec<&'static str>,
        parts: Vec<(usize, usize)>,
    }
    let h = open_process(pid, VM_ACCESS)?;
    let end = Instant::now() + limit;
    let mut rep = MemReport::default();
    let mods: HashSet<usize> = module_bases(&h).into_iter().collect();
    rep.modules_known = !mods.is_empty();

    let mut order: Vec<usize> = vec![];
    let mut map: HashMap<usize, A> = HashMap::new();
    for m in regions(&h).filter(|m| m.State == MEM_COMMIT) {
        let base = m.AllocationBase as usize;
        let a = map.entry(base).or_insert_with(|| {
            order.push(base);
            A { kind: m.Type, committed: 0, exec: 0, prots: vec![], parts: vec![] }
        });
        a.committed += m.RegionSize;
        if m.Protect & 0xF0 != 0 {
            a.exec += m.RegionSize;
        }
        let p = match m.Protect & 0xFF {
            0x01 => "NA",
            0x02 => "R",
            0x04 => "RW",
            0x08 => "WC",
            0x10 => "X",
            0x20 => "RX",
            0x40 => "RWX",
            0x80 => "WCX",
            _ => "?",
        };
        if !a.prots.contains(&p) {
            a.prots.push(p);
        }
        if readable(m.Protect) {
            a.parts.push((m.BaseAddress as usize, m.RegionSize));
        }
    }

    const CHUNK: usize = 1 << 20;
    const OVER: usize = 128;
    let mut buf = vec![0u8; CHUNK + OVER];
    let mut budget = 1usize << 30;
    for base in order {
        let a = &map[&base];
        if a.kind == MEM_IMAGE {
            if rep.modules_known && !mods.contains(&base) {
                let mut n = [0u16; 1024];
                unsafe { K32GetMappedFileNameW(h.0, base as *const _, n.as_mut_ptr(), 1024) };
                rep.unlisted.push((base, a.committed, from_w(&n)));
            }
            continue;
        }
        if a.exec == 0 {
            continue;
        }
        let mut found = vec![false; words.count];
        let mut pe = String::new();
        for (at, _) in a.parts.iter().take(64) {
            pe = pe_info(&h, *at);
            if !pe.is_empty() {
                if *at != base {
                    pe += &format!(" at +0x{:X}", at - base);
                }
                break;
            }
        }
        let mut own = 64usize << 20;
        'parts: for (at, size) in &a.parts {
            let (mut off, mut carry) = (0, 0);
            while off < *size && own > 0 && budget > 0 {
                if Instant::now() > end {
                    rep.timed_out = true;
                    break 'parts;
                }
                let want = CHUNK.min(size - off);
                let n = read_mem(&h, at + off, &mut buf[carry..carry + want]);
                off += want;
                own = own.saturating_sub(want);
                budget = budget.saturating_sub(want);
                if n == 0 {
                    carry = 0;
                    continue;
                }
                buf[carry..carry + n].make_ascii_lowercase();
                let total = carry + n;
                words.scan(&buf[..total], &mut found);
                carry = OVER.min(total);
                buf.copy_within(total - carry..total, 0);
            }
        }
        rep.allocs.push(Alloc {
            base,
            kind: if a.kind == MEM_PRIVATE { "Private" } else { "Mapped" },
            committed: a.committed,
            exec: a.exec,
            prot: a.prots.join("+"),
            pe,
            found: found.iter().enumerate().filter(|x| *x.1).map(|x| x.0).collect(),
        });
    }
    Ok(rep)
}

/// Looks for words in all readable memory of a program. The second value is false when the limits cut it short.
pub fn words_in_process(pid: u32, words: &Words, limit: Duration, mut budget: usize) -> Result<(Vec<bool>, bool), String> {
    let h = open_process(pid, VM_ACCESS)?;
    let end = Instant::now() + limit;
    const CHUNK: usize = 1 << 20;
    const OVER: usize = 128;
    let mut buf = vec![0u8; CHUNK + OVER];
    let mut found = vec![false; words.count];
    // System libraries are the same everywhere, so of the mapped images only the program's own file is read.
    let own = module_bases(&h).first().copied().unwrap_or(0);
    for m in regions(&h).filter(|m| m.State == MEM_COMMIT && readable(m.Protect) && (m.Type == MEM_PRIVATE || m.AllocationBase as usize == own)) {
        let mut carry = 0;
        for off in (0..m.RegionSize).step_by(CHUNK) {
            if Instant::now() > end || budget == 0 {
                return Ok((found, false));
            }
            let want = CHUNK.min(m.RegionSize - off);
            budget = budget.saturating_sub(want);
            let n = read_mem(&h, m.BaseAddress as usize + off, &mut buf[carry..carry + want]);
            if n == 0 {
                carry = 0;
                continue;
            }
            buf[carry..carry + n].make_ascii_lowercase();
            let total = carry + n;
            words.scan(&buf[..total], &mut found);
            carry = OVER.min(total);
            buf.copy_within(total - carry..total, 0);
        }
    }
    Ok((found, true))
}

/// Collects the different names that follow each prefix in the memory of a program, at most 60 per prefix.
/// Gives the names, whether everything was read, and how many MB were.
pub fn names_in_process(pid: u32, prefixes: &[&str], limit: Duration) -> Result<(Vec<HashSet<String>>, bool, usize), String> {
    let h = open_process(pid, VM_ACCESS)?;
    let end = Instant::now() + limit;
    const CHUNK: usize = 4 << 20;
    const OVER: usize = 256;
    let mut todo = vec![];
    for m in regions(&h).filter(|m| m.State == MEM_COMMIT && readable(m.Protect) && m.Type != MEM_IMAGE) {
        for off in (0..m.RegionSize).step_by(CHUNK) {
            // Each piece reaches a little into the next, so a name on the border is not lost.
            todo.push((m.BaseAddress as usize + off, (CHUNK + OVER).min(m.RegionSize - off)));
        }
    }
    let mut first = vec![vec![]; 256];
    for (i, p) in prefixes.iter().enumerate() {
        first[p.as_bytes()[0] as usize].push(i);
    }
    let found = std::sync::Mutex::new(vec![HashSet::new(); prefixes.len()]);
    let (next, read) = (std::sync::atomic::AtomicUsize::new(0), std::sync::atomic::AtomicUsize::new(0));
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                let Ok(h) = open_process(pid, VM_ACCESS) else { return };
                let mut buf = vec![0u8; CHUNK + OVER];
                while Instant::now() < end {
                    let Some((at, len)) = todo.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) else { break };
                    let n = read_mem(&h, *at, &mut buf[..*len]);
                    read.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                    for (i, c) in buf[..n].iter().enumerate() {
                        for &k in &first[*c as usize] {
                            let p = prefixes[k].as_bytes();
                            if !buf[i..n].starts_with(p) {
                                continue;
                            }
                            let rest = &buf[i + p.len()..n.min(i + p.len() + 80)];
                            let z = rest.iter().position(|c| !(c.is_ascii_alphanumeric() || b"_/$".contains(c))).unwrap_or(rest.len());
                            let mut f = found.lock().unwrap();
                            if z > 1 && f[k].len() < 60 {
                                f[k].insert(String::from_utf8_lossy(&rest[..z]).into_owned());
                            }
                        }
                    }
                }
            });
        }
    });
    let whole = next.into_inner() >= todo.len();
    Ok((found.into_inner().unwrap(), whole, read.into_inner() >> 20))
}
pub fn sha1(b: &[u8]) -> String {
    use windows_sys::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA1_ALG_HANDLE};
    let mut out = [0u8; 20];
    if unsafe { BCryptHash(BCRYPT_SHA1_ALG_HANDLE, null(), 0, b.as_ptr(), b.len() as u32, out.as_mut_ptr(), 20) } != 0 {
        return String::new();
    }
    out.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------- program paths in system processes
#[derive(Default)]
pub struct PathReport {
    pub timed_out: bool,
    pub paths: HashSet<String>,
    /// Name and build time kept by the Diagnostic Policy Service.
    pub dps: HashSet<(String, String)>,
    /// Window titles of a memory editor: "program.exe (1234) (0x7ff000 - 0x7ff100)".
    pub edited: HashSet<String>,
    /// Commands that start a program through WMI.
    pub wmi: HashSet<String>,
}
fn alpha(c: u16) -> bool {
    c < 128 && (c as u8).is_ascii_alphabetic()
}
/// The part of a text that is the title of a memory editor window.
fn editor_title(t: &str) -> Option<String> {
    let mid = t.find(") (0x")?;
    let pid = t[..mid].rfind('(')?;
    let digits = |x: &str, hex: bool| !x.is_empty() && x.len() <= 16 && x.bytes().all(|b| if hex { b.is_ascii_hexdigit() } else { b.is_ascii_digit() });
    let end = t[mid + 5..].find(')')? + mid + 5;
    let (a, b) = t[mid + 5..end].split_once(" - 0x")?;
    let name = t[..pid].trim_end();
    let name = &name[name.rfind(['"', '\\', '|', '>']).map_or(0, |i| i + 1)..];
    (digits(&t[pid + 1..mid], false) && digits(a, true) && digits(b, true) && name.contains('.') && name.len() <= 80).then(|| format!("{name}{}", &t[pid - (pid > 0 && t.as_bytes()[pid - 1] == b' ') as usize..=end]))
}
/// "wmic process call create <program>" and what follows, when a program is named.
pub fn wmi_start(t: &str) -> Option<String> {
    let low = t.to_ascii_lowercase();
    let at = low.find("process call create")?;
    let rest = low[at + 19..].trim_start_matches([' ', '"', '\'', '\\']);
    let from = low[..at].rfind("wmic").unwrap_or(at);
    (rest.len() >= 4 && !rest.starts_with(['<', '[', '.', '`', '*']) && (rest.contains('.') || rest.contains('\\'))).then(|| t[from..].chars().take(200).collect::<String>().trim().to_string())
}
fn run_of_text(run: &[u16], rep: &mut PathReport) {
    let is_ext = |p: usize| {
        let c = |i: usize| (run[p + i] | 0x20) as u8 as char;
        run[p] == 46 && run[p + 1..p + 4].iter().all(|x| *x < 128) && matches!((c(1), c(2), c(3)), ('e', 'x', 'e') | ('d', 'l', 'l'))
    };
    if run.len() < 8 {
        return;
    }
    // Diagnostic Policy Service entry:  !!name.exe!yyyy/MM/dd:HH:mm:ss!
    if run[0] == 33 && run[1] == 33 {
        if let Some(end) = run[2..].iter().take(260).position(|c| *c == 33).map(|i| i + 2) {
            if end > 6 && end + 20 < run.len() && run[end + 5] == 47 && run[end + 8] == 47 && run[end + 11] == 58 && run[end + 20] == 33 {
                let name = String::from_utf16_lossy(&run[2..end]).to_lowercase();
                rep.dps.insert((name, String::from_utf16_lossy(&run[end + 1..end + 20])));
            }
        }
    }
    for p in 4..run.len() - 3 {
        // ") (0x"
        if run[p] == 48 && run[p + 1] == 120 && run[p - 1] == 40 && run[p - 2] == 32 && run[p - 3] == 41 && rep.edited.len() < 200 {
            rep.edited.extend(editor_title(&String::from_utf16_lossy(run)));
            break;
        }
        // "l create"
        if run[p] | 0x20 == 108 && run[p + 1] == 32 && run[p + 2] | 0x20 == 99 && run[p + 3] | 0x20 == 114 && run[p - 1] | 0x20 == 108 && rep.wmi.len() < 200 {
            rep.wmi.extend(wmi_start(&String::from_utf16_lossy(run)));
            break;
        }
    }
    for p in 0..run.len() - 3 {
        if !is_ext(p) || run.get(p + 4).is_some_and(|c| alpha(*c) || (48..58).contains(c)) {
            continue;
        }
        let mut start = None;
        for q in (1..p).rev().take(260) {
            let c = run[q];
            // " < > | * ? , ; =
            if [34, 60, 62, 124, 42, 63, 44, 59, 61].contains(&c) {
                break;
            }
            if c == 58 && alpha(run[q - 1]) && (run[q + 1] == 92 || run[q + 1] == 47) && (q == 1 || !alpha(run[q - 2])) {
                start = Some(q - 1);
                break;
            }
        }
        if rep.paths.len() > 200_000 {
            return;
        }
        match start {
            Some(s) if p + 4 - s >= 8 => {
                rep.paths.insert(String::from_utf16_lossy(&run[s..p + 4]).replace('/', "\\"));
            }
            Some(_) => {}
            None => {
                // A volume without a drive letter.
                let whole = String::from_utf16_lossy(&run[..p + 4]);
                if let Some(d) = whole.rfind("\\Device\\HarddiskVolume") {
                    if whole.len() - d <= 300 && !whole[d..].contains(['"', '<', '>', '|', '*', '?', ',']) {
                        rep.paths.insert(whole[d..].to_string());
                    }
                }
            }
        }
    }
}
pub fn program_paths(pid: u32, limit: Duration) -> Result<PathReport, String> {
    let h = open_process(pid, VM_ACCESS)?;
    let end = Instant::now() + limit;
    let mut rep = PathReport::default();
    const CHUNK: usize = 1 << 20;
    let mut buf = vec![0u8; CHUNK];
    let mut wide: Vec<u16> = Vec::with_capacity(1024);
    let mut narrow: Vec<u16> = Vec::with_capacity(1024);
    for m in regions(&h).filter(|m| m.State == MEM_COMMIT && m.Type == MEM_PRIVATE && readable(m.Protect)) {
        wide.clear();
        narrow.clear();
        for off in (0..m.RegionSize).step_by(CHUNK) {
            if Instant::now() > end {
                rep.timed_out = true;
                return Ok(rep);
            }
            let want = CHUNK.min(m.RegionSize - off);
            let n = read_mem(&h, m.BaseAddress as usize + off, &mut buf[..want]);
            for c in buf[..n].chunks_exact(2) {
                let u = u16::from_le_bytes([c[0], c[1]]);
                if matches!(u, 0x20..=0x7E | 0xA0..=0x24F | 0x400..=0x4FF) {
                    if wide.len() < 1024 {
                        wide.push(u);
                    }
                } else if !wide.is_empty() {
                    run_of_text(&wide, &mut rep);
                    wide.clear();
                }
            }
            for c in &buf[..n] {
                if (0x20..=0x7E).contains(c) {
                    if narrow.len() < 1024 {
                        narrow.push(*c as u16);
                    }
                } else if !narrow.is_empty() {
                    run_of_text(&narrow, &mut rep);
                    narrow.clear();
                }
            }
        }
        run_of_text(&wide, &mut rep);
        run_of_text(&narrow, &mut rep);
    }
    Ok(rep)
}

// ---------------------------------------------------------------- handles to the game
/// Processes holding a handle to the target (with the access they have), and how many could not be looked into.
pub fn handle_holders(target: u32) -> Result<(Vec<(u32, u32)>, usize), String> {
    let ht = open_process(target, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let buf = system_info(64).ok_or("The handle table could not be read.")?;
    let b = as_bytes(&buf);
    let count = u64_at(b, 0) as usize;
    if 16 + count * 40 > b.len() {
        return Err("Unexpected handle table size.".into());
    }
    let me = unsafe { GetCurrentProcessId() } as u64;
    let entry = |i: usize| 16 + i * 40;
    let kind = (0..count)
        .find(|&i| u64_at(b, entry(i) + 8) == me && u64_at(b, entry(i) + 16) == ht.0 as u64)
        .map(|i| u16_at(b, entry(i) + 30))
        .ok_or("Could not determine the process object type.")?;
    let mut owners: HashMap<u64, Option<Handle>> = HashMap::new();
    let mut access: HashMap<u32, u32> = HashMap::new();
    for i in 0..count {
        let e = entry(i);
        let owner = u64_at(b, e + 8);
        if u16_at(b, e + 30) != kind || owner == me || owner == target as u64 {
            continue;
        }
        let Some(ho) = owners.entry(owner).or_insert_with(|| open_process(owner as u32, PROCESS_DUP_HANDLE).ok()) else { continue };
        unsafe {
            let mut dup: HANDLE = null_mut();
            if DuplicateHandle(ho.0, u64_at(b, e + 16) as *mut _, GetCurrentProcess(), &mut dup, 0, 0, DUPLICATE_SAME_ACCESS) == 0 {
                continue;
            }
            if CompareObjectHandles(dup, ht.0) != 0 {
                *access.entry(owner as u32).or_default() |= u32_at(b, e + 24);
            }
            CloseHandle(dup);
        }
    }
    Ok((access.into_iter().collect(), owners.values().filter(|o| o.is_none()).count()))
}

/// Files a program has open right now. A file that was deleted in the meantime shows up below "$Extend\\$Deleted".
pub fn open_files(pid: u32) -> Result<Vec<String>, String> {
    // Asking about some pipes never returns, so this happens on a thread that can be left behind.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(open_files_now(pid)));
    rx.recv_timeout(Duration::from_secs(15)).unwrap_or(Err("the list of open files did not answer".into()))
}
fn open_files_now(pid: u32) -> Result<Vec<String>, String> {
    let owner = open_process(pid, PROCESS_DUP_HANDLE)?;
    // A file of our own shows which number stands for "file" in the list.
    let own = std::env::current_exe().and_then(std::fs::File::open).map_err(|e| e.to_string())?;
    let own = std::os::windows::io::AsRawHandle::as_raw_handle(&own) as u64;
    let buf = system_info(64).ok_or("The handle table could not be read.")?;
    let b = as_bytes(&buf);
    let count = u64_at(b, 0) as usize;
    if 16 + count * 40 > b.len() {
        return Err("Unexpected handle table size.".into());
    }
    let me = unsafe { GetCurrentProcessId() } as u64;
    let entry = |i: usize| 16 + i * 40;
    let kind = (0..count).find(|&i| u64_at(b, entry(i) + 8) == me && u64_at(b, entry(i) + 16) == own).map(|i| u16_at(b, entry(i) + 30)).ok_or("Could not determine the file object type.")?;
    let mut out = HashSet::new();
    for i in 0..count {
        let e = entry(i);
        // These rights are typical of pipes, where the question for a name can hang.
        if u64_at(b, e + 8) != pid as u64 || u16_at(b, e + 30) != kind || [0x0012_019F, 0x001A_019F, 0x0012_0189].contains(&u32_at(b, e + 24)) {
            continue;
        }
        unsafe {
            let mut dup: HANDLE = null_mut();
            if DuplicateHandle(owner.0, u64_at(b, e + 16) as *mut _, GetCurrentProcess(), &mut dup, 0, 0, DUPLICATE_SAME_ACCESS) == 0 {
                continue;
            }
            let dup = Handle(dup);
            if GetFileType(dup.0) != FILE_TYPE_DISK {
                continue;
            }
            let mut n = vec![0u16; 2048];
            let len = GetFinalPathNameByHandleW(dup.0, n.as_mut_ptr(), 2048, 0) as usize;
            if len > 0 && len < 2048 {
                let s = from_w(&n);
                out.insert(s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string());
            }
        }
    }
    let mut out: Vec<String> = out.into_iter().collect();
    out.sort();
    Ok(out)
}

// ---------------------------------------------------------------- windows on screen
pub struct Overlay {
    pub pid: u32,
    pub title: String,
    pub class: String,
    pub w: i32,
    pub h: i32,
    /// Lies over everything and lets clicks through.
    pub overlay: bool,
    /// Asks Windows to leave it out of recordings and screen shares.
    pub hidden: bool,
}
pub fn overlays() -> Vec<Overlay> {
    unsafe extern "system" fn each(hwnd: HWND, out: LPARAM) -> i32 {
        let out = &mut *(out as *mut Vec<Overlay>);
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let overlay = ex & 0x80000 != 0 && ex & 0x20 != 0 && ex & 0x8 != 0;
        let mut affinity = 0u32;
        GetWindowDisplayAffinity(hwnd, &mut affinity);
        let mut r: RECT = zeroed();
        GetWindowRect(hwnd, &mut r);
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        let big = w >= 600 && h >= 400;
        if (overlay && big) || (affinity != 0 && w > 100 && h > 60) {
            let (mut t, mut c, mut pid) = ([0u16; 256], [0u16; 256], 0u32);
            GetWindowThreadProcessId(hwnd, &mut pid);
            GetWindowTextW(hwnd, t.as_mut_ptr(), 256);
            GetClassNameW(hwnd, c.as_mut_ptr(), 256);
            out.push(Overlay { pid, title: from_w(&t), class: from_w(&c), w, h, overlay: overlay && big, hidden: affinity != 0 });
        }
        1
    }
    let mut out: Vec<Overlay> = vec![];
    unsafe { EnumWindows(Some(each), &mut out as *mut _ as LPARAM) };
    out
}

// ---------------------------------------------------------------- Prefetch
#[derive(Default)]
pub struct Prefetch {
    pub exe: String,
    pub runs: u32,
    pub times: Vec<Ft>,
    pub files: Vec<String>,
}
pub fn read_prefetch(path: &std::path::Path) -> Result<Prefetch, String> {
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    let data = if raw.len() > 12 && &raw[..3] == b"MAM" {
        let size = u32_at(&raw, 4) as usize;
        let skip = if raw[3] & 0x80 != 0 { 12 } else { 8 };
        if size == 0 || size > 64 << 20 {
            return Err("unexpected size".into());
        }
        let format = (raw[3] & 0x0F) as u16;
        let mut out = vec![0u8; size];
        unsafe {
            let (mut work, mut frag, mut done) = (0u32, 0u32, 0u32);
            if RtlGetCompressionWorkSpaceSize(format, &mut work, &mut frag) != 0 {
                return Err("workspace query failed".into());
            }
            let ws = vec![0u64; work as usize / 8 + 1];
            let packed = &raw[skip..];
            let rc = RtlDecompressBufferEx(format, out.as_mut_ptr(), size as u32, packed.as_ptr(), packed.len() as u32, &mut done, ws.as_ptr() as *const _);
            if rc != 0 {
                return Err(format!("unpack failed (0x{rc:08X})"));
            }
        }
        out
    } else {
        raw
    };
    if data.len() < 224 || &data[4..8] != b"SCCA" {
        return Err("not a Prefetch file".into());
    }
    let version = u32_at(&data, 0);
    let (times_at, times_n, count_at) = match version {
        17 => (120, 1, 144),
        23 => (128, 1, 152),
        v if v >= 30 && u32_at(&data, 84) != 304 => (128, 8, 200),
        _ => (128, 8, 208),
    };
    let mut p = Prefetch { exe: utf16_bytes(&data[16..76]), runs: u32_at(&data, count_at), ..Default::default() };
    p.times = (0..times_n).map(|i| sane(u64_at(&data, times_at + i * 8))).filter(|t| *t > 0).collect();
    p.times.sort_unstable_by(|a, b| b.cmp(a));
    let (at, len) = (u32_at(&data, 100) as usize, u32_at(&data, 104) as usize);
    if at > 0 && at + len <= data.len() {
        let u: Vec<u16> = data[at..at + len].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        p.files = u.split(|c| *c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect();
    }
    Ok(p)
}

// ---------------------------------------------------------------- change journal
/// Endings browsers give a download until it is complete.
pub const UNFINISHED: &[&str] = &[".crdownload", ".part", ".download", ".partial", ".opdownload"];
#[derive(Clone, Copy, PartialEq)]
pub enum Change {
    Deleted,
    Renamed,
    Replaced,
    /// A browser finished a download and gave it its real name.
    Downloaded,
}
pub struct UsnItem {
    pub change: Change,
    pub when: Ft,
    pub name: String,
    pub old: String,
    pub parent: String,
    pub is_dir: bool,
    parent_id: i64,
}
#[derive(Default)]
pub struct UsnReport {
    pub error: String,
    pub no_journal: bool,
    pub unprivileged: bool,
    pub created: Ft,
    pub records: u64,
    /// The scan window itself was not read to the end in time.
    pub cut_recent: bool,
    /// Only the older part, which is searched for cheat names, was not finished.
    pub cut_old: bool,
    /// More ordinary changes than the list holds; the oldest of them were left out.
    pub dropped: u64,
    pub bytes: u64,
    pub seconds: f64,
    pub skipped: u64,
    pub first: Ft,
    pub items: Vec<UsnItem>,
    /// Items that left a Recycle Bin: when, and the bin's folder.
    pub purges: Vec<(Ft, String)>,
}
fn folder_by_id(vol: HANDLE, id: i64) -> String {
    unsafe {
        let mut d: FILE_ID_DESCRIPTOR = zeroed();
        d.dwSize = size_of::<FILE_ID_DESCRIPTOR>() as u32;
        d.Anonymous.FileId = id;
        let h = OpenFileById(vol, &d, 0x80, 7, null(), FILE_FLAG_BACKUP_SEMANTICS);
        if h == INVALID_HANDLE_VALUE {
            return String::new();
        }
        let mut b = [0u16; 1024];
        let n = GetFinalPathNameByHandleW(h, b.as_mut_ptr(), 1024, 0);
        CloseHandle(h);
        if n == 0 || n >= 1024 {
            return String::new();
        }
        let s = from_w(&b);
        s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string()
    }
}
/// Time of the first record at or after a place in the journal. Records never cross a 4 KB page, so any page
/// start is a valid place to begin.
unsafe fn usn_time(vol: HANDLE, code: u32, id: u64, at: u64) -> Option<Ft> {
    let q: [u64; 5] = [at, 0xFFFF_FFFF, 0, 0, id];
    let mut out = [0u64; 1024];
    let mut n = 0u32;
    let ok = DeviceIoControl(vol, code, q.as_ptr() as *const _, 40, out.as_mut_ptr() as *mut _, 8192, &mut n, null_mut());
    if ok == 0 || n < 68 {
        return None;
    }
    let b = &as_bytes(&out)[8..n as usize];
    (u16_at(b, 4) == 2).then(|| u64_at(b, 32))
}
/// The order to read the journal in: the scan window first, then the rest from new to old in pieces.
/// Running out of time then costs the oldest records and not the newest.
unsafe fn usn_parts(vol: HANDLE, code: u32, id: u64, first: u64, next: u64, since: Ft, piece: u64) -> Vec<(u64, u64)> {
    let page = |x: u64| (x & !4095).max(first);
    let (mut lo, mut hi) = (first, next);
    while hi - lo > 1 << 20 {
        let mid = page(lo + (hi - lo) / 2);
        match usn_time(vol, code, id, mid) {
            Some(t) if t < since => lo = mid,
            Some(_) => hi = mid,
            // Unreadable spot: take more rather than less.
            None => hi = mid,
        }
    }
    let mut parts = vec![(page(lo), next)];
    let mut end = page(lo);
    while end > first {
        let start = page(end.saturating_sub(piece).max(first));
        parts.push((start, end));
        end = start;
    }
    parts
}
pub fn read_usn(drive: &str, since: Ft, limit: Duration) -> UsnReport {
    read_usn_with(drive, since, limit, 64 << 20, false)
}
fn read_usn_with(drive: &str, since: Ft, limit: Duration, piece: u64, unprivileged: bool) -> UsnReport {
    const MOST: usize = 20000;
    let began = Instant::now();
    let programs: &[&str] = if sigs::game() == sigs::Game::Minecraft { &[".exe", ".dll", ".sys", ".scr", ".jar"] } else { &[".exe", ".dll", ".sys", ".scr"] };
    let mut rep = UsnReport::default();
    unsafe {
        let mut code = 0x900BBu32;
        let mut h = CreateFileW(w(&format!("\\\\.\\{drive}")).as_ptr(), 0x8000_0000, 7, null(), OPEN_EXISTING, 0, null_mut());
        if h == INVALID_HANDLE_VALUE {
            h = CreateFileW(w(&format!("{drive}\\")).as_ptr(), 0x8000_0000, 7, null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, null_mut());
            if h == INVALID_HANDLE_VALUE {
                rep.error = format!("could not be opened (Win32 error {})", GetLastError());
                return rep;
            }
            code = 0x903AB;
            rep.unprivileged = true;
        }
        let h = Handle(h);
        const OUT: u32 = 1 << 20;
        let mut out = vec![0u64; OUT as usize / 8];
        let mut n = 0u32;
        if DeviceIoControl(h.0, 0x900F4, null(), 0, out.as_mut_ptr() as *mut _, 80, &mut n, null_mut()) == 0 {
            let e = GetLastError();
            rep.no_journal = e == 1179;
            rep.error = format!("query failed (Win32 error {e})");
            return rep;
        }
        let (id, first, next) = (out[0], out[1], out[2]);
        rep.created = sane(id);
        if rep.unprivileged && !unprivileged {
            return rep;
        }
        let end = Instant::now() + limit;
        let mut old: HashMap<i64, String> = HashMap::new();
        let mut replaced: HashSet<i64> = HashSet::new();
        let mut bins: Vec<(Ft, i64)> = vec![];
        // Name matches are always kept; of the other changes only the newest.
        let mut hits: Vec<UsnItem> = vec![];
        let mut plain: std::collections::VecDeque<UsnItem> = Default::default();
        rep.first = usn_time(h.0, code, id, first).unwrap_or(0);
        rep.bytes = next.saturating_sub(first);
        for (part, (mut start, stop)) in usn_parts(h.0, code, id, first, next, since, piece).into_iter().enumerate() {
        // What this part finds is older than what the parts before it found.
        let mut found: std::collections::VecDeque<UsnItem> = Default::default();
        let room = MOST - plain.len();
        let mut size = OUT;
        while start < stop {
            if Instant::now() > end {
                if part == 0 {
                    rep.cut_recent = true;
                } else {
                    rep.cut_old = true;
                }
                break;
            }
            let q: [u64; 5] = [start, 0x3207, 0, 0, id];
            if DeviceIoControl(h.0, code, q.as_ptr() as *const _, 40, out.as_mut_ptr() as *mut _, size, &mut n, null_mut()) == 0 {
                let e = GetLastError();
                if e == 38 {
                    break;
                }
                // A damaged spot on disk: get as close as possible, then step over the page.
                if [23, 1117, 483, 1392].contains(&e) {
                    if size > 4096 {
                        size = (size / 16).max(4096);
                        continue;
                    }
                    let page = (start + 4096) & !4095;
                    rep.skipped += page - start;
                    if rep.skipped > 64 << 20 {
                        rep.error = format!("too much of the journal is unreadable (Win32 error {e})");
                        break;
                    }
                    start = page;
                    continue;
                }
                rep.error = format!("read failed (Win32 error {e})");
                break;
            }
            if size < OUT {
                size = (size * 2).min(OUT);
            }
            if n <= 8 {
                break;
            }
            let b = &as_bytes(&out)[..n as usize];
            let mut at = 8usize;
            while at + 60 <= b.len() {
                let len = u32_at(b, at) as usize;
                if len < 60 || at + len > b.len() {
                    break;
                }
                let r = &b[at..at + len];
                at += len;
                if u16_at(r, 4) != 2 || u64_at(r, 24) >= stop {
                    continue;
                }
                rep.records += 1;
                let (frn, parent, when) = (u64_at(r, 8) as i64, u64_at(r, 16) as i64, u64_at(r, 32));
                let (reason, attrs) = (u32_at(r, 40), u32_at(r, 52));
                let (nl, no) = (u16_at(r, 56) as usize, u16_at(r, 58) as usize);
                let name = r.get(no..no + nl).map(utf16_bytes).unwrap_or_default();
                let is_dir = attrs & 0x10 != 0;
                let closed = reason & 0x8000_0000 != 0;
                let recent = when >= since;
                if reason & 0x1000 != 0 {
                    old.insert(frn, name.clone());
                }
                let mut change = None;
                let mut was = String::new();
                let mut strong = false;
                if reason & 0x200 != 0 && closed {
                    // One "$I..." index file goes away for each item that leaves a Recycle Bin.
                    if !is_dir && name.len() >= 8 && name.starts_with("$I") {
                        bins.push((when, parent));
                    }
                    let e = ext_of(&name);
                    let wanted = if is_dir { sigs::test_name(&name).is_some() } else { sigs::exts().contains(&e.as_str()) || e == ".pf" };
                    if sigs::has_strong(&name) {
                        change = Some(Change::Deleted);
                        strong = true;
                    } else if recent && (wanted || invisible(&name)) {
                        change = Some(Change::Deleted);
                    }
                } else if reason & 0x2000 != 0 && closed {
                    if let Some(prev) = old.remove(&frn) {
                        let lost = !is_dir
                            && ((programs.contains(&ext_of(&prev).as_str()) && !programs.contains(&ext_of(&name).as_str())) || invisible(&name));
                        strong = prev != name && (sigs::has_strong(&prev) || sigs::has_strong(&name));
                        if strong || (prev != name && recent && lost) {
                            change = Some(Change::Renamed);
                            was = prev;
                        } else if recent && !is_dir && sigs::exts().contains(&ext_of(&name).as_str()) && UNFINISHED.contains(&ext_of(&prev).as_str()) {
                            change = Some(Change::Downloaded);
                        }
                    }
                }
                // An existing program whose content was overwritten in place (not a new download).
                if change.is_none() && closed && recent && !is_dir && reason & 0x7 != 0 && reason & 0x3300 == 0
                    && programs.contains(&ext_of(&name).as_str()) && replaced.insert(frn)
                {
                    change = Some(Change::Replaced);
                }
                if let Some(change) = change {
                    let it = UsnItem { change, when, name, old: was, parent: String::new(), is_dir, parent_id: parent };
                    if strong {
                        hits.push(it);
                    } else {
                        found.push_back(it);
                        if found.len() > room {
                            found.pop_front();
                            rep.dropped += 1;
                        }
                    }
                }
            }
            if out[0] <= start {
                break;
            }
            start = out[0];
        }
        plain.extend(found);
        if rep.cut_recent || rep.cut_old || !rep.error.is_empty() {
            break;
        }
        }
        rep.items = hits.into_iter().chain(plain).collect();
        rep.items.sort_by(|a, b| b.when.cmp(&a.when));
        // Folders that still exist get their full path back.
        let mut cache: HashMap<i64, String> = HashMap::new();
        let mut look = |id: i64| -> String {
            if cache.len() > 6000 && !cache.contains_key(&id) {
                return String::new();
            }
            cache.entry(id).or_insert_with(|| folder_by_id(h.0, id)).clone()
        };
        for (when, id) in bins {
            let p = look(id);
            if p.to_lowercase().contains("$recycle.bin") {
                rep.purges.push((when, p.trim_end_matches('\\').to_string()));
            }
        }
        for it in &mut rep.items {
            it.parent = look(it.parent_id).trim_end_matches('\\').to_string();
        }
    }
    rep.seconds = began.elapsed().as_secs_f64();
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win;
    #[test]
    fn memory_text() {
        let read = |t: &str| {
            let mut r = PathReport::default();
            run_of_text(&t.encode_utf16().collect::<Vec<_>>(), &mut r);
            r
        };
        assert!(read("dwm.exe (2804) (0x5a6beac000 - 0x5a6beb0000)").edited.contains("dwm.exe (2804) (0x5a6beac000 - 0x5a6beb0000)"));
        for t in ["Error (5) (0x5 - access denied)", "call(1) (0x10)", "notepad.exe (12) properties", "Memory (0x1000 - 0x2000) region"] {
            assert!(read(t).edited.is_empty(), "{t}");
        }
        assert!(read("wmic process call create \"C:\\a\\b.exe\"").wmi.contains("wmic process call create \"C:\\a\\b.exe\""));
        for t in ["wmic process call create <program>", "the process call create method", "will create a file"] {
            assert!(read(t).wmi.is_empty(), "{t}");
        }
        assert!(read("!!picture.png!2026/01/02:03:04:05!1a2b!").dps.iter().any(|d| d.0 == "picture.png"));
    }
    /// Opens a file, deletes it, and finds it among the open files of this program.
    #[test]
    fn deleted_but_open() {
        use std::os::windows::fs::OpenOptionsExt;
        let p = std::env::temp_dir().join("ss-rice-open-test.jar");
        std::fs::write(&p, "x").unwrap();
        let f = std::fs::OpenOptions::new().read(true).share_mode(7).open(&p).unwrap();
        let me = std::process::id();
        assert!(open_files(me).unwrap().iter().any(|x| x.ends_with("ss-rice-open-test.jar")));
        std::fs::remove_file(&p).unwrap();
        let after = open_files(me).unwrap();
        drop(f);
        assert!(after.iter().any(|x| x.contains("$Extend\\$Deleted\\")) && !after.iter().any(|x| x.ends_with("open-test.jar")), "{after:?}");
    }
    #[test]
    #[ignore]
    fn other_drives() {
        // Different drives do not slow each other down.
        std::thread::scope(|s| {
            for d in ["D:", "E:"] {
                s.spawn(move || {
                    for hours in [24, 24] {
                        let r = read_usn_with(d, win::now() - hours * win::HOUR, Duration::from_secs(40), 64 << 20, true);
                        println!("{d} records {} MB {} first {} seconds {:.2} error '{}' skipped KB {} cut {} {}", r.records, r.bytes >> 20, win::fmt(r.first), r.seconds, r.error, r.skipped >> 10, r.cut_recent, r.cut_old);
                    }
                });
            }
        });
    }
    /// Reads the real journal of C: without administrator rights (names stay hidden, everything else is there).
    #[test]
    #[ignore]
    fn journal_order() {
        let since = win::now() - 24 * win::HOUR;
        let whole = read_usn_with("C:", since, Duration::from_secs(50), u64::MAX, true);
        let parts = read_usn_with("C:", since, Duration::from_secs(50), 64 << 20, true);
        for r in [&whole, &parts] {
            println!("records {} MB {} first {} seconds {:.2} error '{}' cut {} {}", r.records, r.bytes >> 20, win::fmt(r.first), r.seconds, r.error, r.cut_recent, r.cut_old);
        }
        assert!(whole.error.is_empty() && parts.error.is_empty() && whole.records > 1000);
        assert!(parts.records.abs_diff(whole.records) < whole.records / 100, "the parts must add up to the whole");
        // No time at all: only the newest part may be started, and that has to be said.
        let none = read_usn_with("C:", since, Duration::ZERO, 64 << 20, true);
        assert!(none.cut_recent && none.records == 0);
        unsafe {
            let h = Handle(CreateFileW(w("C:\\").as_ptr(), 0x8000_0000, 7, null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, null_mut()));
            let mut q = [0u64; 10];
            let mut n = 0;
            assert!(DeviceIoControl(h.0, 0x900F4, null(), 0, q.as_mut_ptr() as *mut _, 80, &mut n, null_mut()) != 0);
            let p = usn_parts(h.0, 0x903AB, q[0], q[1], q[2], since, 64 << 20);
            let t = usn_time(h.0, 0x903AB, q[0], p[0].0).unwrap();
            println!("{} parts, window starts {} for {}", p.len(), win::fmt(t), win::fmt(since));
            assert!(p[0].1 == q[2] && p.last().unwrap().0 <= q[1].max(p.last().unwrap().0) && p.windows(2).all(|x| x[0].0 == x[1].1));
            assert!(p.len() == 1 || t < since);
        }
    }
}

// ---------------------------------------------------------------- event logs
pub struct Event {
    pub when: Ft,
    /// Name and value of every field, in order.
    pub data: Vec<(String, String)>,
}
impl Event {
    pub fn get(&self, name: &str) -> &str {
        self.data.iter().find(|d| d.0 == name).map_or("", |d| d.1.as_str())
    }
    pub fn at(&self, i: usize) -> &str {
        self.data.get(i).map_or("", |d| d.1.as_str())
    }
}
pub fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&#39;", "'").replace("&amp;", "&")
}
fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let i = tag.find(&format!("{name}="))? + name.len() + 1;
    let q = tag[i..].chars().next()?;
    let rest = &tag[i + 1..];
    rest.find(q).map(|z| &rest[..z])
}
fn parse_event(xml: &str) -> Event {
    let when = xml.find("<TimeCreated").and_then(|i| attr(&xml[i..], "SystemTime")).map_or(0, parse_utc);
    let body = xml.find("</System>").map_or("", |i| &xml[i + 9..]);
    let mut data = vec![];
    // Innermost elements only: <Name ...>text</Name>
    let mut rest = body;
    while let Some(a) = rest.find('<') {
        let Some(z) = rest[a..].find('>') else { break };
        let tag = &rest[a + 1..a + z];
        rest = &rest[a + z + 1..];
        if tag.starts_with('/') {
            continue;
        }
        let name = attr(tag, "Name").unwrap_or_else(|| tag.split([' ', '/']).next().unwrap_or("")).to_string();
        if tag.ends_with('/') {
            data.push((name, String::new()));
        } else if let Some(e) = rest.find('<') {
            if rest[e..].starts_with("</") {
                data.push((name, unescape(&rest[..e])));
            }
        }
    }
    Event { when, data }
}
/// Newest events first (or the oldest first). `filter` goes inside *[System[...]].
pub fn events(channel: &str, filter: &str, max: usize, oldest: bool) -> Result<Vec<Event>, String> {
    let query = if filter.is_empty() { "*".to_string() } else { format!("*[System[{filter}]]") };
    let mut out = vec![];
    unsafe {
        let q = EvtQuery(0, w(channel).as_ptr(), w(&query).as_ptr(), 1 | if oldest { 0x100 } else { 0x200 });
        if q == 0 {
            return Err(format!("Win32 error {}", GetLastError()));
        }
        let mut buf = vec![0u16; 1 << 16];
        'all: loop {
            let mut h = [0isize; 64];
            let mut n = 0u32;
            if EvtNext(q, 64, h.as_mut_ptr(), 5000, 0, &mut n) == 0 {
                break;
            }
            for (i, e) in h[..n as usize].iter().enumerate() {
                let (mut used, mut props) = (0u32, 0u32);
                let mut ok = EvtRender(0, *e, 1, (buf.len() * 2) as u32, buf.as_mut_ptr() as *mut _, &mut used, &mut props);
                if ok == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER {
                    buf = vec![0u16; used as usize / 2 + 2];
                    ok = EvtRender(0, *e, 1, (buf.len() * 2) as u32, buf.as_mut_ptr() as *mut _, &mut used, &mut props);
                }
                if ok != 0 {
                    out.push(parse_event(&from_w(&buf[..(used as usize / 2).min(buf.len())])));
                }
                EvtClose(*e);
                if out.len() >= max {
                    for rest in &h[i + 1..n as usize] {
                        EvtClose(*rest);
                    }
                    break 'all;
                }
            }
        }
        EvtClose(q);
    }
    Ok(out)
}
pub fn newer_than(age: u64) -> String {
    format!("TimeCreated[timediff(@SystemTime) <= {}]", age / 10_000)
}

// ---------------------------------------------------------------- small file formats
/// Path stored in the item list of a shortcut: a drive, then one entry per folder with its long name.
fn id_list_path(b: &[u8]) -> String {
    let mut out = String::new();
    let mut at = 0;
    loop {
        let n = u16_at(b, at) as usize;
        let Some(item) = b.get(at..at + n).filter(|_| n > 3) else { break };
        at += n;
        if item[2] & 0x70 == 0x20 && item.get(4) == Some(&b':') {
            out = format!("{}:", item[3] as char);
        } else if item[2] & 0x70 == 0x30 && !out.is_empty() {
            let Some(sig) = item.windows(4).position(|w| w == [0x04, 0x00, 0xEF, 0xBE]).filter(|i| *i >= 4) else { return String::new() };
            let block = sig - 4;
            let name = match u16_at(item, block + 2) {
                9.. => 46,
                8 => 42,
                7 => 38,
                _ => 20,
            };
            out.push('\\');
            out.push_str(&utf16_bytes(item.get(block + name..).unwrap_or(&[])));
        }
    }
    if out.len() > 3 {
        out
    } else {
        String::new()
    }
}
/// Path of an item list, or at least the name of its last entry (lists that start at a known folder hold no drive).
pub fn id_list_name(b: &[u8]) -> String {
    let full = id_list_path(b);
    if !full.is_empty() {
        return full;
    }
    let (mut at, mut last) = (0, String::new());
    loop {
        let n = u16_at(b, at) as usize;
        let Some(item) = b.get(at..at + n).filter(|_| n > 3) else { return last };
        at += n;
        if let Some(sig) = item.windows(4).position(|w| w == [0x04, 0x00, 0xEF, 0xBE]).filter(|i| *i >= 4) {
            let name = match u16_at(item, sig - 2) {
                9.. => 46,
                8 => 42,
                7 => 38,
                _ => 20,
            };
            last = utf16_bytes(item.get(sig - 4 + name..).unwrap_or(&[]));
        }
    }
}
/// Target and arguments of a shortcut.
pub fn read_lnk(path: &std::path::Path) -> Option<String> {
    let b = std::fs::read(path).ok()?;
    if b.len() < 76 || u32_at(&b, 0) != 76 {
        return None;
    }
    let flags = u32_at(&b, 20);
    let mut at = 76;
    let mut target = String::new();
    if flags & 1 != 0 {
        let end = at + 2 + u16_at(&b, at) as usize;
        target = id_list_path(b.get(at + 2..end)?);
        at = end;
    }
    if flags & 2 != 0 {
        let size = u32_at(&b, at) as usize;
        let head = u32_at(&b, at + 4);
        if u32_at(&b, at + 8) & 1 != 0 {
            if head >= 0x24 {
                target = utf16_bytes(b.get(at + u32_at(&b, at + 28) as usize..)?);
            } else {
                let s = b.get(at + u32_at(&b, at + 16) as usize..)?;
                let n = s.iter().position(|c| *c == 0).unwrap_or(0);
                target = s[..n].iter().map(|c| *c as char).collect();
            }
        }
        at += size;
    }
    let mut args = String::new();
    for bit in [4, 8, 16, 32] {
        if flags & bit == 0 {
            continue;
        }
        let n = u16_at(&b, at) as usize;
        let bytes = if flags & 128 != 0 { n * 2 } else { n };
        let s = b.get(at + 2..at + 2 + bytes)?;
        if bit == 32 {
            args = if flags & 128 != 0 { utf16_bytes(s) } else { s.iter().map(|c| *c as char).collect() };
        }
        at += 2 + bytes;
    }
    if target.is_empty() {
        None
    } else {
        Some(format!("\"{target}\" {args}").trim().to_string())
    }
}
/// Build time and known protectors, from the header of a program file.
pub fn pe_file(b: &[u8]) -> (Ft, String) {
    let pe = u32_at(b, 0x3C) as usize;
    if b.len() < 512 || &b[..2] != b"MZ" || b.get(pe..pe + 4) != Some(b"PE\0\0") {
        return (0, String::new());
    }
    let built = from_unix(u32_at(b, pe + 8) as u64);
    // Reproducible builds store a hash here, which decodes to a date far off.
    let built = if local(built).wYear >= 2005 && built <= now() + DAY { built } else { 0 };
    let table = pe + 24 + u16_at(b, pe + 20) as usize;
    let mut packer: Vec<&str> = vec![];
    for i in 0..(u16_at(b, pe + 6) as usize).min(96) {
        let Some(s) = b.get(table + i * 40..table + i * 40 + 8) else { break };
        let s = s.to_ascii_lowercase();
        for (k, name) in [(".vmp", "VMProtect"), (".themida", "Themida"), (".winlice", "WinLicense"), (".enigma", "Enigma"), ("upx", "UPX"),
            (".mpress", "MPRESS"), (".aspack", "ASPack"), (".petite", "Petite")]
        {
            if s.starts_with(k.as_bytes()) && !packer.contains(&name) {
                packer.push(name);
            }
        }
    }
    (built, packer.join(" "))
}
