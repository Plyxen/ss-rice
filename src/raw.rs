// Readers for records that Windows keeps locked while it runs: the file is read straight from the disk, never opened for
// writing. Below that: registry files (Amcache), the ESE database (SRUM), and names left behind in folders.
use crate::win::*;
use std::collections::HashMap;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceW, GetFileInformationByHandle, GetFileSizeEx, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS};
use windows_sys::Win32::System::IO::DeviceIoControl;

fn text(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
}

// ---------------------------------------------------------------- locked files
/// Opens a file only to ask where it lies. That works no matter who has it open.
fn ask(path: &str) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().access_mode(0x80).share_mode(7).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path)
}
/// Content of a file that another program has locked. Needs administrator rights.
pub fn locked_file(path: &str, most: u64) -> Result<Vec<u8>, String> {
    let f = ask(path).map_err(|e| format!("not found or not accessible ({e})"))?;
    let mut size = 0i64;
    if unsafe { GetFileSizeEx(f.as_raw_handle() as _, &mut size) } == 0 {
        return Err("its size could not be read".into());
    }
    let size = size as u64;
    if size > most {
        return Err(format!("it is larger than expected ({} MB)", size >> 20));
    }
    let root = format!("{}\\", path.get(..2).unwrap_or(""));
    let (mut spc, mut bps, mut x, mut y) = (0u32, 0u32, 0u32, 0u32);
    if unsafe { GetDiskFreeSpaceW(w(&root).as_ptr(), &mut spc, &mut bps, &mut x, &mut y) } == 0 || spc == 0 || bps == 0 {
        return Err("the drive could not be asked for its cluster size".into());
    }
    let cluster = spc as u64 * bps as u64;
    // Where the pieces of the file lie on the drive.
    let (mut runs, mut vcn) = (vec![], 0i64);
    loop {
        let mut out = [0u64; 1024];
        let mut n = 0u32;
        let ok = unsafe { DeviceIoControl(f.as_raw_handle() as _, 0x90073, &vcn as *const _ as *const _, 8, out.as_mut_ptr() as *mut _, 8192, &mut n, std::ptr::null_mut()) };
        let e = unsafe { GetLastError() };
        if ok == 0 && e == 38 {
            break;
        }
        if ok == 0 && e != 234 {
            return Err(format!("its place on the drive could not be read (Win32 error {e})"));
        }
        let count = ((out[0] & 0xFFFF_FFFF) as usize).min(511);
        let mut at = out[1] as i64;
        for i in 0..count {
            let (next, lcn) = (out[2 + i * 2] as i64, out[3 + i * 2] as i64);
            runs.push((at, next, lcn));
            at = next;
        }
        if ok != 0 || count == 0 || at <= vcn {
            break;
        }
        vcn = at;
    }
    let drive = std::fs::File::open(format!("\\\\.\\{}", &path[..2])).map_err(|e| format!("the drive could not be opened ({e})"))?;
    let mut data = vec![0u8; (size.div_ceil(cluster) * cluster) as usize];
    for (from, to, lcn) in runs {
        if lcn < 0 {
            continue;
        }
        let (a, z) = ((from as u64 * cluster).min(data.len() as u64), (to as u64 * cluster).min(data.len() as u64));
        let mut done = 0;
        while a + done < z {
            let n = (z - a - done).min(4 << 20);
            let part = &mut data[(a + done) as usize..(a + done + n) as usize];
            let got = drive.seek_read(part, lcn as u64 * cluster + done).map_err(|e| format!("reading the drive failed ({e})"))?;
            if got == 0 {
                return Err("reading the drive ended early".into());
            }
            done += got as u64;
        }
    }
    data.truncate(size as usize);
    Ok(data)
}

// ---------------------------------------------------------------- registry files
pub struct Hive {
    b: Vec<u8>,
}
#[derive(Clone, Copy)]
pub struct Node<'a> {
    h: &'a Hive,
    b: &'a [u8],
}
impl Hive {
    /// `logs` hold changes Windows has not yet written into the file itself.
    pub fn new(mut b: Vec<u8>, logs: &[Vec<u8>]) -> Option<Hive> {
        if !b.starts_with(b"regf") || b.len() < 0x2000 {
            return None;
        }
        let mut steps: Vec<(u32, &[u8])> = vec![];
        for log in logs.iter().filter(|l| l.starts_with(b"regf")) {
            let (mut at, mut last) = (512, None);
            while log.get(at..at + 4) == Some(b"HvLE") {
                let (len, seq) = (u32_at(log, at + 4) as usize, u32_at(log, at + 12));
                if len < 40 || last.is_some_and(|l: u32| seq != l.wrapping_add(1)) {
                    break;
                }
                let Some(e) = log.get(at..at + len) else { break };
                steps.push((seq, e));
                last = Some(seq);
                at += len;
            }
        }
        steps.sort_by_key(|s| s.0);
        let from = u32_at(&b, 8);
        for (_, e) in steps.into_iter().filter(|s| s.0 >= from) {
            let whole = 0x1000 + u32_at(e, 16) as usize;
            if whole > b.len() && whole < 512 << 20 {
                b.resize(whole, 0);
            }
            let count = u32_at(e, 20) as usize;
            let mut data = 40 + count.min(1 << 20) * 8;
            for i in 0..count {
                let (to, n) = (0x1000 + u32_at(e, 40 + i * 8) as usize, u32_at(e, 44 + i * 8) as usize);
                let (Some(src), Some(dst)) = (e.get(data..data + n), b.get_mut(to..to + n)) else { break };
                dst.copy_from_slice(src);
                data += n;
            }
        }
        Some(Hive { b })
    }
    fn cell(&self, off: u32) -> Option<&[u8]> {
        let at = 0x1000usize.checked_add(off as usize)?;
        let size = i32::from_le_bytes(self.b.get(at..at + 4)?.try_into().ok()?);
        // Used cells have a negative size.
        let n = (size.checked_neg()?) as usize;
        if size >= 0 || n < 8 {
            return None;
        }
        self.b.get(at + 4..at + n)
    }
    fn node(&self, off: u32) -> Option<Node<'_>> {
        self.cell(off).filter(|b| b.starts_with(b"nk") && b.len() >= 76).map(|b| Node { h: self, b })
    }
    pub fn find(&self, path: &str) -> Option<Node<'_>> {
        let mut n = self.node(u32_at(&self.b, 36))?;
        for part in path.split('\\').filter(|p| !p.is_empty()) {
            n = n.subkeys().into_iter().find(|k| k.name().eq_ignore_ascii_case(part))?;
        }
        Some(n)
    }
    fn members(&self, off: u32, depth: u32, out: &mut Vec<u32>) {
        let Some(b) = self.cell(off).filter(|b| b.len() >= 4 && depth < 4) else { return };
        let (count, step) = (u16_at(b, 2) as usize, if b.starts_with(b"lf") || b.starts_with(b"lh") { 8 } else { 4 });
        for i in 0..count {
            if 8 + i * step > b.len() || out.len() > 500_000 {
                break;
            }
            let o = u32_at(b, 4 + i * step);
            if b.starts_with(b"ri") {
                self.members(o, depth + 1, out);
            } else if [b"lf", b"lh", b"li"].iter().any(|s| b.starts_with(*s)) {
                out.push(o);
            }
        }
    }
}
fn short_or_wide(b: &[u8], short: bool) -> String {
    if short { b.iter().map(|c| *c as char).collect() } else { text(b) }
}
impl<'a> Node<'a> {
    pub fn name(&self) -> String {
        let n = u16_at(self.b, 72) as usize;
        self.b.get(76..76 + n).map_or(String::new(), |b| short_or_wide(b, u16_at(self.b, 2) & 0x20 != 0))
    }
    pub fn when(&self) -> Ft {
        sane(u64_at(self.b, 4))
    }
    pub fn subkeys(&self) -> Vec<Node<'a>> {
        let mut at = vec![];
        if u32_at(self.b, 20) > 0 {
            self.h.members(u32_at(self.b, 28), 0, &mut at);
        }
        at.into_iter().filter_map(|o| self.h.node(o)).collect()
    }
    pub fn values(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        let count = u32_at(self.b, 36) as usize;
        let Some(list) = self.h.cell(u32_at(self.b, 40)).filter(|_| count > 0) else { return out };
        for o in list.chunks_exact(4).take(count) {
            let Some(v) = self.h.cell(u32_at(o, 0)).filter(|v| v.starts_with(b"vk") && v.len() >= 20) else { continue };
            let n = u16_at(v, 2) as usize;
            let Some(name) = v.get(20..20 + n).map(|b| short_or_wide(b, u16_at(v, 16) & 1 != 0)) else { continue };
            let (size, kind) = (u32_at(v, 4), u32_at(v, 12));
            // Up to four bytes are kept in place of the address.
            let data = if size & 0x8000_0000 != 0 { v.get(8..8 + (size & 7).min(4) as usize) } else { self.h.cell(u32_at(v, 8)).and_then(|d| d.get(..size as usize)) };
            if let Some(d) = data {
                let mut full = d.to_vec();
                full.resize(d.len().max(8), 0);
                out.insert(name.to_lowercase(), reg_text(kind, if kind == 4 || kind == 11 { &full } else { d }));
            }
        }
        out
    }
}

// ---------------------------------------------------------------- ESE database
pub struct Ese {
    b: Vec<u8>,
    page: usize,
    tables: HashMap<String, (u32, Vec<Col>)>,
}
struct Col {
    name: String,
    id: u32,
    size: usize,
}
/// Text packed into seven bits per letter. Anything else that is packed stays empty.
fn unpack(b: &[u8]) -> Vec<u8> {
    let Some((head, body)) = b.split_first() else { return vec![] };
    let wide = match head >> 3 {
        1 => false,
        2 => true,
        _ => return vec![],
    };
    let bits = (body.len() * 8).saturating_sub(7 - (*head & 7) as usize);
    let mut out = vec![];
    for i in 0..bits / 7 {
        let at = i * 7;
        let two = body[at / 8] as u16 | (body.get(at / 8 + 1).copied().unwrap_or(0) as u16) << 8;
        out.push((two >> (at % 8)) as u8 & 0x7F);
        if wide {
            out.push(0);
        }
    }
    out
}
impl Ese {
    pub fn new(b: Vec<u8>) -> Option<Ese> {
        if u32_at(&b, 4) != 0x89AB_CDEF {
            return None;
        }
        let page = u32_at(&b, 236) as usize;
        // The larger page kinds are laid out differently; SRUM uses 4 KB.
        if ![4096, 8192].contains(&page) {
            return None;
        }
        let mut db = Ese { b, page, tables: HashMap::new() };
        let (mut tables, mut cols): (HashMap<u32, String>, HashMap<u32, Vec<Col>>) = Default::default();
        // Table number 2 is the catalog, which lists every table and column.
        db.rows(2, |r| {
            let vars = r.get(1).map_or(0, |v| if *v > 127 { *v as usize - 127 } else { 0 });
            let at = u16_at(r, 2) as usize;
            let (owner, kind, id) = (u32_at(r, 4), u16_at(r, 8), u32_at(r, 10));
            let name = r.get(at + vars * 2..at + vars * 2 + (u16_at(r, at) & 0x7FFF) as usize).map(|n| String::from_utf8_lossy(n).into_owned()).unwrap_or_default();
            match kind {
                1 => {
                    tables.insert(owner, name);
                }
                2 => cols.entry(owner).or_default().push(Col { name, id, size: u32_at(r, 18) as usize }),
                _ => {}
            }
        });
        for (id, name) in tables {
            let mut c = cols.remove(&id).unwrap_or_default();
            c.sort_by_key(|c| c.id);
            // A page that was split can still hold its old second half.
            c.dedup_by_key(|c| c.id);
            db.tables.insert(name, (id, c));
        }
        Some(db)
    }
    /// Every row of a table, by its number. All pages are looked at instead of following the tree, so damage costs one page only.
    fn rows(&self, table: u32, mut each: impl FnMut(&[u8])) {
        for p in self.b.chunks_exact(self.page).skip(2) {
            let flags = u32_at(p, 36);
            // A leaf, and neither free space, an index nor a store for long values.
            if u32_at(p, 24) != table || flags & 2 == 0 || flags & (0x8 | 0x20 | 0x40 | 0x80) != 0 {
                continue;
            }
            // The upper four bits of the count are flags.
            for t in 1..((u16_at(p, 34) & 0xFFF) as usize).min(self.page / 4 - 10) {
                let tag = self.page - 4 * (t + 1);
                let (len, place) = ((u16_at(p, tag) & 0x1FFF) as usize, u16_at(p, tag + 2));
                let start = 40 + (place & 0x1FFF) as usize;
                if place >> 13 & 2 != 0 {
                    continue;
                }
                let Some(mut e) = p.get(start..start + len) else { continue };
                if place >> 13 & 4 != 0 {
                    e = e.get(2..).unwrap_or(&[]);
                }
                let key = (u16_at(e, 0) & 0x1FFF) as usize;
                if let Some(r) = e.get(2 + key..).filter(|r| r.len() > 4) {
                    each(r);
                }
            }
        }
    }
    /// Calls `each` with the bytes of the wanted columns; a missing one is empty.
    pub fn table(&self, name: &str, want: &[&str], mut each: impl FnMut(&[Vec<u8>])) -> bool {
        let Some((id, cols)) = self.tables.get(name) else { return false };
        let place: Vec<Option<usize>> = want.iter().map(|w| cols.iter().position(|c| c.name.eq_ignore_ascii_case(w))).collect();
        if place.iter().any(|p| p.is_none()) {
            return false;
        }
        self.rows(*id, |r| {
            let (last_fixed, last_var, vars_at) = (r[0] as u32, r[1] as usize, u16_at(r, 2) as usize);
            let out: Vec<Vec<u8>> = place.iter().map(|p| {
                let c = &cols[p.unwrap()];
                if c.id <= 127 {
                    let at = 4 + cols.iter().filter(|x| x.id < c.id).map(|x| x.size).sum::<usize>();
                    return r.get(at..at + c.size).filter(|_| c.id <= last_fixed && at + c.size <= vars_at).unwrap_or(&[]).to_vec();
                }
                let vars = last_var.saturating_sub(127);
                let ends = |i: usize| (u16_at(r, vars_at + i * 2) & 0x7FFF) as usize;
                let data = vars_at + vars * 2;
                if c.id <= 255 {
                    let i = c.id as usize - 128;
                    return if i < vars { r.get(data + if i > 0 { ends(i - 1) } else { 0 }..data + ends(i)).unwrap_or(&[]).to_vec() } else { vec![] };
                }
                // The rest carries its number: a list of (number, place), then the data.
                let list = data + if vars > 0 { ends(vars - 1) } else { 0 };
                let Some(tagged) = r.get(list..).filter(|t| t.len() >= 4) else { return vec![] };
                let count = (u16_at(tagged, 2) & 0x3FFF) as usize / 4;
                let at = |i: usize| if i < count { (u16_at(tagged, i * 4 + 2) & 0x3FFF) as usize } else { tagged.len() };
                let Some(i) = (0..count).find(|i| u16_at(tagged, i * 4) as u32 == c.id) else { return vec![] };
                let Some(v) = tagged.get(at(i)..at(i + 1)) else { return vec![] };
                if u16_at(tagged, i * 4 + 2) & 0x4000 == 0 {
                    return v.to_vec();
                }
                match v.split_first() {
                    // 4: kept elsewhere, 8: several values, 2: packed.
                    Some((f, _)) if f & 0xC != 0 => vec![],
                    Some((f, v)) if f & 2 != 0 => unpack(v),
                    Some((_, v)) => v.to_vec(),
                    None => vec![],
                }
            }).collect();
            each(&out);
        });
        true
    }
}
/// Days since 30 December 1899, as this database keeps times.
pub fn from_days(b: &[u8]) -> Ft {
    let Some(d) = b.get(..8).map(|b| f64::from_le_bytes(b.try_into().unwrap())).filter(|d| (30000.0..80000.0).contains(d)) else { return 0 };
    from_unix(((d - 25569.0) * 86400.0) as u64)
}
pub fn wide_text(b: &[u8]) -> String {
    text(b)
}

// ---------------------------------------------------------------- names left in folders
pub struct Left {
    pub name: String,
    pub made: Ft,
    pub changed: Ft,
    pub size: u64,
}
/// Names that a folder's own list still holds in its unused space. A name there was in this folder once.
pub fn leftovers(dir: &str) -> Result<Vec<Left>, String> {
    let f = ask(dir).map_err(|e| e.to_string())?;
    let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut i) } == 0 {
        return Err("the folder's number could not be read".into());
    }
    let own = (i.nFileIndexHigh as u64) << 32 | i.nFileIndexLow as u64;
    let stream = format!("{dir}:$I30:$INDEX_ALLOCATION");
    if ask(&stream).is_err() {
        // A small folder keeps its list elsewhere, without unused space worth reading.
        return Ok(vec![]);
    }
    let mut b = locked_file(&stream, 64 << 20)?;
    Ok(carve(&mut b, own))
}
fn carve(b: &mut [u8], own: u64) -> Vec<Left> {
    let mut out: Vec<Left> = vec![];
    for p in b.chunks_mut(4096) {
        if !p.starts_with(b"INDX") || p.len() < 4096 {
            continue;
        }
        // The last two bytes of every sector are swapped with a check value.
        let (at, count) = (u16_at(p, 4) as usize, u16_at(p, 6) as usize);
        for s in 1..count.min(9) {
            if let Some(two) = p.get(at + s * 2..at + s * 2 + 2).map(|x| [x[0], x[1]]) {
                p[s * 512 - 2..s * 512].copy_from_slice(&two);
            }
        }
        for i in (0x18..4096 - 0x44).step_by(8) {
            if u64_at(p, i) != own {
                continue;
            }
            let (n, space) = (p[i + 0x40] as usize, p[i + 0x41]);
            // 2: the short 8.3 name of a file that has a long one too.
            if n == 0 || space > 3 || space == 2 {
                continue;
            }
            let Some(raw) = p.get(i + 0x42..i + 0x42 + n * 2) else { continue };
            if raw.chunks_exact(2).any(|c| c[1] == 0 && (c[0] < 0x20 || b"\"*/:<>?\\|".contains(&c[0]))) {
                continue;
            }
            let (made, changed) = (sane(u64_at(p, i + 8)), sane(u64_at(p, i + 16)));
            if made == 0 || changed == 0 {
                continue;
            }
            let name = text(raw);
            match out.iter_mut().find(|l| l.name == name) {
                Some(l) if l.changed >= changed => {}
                Some(l) => *l = Left { name, made, changed, size: u64_at(p, i + 0x30) },
                None => out.push(Left { name, made, changed, size: u64_at(p, i + 0x30) }),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::*;

    /// Windows writes a registry file of its own; the reader has to find the same in it.
    #[test]
    fn registry_file() {
        let dir = std::env::temp_dir().join("ss-rice-hive-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("t.hve");
        unsafe {
            let mut h = std::ptr::null_mut();
            assert_eq!(RegLoadAppKeyW(w(file.to_str().unwrap()).as_ptr(), &mut h, KEY_ALL_ACCESS, 0, 0), 0);
            for i in 0..700 {
                let mut k = std::ptr::null_mut();
                assert_eq!(RegCreateKeyExW(h, w(&format!("Root\\Files\\entry{i}")).as_ptr(), 0, std::ptr::null(), 0, KEY_ALL_ACCESS, std::ptr::null(), &mut k, std::ptr::null_mut()), 0);
                let v = w(&format!("c:\\users\\é\\cheat {i}.exe"));
                RegSetValueExW(k, w("LowerCaseLongPath").as_ptr(), 0, REG_SZ, v.as_ptr() as *const u8, v.len() as u32 * 2);
                RegSetValueExW(k, w("Size").as_ptr(), 0, REG_DWORD, (i as u32).to_le_bytes().as_ptr(), 4);
                RegCloseKey(k);
            }
            RegCloseKey(h);
        }
        let read = |p: &str| std::fs::read(dir.join(p)).unwrap_or_default();
        let h = Hive::new(read("t.hve"), &[read("t.hve.LOG1"), read("t.hve.LOG2")]).expect("a registry file");
        let files = h.find("root\\files").expect("the key").subkeys();
        assert_eq!(files.len(), 700);
        let e = files.iter().find(|k| k.name() == "entry699").unwrap();
        let v = e.values();
        assert_eq!((v["lowercaselongpath"].as_str(), v["size"].as_str()), ("c:\\users\\é\\cheat 699.exe", "699"));
        assert!(now() - e.when() < HOUR);
        // Damaged files must not stop the scan.
        let good = read("t.hve");
        for step in [7usize, 131, 1009] {
            let mut bad = good.clone();
            for i in (0x1000..bad.len()).step_by(step) {
                bad[i] ^= 0xA5;
            }
            if let Some(h) = Hive::new(bad, &[good.clone()]) {
                h.find("Root\\Files").map(|k| k.subkeys().iter().map(|s| s.values().len()).sum::<usize>());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn packed_text() {
        // "abc" in seven bits: 61 62 63 -> 61 F1 18, five bits of the last byte used.
        assert_eq!(unpack(&[1 << 3 | 4, 0x61, 0xF1, 0x18]), b"abc");
        assert_eq!(unpack(&[2 << 3 | 4, 0x61, 0xF1, 0x18]), b"a\0b\0c\0");
        assert!(unpack(&[0x18, 1, 2]).is_empty() && unpack(&[]).is_empty());
        assert_eq!(from_days(&25570.5f64.to_le_bytes()), 0);
        assert_eq!(from_days(&46000.5f64.to_le_bytes()), from_unix((46000 - 25569) * 86400 + 43200));
        assert!(Ese::new(vec![0; 9000]).is_none());
    }
    #[test]
    fn folder_names() {
        let mut p = vec![0u8; 4096];
        p[..4].copy_from_slice(b"INDX");
        let own = 0x0005_0000_0001_2345u64;
        let mut put = |at: usize, own: u64, name: &str, space: u8| {
            p[at..at + 8].copy_from_slice(&own.to_le_bytes());
            for t in 1..5 {
                p[at + t * 8..at + t * 8 + 8].copy_from_slice(&(now() - HOUR).to_le_bytes());
            }
            let n: Vec<u8> = name.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
            (p[at + 0x40], p[at + 0x41]) = (name.len() as u8, space);
            p[at + 0x42..at + 0x42 + n.len()].copy_from_slice(&n);
        };
        put(0x400, own, "loader.exe", 1);
        put(0x600, own, "LOADER~1.EXE", 2);
        put(0x800, own + 1, "elsewhere.exe", 1);
        put(0xA00, own, "a|b", 1);
        assert_eq!(carve(&mut p, own).iter().map(|l| l.name.as_str()).collect::<Vec<_>>(), ["loader.exe"]);
    }
}
