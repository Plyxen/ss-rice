// Small readers for mod files and launcher settings: zip archives, deflate, gzip and JSON. Everything stays in memory.
use std::fs::File;
use std::os::windows::fs::FileExt;
use std::path::Path;

fn le(b: &[u8], at: usize, n: usize) -> usize {
    b.get(at..at + n).map_or(0, |x| x.iter().rev().fold(0, |a, v| a << 8 | *v as usize))
}

// ---------------------------------------------------------------- deflate
struct Bits<'a> {
    b: &'a [u8],
    at: usize,
    hold: u32,
    n: u32,
}
impl Bits<'_> {
    fn take(&mut self, n: u32) -> Option<u32> {
        while self.n < n {
            self.hold |= (*self.b.get(self.at)? as u32) << self.n;
            self.at += 1;
            self.n += 8;
        }
        let v = self.hold & ((1u32 << n) - 1);
        self.hold >>= n;
        self.n -= n;
        Some(v)
    }
}
struct Tree {
    count: [u16; 16],
    symbol: Vec<u16>,
}
impl Tree {
    fn new(lens: &[u8]) -> Tree {
        let mut count = [0u16; 16];
        for l in lens {
            count[*l as usize] += 1;
        }
        count[0] = 0;
        let mut at = [0u16; 16];
        for i in 1..16 {
            at[i] = at[i - 1] + count[i - 1];
        }
        let mut symbol = vec![0u16; lens.len()];
        for (s, l) in lens.iter().enumerate().filter(|x| *x.1 > 0) {
            symbol[at[*l as usize] as usize] = s as u16;
            at[*l as usize] += 1;
        }
        Tree { count, symbol }
    }
    fn read(&self, b: &mut Bits) -> Option<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= b.take(1)? as i32;
            let n = self.count[len] as i32;
            if code - n < first {
                return self.symbol.get((index + code - first) as usize).copied();
            }
            index += n;
            first = (first + n) << 1;
            code <<= 1;
        }
        None
    }
}
/// Unpacks deflate data. Stops at `most` bytes, so a crafted file cannot fill the memory.
pub fn inflate(data: &[u8], most: usize) -> Vec<u8> {
    let mut out = vec![];
    let _ = unpack(data, most, &mut out);
    out
}
fn unpack(data: &[u8], most: usize, out: &mut Vec<u8>) -> Option<()> {
    const BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const MORE: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DIST: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let mut b = Bits { b: data, at: 0, hold: 0, n: 0 };
    loop {
        let last = b.take(1)?;
        let (lit, dist) = match b.take(2)? {
            0 => {
                b.hold = 0;
                b.n = 0;
                let n = le(data, b.at, 2);
                out.extend_from_slice(data.get(b.at + 4..b.at + 4 + n)?);
                b.at += 4 + n;
                if last == 1 || out.len() >= most {
                    return Some(());
                }
                continue;
            }
            1 => {
                let mut l = [8u8; 288];
                l[144..256].fill(9);
                l[256..280].fill(7);
                (Tree::new(&l), Tree::new(&[5; 30]))
            }
            2 => {
                let (nl, nd, nc) = (b.take(5)? as usize + 257, b.take(5)? as usize + 1, b.take(4)? as usize + 4);
                let mut l = [0u8; 19];
                for i in ORDER.iter().take(nc) {
                    l[*i] = b.take(3)? as u8;
                }
                let codes = Tree::new(&l);
                let mut l = vec![];
                while l.len() < nl + nd {
                    let (v, n) = match codes.read(&mut b)? {
                        16 => (*l.last()?, 3 + b.take(2)?),
                        17 => (0, 3 + b.take(3)?),
                        18 => (0, 11 + b.take(7)?),
                        s => (s as u8, 1),
                    };
                    l.extend(std::iter::repeat_n(v, n as usize));
                }
                (Tree::new(&l[..nl]), Tree::new(&l[nl..nl + nd]))
            }
            _ => return None,
        };
        loop {
            let s = lit.read(&mut b)? as usize;
            match s {
                0..=255 => out.push(s as u8),
                256 => break,
                _ => {
                    let n = *BASE.get(s - 257)? as usize + b.take(MORE[s - 257] as u32)? as usize;
                    let d = dist.read(&mut b)? as usize;
                    let back = *DIST.get(d)? as usize + b.take(if d < 4 { 0 } else { d as u32 / 2 - 1 })? as usize;
                    let from = out.len().checked_sub(back)?;
                    for i in from..from + n {
                        out.push(out[i]);
                    }
                }
            }
            if out.len() >= most {
                return Some(());
            }
        }
        if last == 1 {
            return Some(());
        }
    }
}
/// Contents of a .gz file.
pub fn gunzip(b: &[u8], most: usize) -> Vec<u8> {
    if b.len() < 18 || b[..3] != [0x1F, 0x8B, 8] {
        return vec![];
    }
    let mut at = 10;
    if b[3] & 4 != 0 {
        at += 2 + le(b, at, 2);
    }
    for bit in [8, 16] {
        if b[3] & bit != 0 {
            at += b.get(at..).and_then(|x| x.iter().position(|c| *c == 0)).unwrap_or(0) + 1;
        }
    }
    inflate(b.get(at + if b[3] & 2 != 0 { 2 } else { 0 }..).unwrap_or(&[]), most)
}

// ---------------------------------------------------------------- zip
enum Src {
    File(File, u64),
    Mem(Vec<u8>),
}
impl Src {
    fn read(&self, at: u64, n: usize) -> Option<Vec<u8>> {
        match self {
            Src::File(f, size) => {
                let mut b = vec![0u8; n.min(size.checked_sub(at)? as usize)];
                let mut got = 0;
                while got < b.len() {
                    match f.seek_read(&mut b[got..], at + got as u64).ok()? {
                        0 => break,
                        k => got += k,
                    }
                }
                b.truncate(got);
                Some(b)
            }
            Src::Mem(b) => Some(b.get(at as usize..(at as usize).saturating_add(n).min(b.len()))?.to_vec()),
        }
    }
    fn size(&self) -> u64 {
        match self {
            Src::File(_, n) => *n,
            Src::Mem(b) => b.len() as u64,
        }
    }
}
pub struct Item {
    pub name: String,
    pub size: usize,
    pub crc: u32,
    packed: usize,
    method: usize,
    at: u64,
}
pub struct Zip {
    src: Src,
    pub items: Vec<Item>,
}
impl Zip {
    pub fn open(p: &Path) -> Option<Zip> {
        let f = File::open(p).ok()?;
        let n = f.metadata().ok()?.len();
        Zip::new(Src::File(f, n))
    }
    pub fn from_bytes(b: Vec<u8>) -> Option<Zip> {
        Zip::new(Src::Mem(b))
    }
    fn new(src: Src) -> Option<Zip> {
        let size = src.size();
        let tail = src.read(size.saturating_sub(66000), 66000)?;
        let e = (0..tail.len().saturating_sub(21)).rev().find(|i| tail[*i..].starts_with(b"PK\x05\x06"))?;
        let (len, at) = (le(&tail, e + 12, 4), le(&tail, e + 16, 4) as u64);
        if len > 64 << 20 {
            return None;
        }
        let d = src.read(at, len)?;
        let (mut i, mut items) = (0, vec![]);
        while d.get(i..i + 4) == Some(b"PK\x01\x02") {
            let (nl, xl, cl) = (le(&d, i + 28, 2), le(&d, i + 30, 2), le(&d, i + 32, 2));
            let Some(name) = d.get(i + 46..i + 46 + nl) else { break };
            items.push(Item { name: String::from_utf8_lossy(name).into_owned(), size: le(&d, i + 24, 4), crc: le(&d, i + 16, 4) as u32, packed: le(&d, i + 20, 4), method: le(&d, i + 10, 2), at: le(&d, i + 42, 4) as u64 });
            i += 46 + nl + xl + cl;
        }
        Some(Zip { src, items })
    }
    pub fn read(&self, it: &Item, most: usize) -> Option<Vec<u8>> {
        if it.packed > 64 << 20 {
            return None;
        }
        let h = self.src.read(it.at, 30)?;
        let b = self.src.read(it.at + 30 + (le(&h, 26, 2) + le(&h, 28, 2)) as u64, it.packed)?;
        Some(if it.method == 0 { b } else { inflate(&b, most) })
    }
    pub fn text(&self, name: &str) -> Option<String> {
        let it = self.items.iter().find(|i| i.name == name)?;
        Some(String::from_utf8_lossy(&self.read(it, 1 << 20)?).into_owned())
    }
}

// ---------------------------------------------------------------- JSON
#[derive(Debug, PartialEq)]
pub enum Json {
    Null,
    Num(f64),
    Str(String),
    List(Vec<Json>),
    Map(Vec<(String, Json)>),
}
impl Json {
    pub fn parse(s: &str) -> Option<Json> {
        value(s.trim_start_matches('\u{FEFF}').as_bytes(), &mut 0, 0)
    }
    pub fn get(&self, key: &str) -> &Json {
        if let Json::Map(m) = self {
            if let Some(x) = m.iter().find(|x| x.0 == key) {
                return &x.1;
            }
        }
        &Json::Null
    }
    pub fn text(&self) -> &str {
        if let Json::Str(s) = self { s } else { "" }
    }
    pub fn items(&self) -> Vec<&Json> {
        match self {
            Json::List(v) => v.iter().collect(),
            Json::Map(m) => m.iter().map(|x| &x.1).collect(),
            _ => vec![],
        }
    }
}
fn space(b: &[u8], at: &mut usize) {
    while b.get(*at).is_some_and(|c| c.is_ascii_whitespace()) {
        *at += 1;
    }
}
fn value(b: &[u8], at: &mut usize, depth: u32) -> Option<Json> {
    if depth > 60 {
        return None;
    }
    space(b, at);
    match *b.get(*at)? {
        b'"' => string(b, at).map(Json::Str),
        c @ (b'{' | b'[') => {
            *at += 1;
            let (mut map, mut list) = (vec![], vec![]);
            loop {
                space(b, at);
                match *b.get(*at)? {
                    b'}' | b']' => {
                        *at += 1;
                        return Some(if c == b'{' { Json::Map(map) } else { Json::List(list) });
                    }
                    b',' => *at += 1,
                    _ if c == b'{' => {
                        let k = string(b, at)?;
                        space(b, at);
                        if b.get(*at) != Some(&b':') {
                            return None;
                        }
                        *at += 1;
                        map.push((k, value(b, at, depth + 1)?));
                    }
                    _ => list.push(value(b, at, depth + 1)?),
                }
            }
        }
        _ => {
            let from = *at;
            while b.get(*at).is_some_and(|c| c.is_ascii_alphanumeric() || b"+-.".contains(c)) {
                *at += 1;
            }
            let t = std::str::from_utf8(b.get(from..*at).filter(|x| !x.is_empty())?).ok()?;
            Some(t.parse().map_or(Json::Null, Json::Num))
        }
    }
}
fn string(b: &[u8], at: &mut usize) -> Option<String> {
    if b.get(*at) != Some(&b'"') {
        return None;
    }
    *at += 1;
    let mut out = vec![];
    loop {
        let c = *b.get(*at)?;
        *at += 1;
        match c {
            b'"' => return Some(String::from_utf8_lossy(&out).into_owned()),
            b'\\' => {
                let e = *b.get(*at)?;
                *at += 1;
                match e {
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'b' | b'f' => {}
                    b'u' => {
                        let n = u32::from_str_radix(std::str::from_utf8(b.get(*at..*at + 4)?).ok()?, 16).ok()?;
                        *at += 4;
                        out.extend(char::from_u32(n).unwrap_or('?').to_string().bytes());
                    }
                    _ => out.push(e),
                }
            }
            _ => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn json() {
        let j = Json::parse(r#"{"a":[1,{"b":"x\"\u00e9\n"}],"t":true,"n":-2.5e3, "s":"C:\\d"}"#).unwrap();
        assert_eq!(j.get("a").items()[1].get("b").text(), "x\"\u{e9}\n");
        assert_eq!((j.get("n"), j.get("s").text()), (&Json::Num(-2500.0), "C:\\d"));
        for bad in ["{", "\"a", "[1,", "{\"a\" 1}", "", "{\"a\":\"\\u12\"}"] {
            assert!(Json::parse(bad).is_none(), "{bad}");
        }
        assert!(Json::parse(&"[".repeat(5000)).is_none());
    }
    /// Made with Python: stored, fixed and dynamic deflate, checked against the sizes and sums in the archive.
    #[test]
    fn sample() {
        let b = include_bytes!("../res/test/sample.zip").to_vec();
        let z = Zip::from_bytes(b.clone()).unwrap();
        assert_eq!(z.items.len(), 4);
        for it in &z.items {
            let d = z.read(it, 1 << 24).unwrap();
            let mut crc = !0u32;
            for x in &d {
                crc ^= *x as u32;
                for _ in 0..8 {
                    crc = if crc & 1 != 0 { crc >> 1 ^ 0xEDB8_8320 } else { crc >> 1 };
                }
            }
            assert_eq!((d.len(), !crc), (it.size, it.crc), "{}", it.name);
        }
        assert_eq!(z.text("fabric.mod.json").as_deref(), Some("{\"id\":\"demo\"}"));
        assert_eq!(gunzip(include_bytes!("../res/test/sample.gz"), 1 << 20), b"[main/INFO]: Loading 2 mods:\n".repeat(50));
        // Damaged files must not crash or hang.
        for i in (0..b.len()).step_by(7) {
            let mut bad = b.clone();
            bad[i] ^= 0x55;
            if let Some(z) = Zip::from_bytes(bad) {
                for it in &z.items {
                    z.read(it, 1 << 20);
                }
            }
        }
    }
}
