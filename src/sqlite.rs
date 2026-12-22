// Reads tables out of a SQLite file, including changes that still sit in its write-ahead log. Only reads, never locks.
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Null,
    Int(i64),
    Text(String),
    Other,
}
impl Val {
    pub fn int(&self) -> i64 {
        if let Val::Int(i) = self { *i } else { 0 }
    }
    pub fn text(&self) -> &str {
        if let Val::Text(s) = self { s } else { "" }
    }
}
pub struct Db {
    file: Vec<u8>,
    wal: Vec<u8>,
    /// Newer copies of pages in the log: page number to position.
    newer: HashMap<u32, usize>,
    page: usize,
    usable: usize,
}
fn be(b: &[u8], at: usize, n: usize) -> u64 {
    b.get(at..at + n).map_or(0, |x| x.iter().fold(0, |a, v| a << 8 | *v as u64))
}
fn varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let x = *b.get(*at)?;
        *at += 1;
        if i == 8 {
            return Some(v << 8 | x as u64);
        }
        v = v << 7 | (x & 0x7F) as u64;
        if x & 0x80 == 0 {
            break;
        }
    }
    Some(v)
}

impl Db {
    pub fn open(path: &Path) -> Result<Db, String> {
        let file = std::fs::read(path).map_err(|e| e.to_string())?;
        let mut log = path.as_os_str().to_owned();
        log.push("-wal");
        Db::new(file, std::fs::read(log).unwrap_or_default())
    }
    pub fn new(file: Vec<u8>, wal: Vec<u8>) -> Result<Db, String> {
        if !file.starts_with(b"SQLite format 3\0") {
            return Err("not a SQLite file".into());
        }
        let page = match be(&file, 16, 2) as usize {
            1 => 65536,
            n if n >= 512 && n.is_power_of_two() => n,
            _ => return Err("odd page size".into()),
        };
        let usable = page - file[20] as usize;
        if usable < 480 {
            return Err("odd page size".into());
        }
        let mut newer = HashMap::new();
        if wal.len() > 32 && be(&wal, 8, 4) as usize == page {
            let salt = be(&wal, 16, 8);
            let (mut at, mut open) = (32, vec![]);
            while at + 24 + page <= wal.len() && be(&wal, at + 8, 8) == salt {
                open.push((be(&wal, at, 4) as u32, at + 24));
                // Pages count once their transaction is complete.
                if be(&wal, at + 4, 4) != 0 {
                    newer.extend(open.drain(..));
                }
                at += 24 + page;
            }
        }
        Ok(Db { file, wal, newer, page, usable })
    }
    fn page(&self, n: u32) -> Option<&[u8]> {
        if let Some(at) = self.newer.get(&n) {
            return self.wal.get(*at..at + self.page);
        }
        let at = (n.checked_sub(1)? as usize).checked_mul(self.page)?;
        self.file.get(at..at + self.page)
    }
    /// Calls `each` with every row below a page.
    fn walk(&self, root: u32, each: &mut dyn FnMut(i64, Vec<Val>)) {
        let mut todo = vec![root];
        let mut seen = std::collections::HashSet::new();
        while let Some(n) = todo.pop() {
            // A damaged file could point in circles.
            if !seen.insert(n) {
                continue;
            }
            let Some(p) = self.page(n) else { continue };
            let head = if n == 1 { 100 } else { 0 };
            let cells = be(p, head + 3, 2) as usize;
            match p[head] {
                5 => {
                    todo.push(be(p, head + 8, 4) as u32);
                    for i in 0..cells {
                        todo.push(be(p, be(p, head + 12 + 2 * i, 2) as usize, 4) as u32);
                    }
                }
                13 => {
                    for i in 0..cells {
                        if let Some((id, row)) = self.cell(p, be(p, head + 8 + 2 * i, 2) as usize) {
                            each(id, row);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    fn cell(&self, p: &[u8], mut at: usize) -> Option<(i64, Vec<Val>)> {
        let len = varint(p, &mut at)? as usize;
        let id = varint(p, &mut at)? as i64;
        if len > 1 << 24 {
            return None;
        }
        let u = self.usable;
        if len <= u - 35 {
            return Some((id, row(p.get(at..at + len)?)?));
        }
        let least = (u - 12) * 32 / 255 - 23;
        let fit = least + (len - least) % (u - 4);
        let here = if fit <= u - 35 { fit } else { least };
        let mut b = p.get(at..at + here)?.to_vec();
        let mut next = be(p, at + here, 4) as u32;
        while b.len() < len && next != 0 {
            let q = self.page(next)?;
            let take = (len - b.len()).min(u - 4);
            b.extend_from_slice(q.get(4..4 + take)?);
            next = be(q, 0, 4) as u32;
        }
        Some((id, row(&b)?))
    }
    /// Reads the named columns of a table. A column that does not exist comes back as Null.
    pub fn table(&self, name: &str, cols: &[&str], mut each: impl FnMut(&[Val])) -> bool {
        let mut found = None;
        self.walk(1, &mut |_, r| {
            if r.len() >= 5 && r[0].text() == "table" && r[1].text().eq_ignore_ascii_case(name) {
                found = Some((r[3].int() as u32, columns(r[4].text())));
            }
        });
        let Some((root, have)) = found else { return false };
        let at: Vec<Option<usize>> = cols.iter().map(|c| have.iter().position(|h| h.0.eq_ignore_ascii_case(c))).collect();
        self.walk(root, &mut |id, r| {
            let v: Vec<Val> = at.iter().map(|i| match i {
                // The number of a row is stored outside the row itself.
                Some(i) if have[*i].1 => Val::Int(id),
                Some(i) => r.get(*i).cloned().unwrap_or(Val::Null),
                None => Val::Null,
            }).collect();
            each(&v);
        });
        true
    }
}
fn row(b: &[u8]) -> Option<Vec<Val>> {
    let mut at = 0;
    let head = varint(b, &mut at)? as usize;
    let mut data = head;
    let mut out = vec![];
    while at < head {
        let kind = varint(b, &mut at)?;
        let n = match kind {
            0..=4 => kind as usize,
            5 => 6,
            6 | 7 => 8,
            8..=11 => 0,
            _ => (kind as usize - 12) / 2,
        };
        let v = b.get(data..data.checked_add(n)?)?;
        data += n;
        out.push(match kind {
            0 => Val::Null,
            1..=6 => {
                let shift = 64 - 8 * n as u32;
                Val::Int((be(v, 0, n) << shift) as i64 >> shift)
            }
            8 => Val::Int(0),
            9 => Val::Int(1),
            _ if kind >= 13 && kind % 2 == 1 => Val::Text(String::from_utf8_lossy(v).into_owned()),
            _ => Val::Other,
        });
    }
    Some(out)
}
/// Column names out of a CREATE TABLE line, and whether the column stands for the row number.
fn columns(sql: &str) -> Vec<(String, bool)> {
    let Some((_, body)) = sql.split_once('(') else { return vec![] };
    let (mut depth, mut part, mut parts) = (0, String::new(), vec![]);
    for c in body.chars() {
        match c {
            '(' => depth += 1,
            ')' if depth == 0 => break,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut part));
                continue;
            }
            _ => {}
        }
        part.push(c);
    }
    parts.push(part);
    parts.iter().filter_map(|p| {
        let first = p.split_whitespace().next()?;
        let up = p.to_uppercase();
        let rule = ["PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "CONSTRAINT"].iter().any(|k| first.to_uppercase().split('(').next() == Some(k));
        let kind = up.split_whitespace().nth(1).unwrap_or("").to_string();
        (!rule).then(|| (first.trim_matches(['"', '`', '[', ']', '\'']).to_string(), kind == "INTEGER" && up.contains("PRIMARY KEY")))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn column_names() {
        let c = columns("CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,\"n\" DECIMAL(10,2) DEFAULT 0, PRIMARY KEY (id, x))");
        assert_eq!(c, vec![("id".into(), true), ("url".into(), false), ("n".into(), false)]);
    }
    /// Made with Python's sqlite3: 3000 rows over several levels, a text longer than a page, and rows that are only in the log.
    #[test]
    fn sample() {
        let db = Db::new(include_bytes!("../res/test/sample.db").to_vec(), include_bytes!("../res/test/sample.db-wal").to_vec()).unwrap();
        let (mut n, mut sum, mut long, mut neg, mut late) = (0, 0, 0, 0, 0);
        assert!(db.table("urls", &["id", "url", "num", "nope"], |r| {
            n += 1;
            sum += r[0].int();
            long = long.max(r[1].text().len());
            neg = neg.min(r[2].int());
            late += (r[1].text() == "only in the log") as i32;
            assert_eq!(r[3], Val::Null);
        }));
        assert_eq!((n, sum, long, neg, late), (3001, 4501500 + 5000, 20000, -13_300_000_000_000_000, 1));
        assert!(!db.table("missing", &["id"], |_| {}));
        // Cut-off or damaged files must not crash.
        let whole = include_bytes!("../res/test/sample.db");
        for cut in [100, 5000, 40000] {
            Db::new(whole[..cut].to_vec(), vec![]).unwrap().table("urls", &["url"], |_| {});
        }
        let mut bad = whole.to_vec();
        for i in (100..bad.len()).step_by(97) {
            bad[i] ^= 0x5A;
        }
        Db::new(bad, vec![]).unwrap().table("urls", &["url"], |_| {});
    }
}
