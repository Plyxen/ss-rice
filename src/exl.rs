// ExLoader stores its cheat list and launch times with a value added to every byte: a ramp that starts
// again every 32 bytes and has a different slope in each file. The file begins with a small number, so its
// second byte gives the slope away; the fraction is the one that leaves the most readable data.
use crate::win::{from_unix, now, Ft, DAY, SEC};
use std::collections::HashMap;
use std::path::Path;

fn ramp(slope: f64) -> [u8; 32] {
    std::array::from_fn(|i| (i as f64 * slope + 1e-9).floor() as i64 as u8)
}
fn decode(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 64 {
        return None;
    }
    let head = &data[..data.len().min(20000)];
    let mut best = (-1i64, [0u8; 32]);
    for k in 0..1000 {
        let r = ramp(data[1] as f64 + k as f64 / 1000.0);
        let score = head
            .iter()
            .enumerate()
            .map(|(i, b)| match b.wrapping_sub(r[i % 32]) {
                0 => 2,
                32..=126 => 1,
                _ => 0,
            })
            .sum();
        if score > best.0 {
            best = (score, r);
        }
    }
    Some(data.iter().enumerate().map(|(i, b)| b.wrapping_sub(best.1[i % 32])).collect())
}
/// Whole number in 8 bytes, highest byte first.
fn number(b: &[u8], at: usize) -> i64 {
    b.get(at..at + 8).map_or(0, |s| i64::from_be_bytes(s.try_into().unwrap()))
}
fn zeros(b: &[u8], at: usize, n: usize) -> bool {
    b.get(at..at + n).is_some_and(|s| s.iter().all(|c| *c == 0))
}

#[derive(Clone, Debug)]
pub struct Launch {
    pub id: i64,
    pub when: Ft,
    pub name: String,
    pub games: Vec<i64>,
}

fn read_launches(t: &[u8]) -> Vec<Launch> {
    // One record per cheat: a fixed number (1.5), then the cheat's own number.
    let starts: Vec<usize> =
        (0..t.len().saturating_sub(16)).filter(|&i| t[i] == 0x3F && t[i + 1] == 0xF8 && zeros(t, i + 2, 12)).collect();
    let mut out = vec![];
    let ones = |at: usize| t.get(at..at + 8).is_some_and(|s| s.iter().all(|c| *c == 0xFF));
    let limit = now() + DAY;
    let mut i = 0;
    while i + 25 <= t.len() {
        if !(ones(i) && t[i + 8] == 0 && t[i + 9] == 0 && t[i + 10] == 1 && t[i + 16] <= 1 && ones(i + 17)) {
            i += 1;
            continue;
        }
        let ms = number(t, i + 8) as u64;
        let when = from_unix(ms / 1000) + (ms % 1000) * (SEC / 1000);
        if ms >= 1_577_836_800_000 && when <= limit {
            if let Some(s) = starts.iter().rev().find(|s| **s < i) {
                out.push(Launch { id: number(t, s + 8), when, name: String::new(), games: vec![] });
            }
        }
        i += 8;
    }
    out
}

struct Entry {
    id: i64,
    name: String,
    games: Vec<i64>,
}
/// A kind word, how many games, the game numbers, then the name. The cheat's number stands before that.
fn read_names(t: &[u8]) -> Vec<Entry> {
    let mut out = vec![];
    let mut i = 0;
    while i + 32 < t.len() {
        let Some((end, games, len)) = name_at(t, i) else {
            i += 1;
            continue;
        };
        let head = &t[i.saturating_sub(1500)..i];
        let id = header_id(head);
        if id > 0 {
            let name = String::from_utf8_lossy(&t[end..(end + len).min(t.len())]).into_owned();
            out.push(Entry { id, name, games });
        }
        i = end;
    }
    out
}
fn name_at(t: &[u8], i: usize) -> Option<(usize, Vec<i64>, usize)> {
    if !zeros(t, i, 3) {
        return None;
    }
    let word = t[i + 4..].iter().take(13).take_while(|c| c.is_ascii_lowercase()).count();
    let at = i + 4 + word;
    if !(4..=12).contains(&word) || !zeros(t, at, 3) || !(1..=8).contains(t.get(at + 3)?) {
        return None;
    }
    let first = at + 4;
    for k in 1..=8 {
        let g = first + (k - 1) * 8;
        if !t.get(g..g + 4)?.iter().all(|c| *c == 0 || *c == 0xFF) {
            return None;
        }
        let e = first + k * 8;
        let len = *t.get(e + 3)?;
        if zeros(t, e, 3) && (2..=0x40).contains(&len) && t.get(e + 4..e + 6)?.iter().all(|c| (0x20..=0x7E).contains(c)) {
            return Some((e + 4, (0..k).map(|x| number(t, first + x * 8)).collect(), len as usize));
        }
    }
    None
}
/// An entry starts with the cheat's number, a date, how many versions it has, a number and a date for each
/// version, and a rating. Only a place where all of that fits is taken as the start.
fn header_id(h: &[u8]) -> i64 {
    let mut id = 0;
    for i in 0..h.len().saturating_sub(20) {
        if !(zeros(h, i, 6) && zeros(h, i + 8, 4) && (0x55..=0x7F).contains(&h[i + 12]) && zeros(h, i + 16, 3) && h[i + 19] <= 0x40) {
            continue;
        }
        let n = h[i + 19] as usize;
        let rating = h.get(i + 20 + 16 * n);
        if (rating == Some(&0x40) || rating == Some(&0x3F))
            && (0..n).all(|v| zeros(h, i + 20 + 16 * v, 6) && zeros(h, i + 28 + 16 * v, 4))
            && number(h, i) > 0
        {
            id = number(h, i);
        }
    }
    id
}

/// Last launch of every cheat ExLoader started, with its name and games where they are known.
pub fn launches(hive: &Path) -> Vec<Launch> {
    let Some(t) = std::fs::read(hive.join("ServerPacketId_ModificationsLocalData.hive")).ok().and_then(|b| decode(&b)) else {
        return vec![];
    };
    let mut out = read_launches(&t);
    if out.is_empty() {
        return out;
    }
    let Some(t) = std::fs::read(hive.join("ServerPacketId_Modifications.hive")).ok().and_then(|b| decode(&b)) else { return out };
    let mut by_id: HashMap<i64, Vec<Entry>> = HashMap::new();
    for e in read_names(&t) {
        by_id.entry(e.id).or_default().push(e);
    }
    for l in &mut out {
        if let Some([e]) = by_id.get(&l.id).map(|v| v.as_slice()) {
            l.name = e.name.clone();
            l.games = e.games.clone();
        }
    }
    out
}

/// Games ExLoader was used with: app number and time. The same file holds the login token, so only this list is taken.
pub fn played(text: &str) -> Vec<(String, Ft)> {
    let mut out = vec![];
    let Some(i) = text.find("\"flutter.kAlreadyPlayedGames\"") else { return out };
    let rest = &text[i..];
    let (Some(a), Some(z)) = (rest.find('['), rest.find(']')) else { return out };
    if a > 40 || z < a {
        return out;
    }
    for part in rest[a + 1..z].split(',') {
        let part = part.trim().trim_matches('"');
        let Some((id, stamp)) = part.split_once(';') else { continue };
        let Ok(n) = stamp.parse::<u64>() else { continue };
        let digits = id.strip_prefix('-').unwrap_or(id);
        if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|c| c.is_ascii_digit()) || stamp.len() < 10 {
            continue;
        }
        let when = if stamp.len() > 11 { from_unix(n / 1000) + n % 1000 * (SEC / 1000) } else { from_unix(n) };
        out.push((id.to_string(), when));
    }
    out
}
pub fn game_name(id: &str) -> String {
    match id {
        "4465480" => "CS:GO legacy".into(),
        "730" => "CS2".into(),
        "252490" | "-252490" => "Rust".into(),
        "3240220" | "271590" => "GTA V".into(),
        "739630" => "Phasmophobia".into(),
        "570" => "Dota 2".into(),
        "440" => "Team Fortress 2".into(),
        "578080" => "PUBG".into(),
        _ => format!("Game number {id}"),
    }
}
