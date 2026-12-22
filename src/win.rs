// Thin helpers over the Windows API: text, time, registry, processes, services, drives.
#![allow(clippy::missing_safety_doc)]
use std::collections::HashMap;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Wdk::System::Threading::NtQueryInformationProcess;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::System::Time::*;
use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

/// File time in UTC: 100 ns units since 1601. 0 means "no time".
pub type Ft = u64;
pub const SEC: u64 = 10_000_000;
pub const MIN: u64 = 60 * SEC;
pub const HOUR: u64 = 60 * MIN;
pub const DAY: u64 = 24 * HOUR;
const UNIX_OFFSET: u64 = 11_644_473_600;

pub fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
pub fn from_w(b: &[u16]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf16_lossy(&b[..n])
}
pub unsafe fn from_p(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}
pub fn utf16_bytes(b: &[u8]) -> String {
    let v: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    from_w(&v)
}

pub fn i32_at(b: &[u8], i: usize) -> i32 {
    b.get(i..i + 4).map_or(0, |s| i32::from_le_bytes(s.try_into().unwrap()))
}
pub fn u32_at(b: &[u8], i: usize) -> u32 {
    i32_at(b, i) as u32
}
pub fn u16_at(b: &[u8], i: usize) -> u16 {
    b.get(i..i + 2).map_or(0, |s| u16::from_le_bytes(s.try_into().unwrap()))
}
pub fn u64_at(b: &[u8], i: usize) -> u64 {
    b.get(i..i + 8).map_or(0, |s| u64::from_le_bytes(s.try_into().unwrap()))
}

// ---------------------------------------------------------------- time
pub fn now() -> Ft {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    from_unix(d.as_secs()) + d.subsec_nanos() as u64 / 100
}
pub fn from_unix(s: u64) -> Ft {
    (s + UNIX_OFFSET) * SEC
}
/// Drops values that cannot be a real date.
pub fn sane(ft: u64) -> Ft {
    if ft == 0 || ft > 0x7FFF_0000_0000_0000 || local(ft).wYear > 2100 {
        0
    } else {
        ft
    }
}
fn to_filetime(ft: Ft) -> FILETIME {
    FILETIME { dwLowDateTime: ft as u32, dwHighDateTime: (ft >> 32) as u32 }
}
pub fn from_filetime(f: &FILETIME) -> Ft {
    ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64
}
pub fn local(ft: Ft) -> SYSTEMTIME {
    unsafe {
        let mut u: SYSTEMTIME = zeroed();
        let mut l: SYSTEMTIME = zeroed();
        if FileTimeToSystemTime(&to_filetime(ft), &mut u) == 0 {
            return l;
        }
        SystemTimeToTzSpecificLocalTime(null(), &u, &mut l);
        l
    }
}
/// Local time as "2026-12-22 00:34:01", or an empty string.
pub fn fmt(ft: Ft) -> String {
    if ft == 0 {
        return String::new();
    }
    let t = local(ft);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}
pub fn fmt_clock(ft: Ft) -> String {
    let t = local(ft);
    format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
}
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}
/// Reads "2026-12-22 00:34:01.123" or "2026-12-22T00:34:01.1234567Z" as UTC.
pub fn parse_utc(s: &str) -> Ft {
    let b = s.trim().trim_start_matches('\u{feff}').as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' {
        return 0;
    }
    let n = |a: usize, z: usize| -> i64 {
        b[a..z].iter().fold(0i64, |v, c| if c.is_ascii_digit() && v >= 0 { v * 10 + (c - b'0') as i64 } else { -1 })
    };
    let p = [n(0, 4), n(5, 7), n(8, 10), n(11, 13), n(14, 16), n(17, 19)];
    if p.iter().any(|&v| v < 0) || p[0] < 1980 || p[1] < 1 || p[1] > 12 {
        return 0;
    }
    let secs = days_from_civil(p[0], p[1], p[2]) * 86400 + p[3] * 3600 + p[4] * 60 + p[5];
    let mut frac = 0u64;
    if b.len() > 20 && b[19] == b'.' {
        let mut unit = SEC / 10;
        for c in &b[20..] {
            if !c.is_ascii_digit() || unit == 0 {
                break;
            }
            frac += (c - b'0') as u64 * unit;
            unit /= 10;
        }
    }
    if secs < 0 {
        0
    } else {
        from_unix(secs as u64) + frac
    }
}
/// The same, for text that holds local time (scheduled task dates).
pub fn parse_local(s: &str) -> Ft {
    if s.trim().ends_with('Z') {
        return parse_utc(s);
    }
    let ft = parse_utc(s);
    if ft == 0 {
        return 0;
    }
    unsafe {
        let mut l: SYSTEMTIME = zeroed();
        let mut u: SYSTEMTIME = zeroed();
        let mut f: FILETIME = zeroed();
        FileTimeToSystemTime(&to_filetime(ft), &mut l);
        TzSpecificLocalTimeToSystemTime(null(), &l, &mut u);
        SystemTimeToFileTime(&u, &mut f);
        from_filetime(&f)
    }
}
pub fn time_zone() -> String {
    unsafe {
        let mut t: TIME_ZONE_INFORMATION = zeroed();
        let mode = GetTimeZoneInformation(&mut t);
        let bias = -(t.Bias + if mode == 2 { t.DaylightBias } else { t.StandardBias });
        format!("UTC{}{:02}:{:02} ({})", if bias < 0 { '-' } else { '+' }, bias.abs() / 60, bias.abs() % 60, from_w(&t.StandardName))
    }
}

// ---------------------------------------------------------------- registry
pub const HKLM: HKEY = HKEY_LOCAL_MACHINE;
pub const HKCU: HKEY = HKEY_CURRENT_USER;
pub struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}
impl Key {
    pub fn open(root: HKEY, path: &str) -> Option<Key> {
        Key::open_err(root, path).ok()
    }
    pub fn open_err(root: HKEY, path: &str) -> Result<Key, u32> {
        let mut h: HKEY = null_mut();
        let rc = unsafe { RegOpenKeyExW(root, w(path).as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut h) };
        if rc == 0 {
            Ok(Key(h))
        } else {
            Err(rc)
        }
    }
    pub fn sub(&self, name: &str) -> Option<Key> {
        Key::open(self.0, name)
    }
    pub fn raw(&self, name: &str) -> Option<(u32, Vec<u8>)> {
        unsafe {
            let n = w(name);
            let (mut kind, mut len) = (0u32, 0u32);
            if RegQueryValueExW(self.0, n.as_ptr(), null(), &mut kind, null_mut(), &mut len) != 0 {
                return None;
            }
            let mut b = vec![0u8; len as usize + 2];
            let mut got = b.len() as u32;
            if RegQueryValueExW(self.0, n.as_ptr(), null(), &mut kind, b.as_mut_ptr(), &mut got) != 0 {
                return None;
            }
            b.truncate(got as usize);
            Some((kind, b))
        }
    }
    pub fn text(&self, name: &str) -> Option<String> {
        self.raw(name).map(|(k, b)| reg_text(k, &b))
    }
    pub fn num(&self, name: &str) -> Option<u64> {
        self.raw(name).and_then(|(k, b)| match k {
            4 => Some(u32_at(&b, 0) as u64),
            11 => Some(u64_at(&b, 0)),
            1 | 2 => utf16_bytes(&b).trim().parse().ok(),
            _ => None,
        })
    }
    pub fn subkeys(&self) -> Vec<String> {
        let mut out = vec![];
        unsafe {
            loop {
                let mut buf = [0u16; 512];
                let mut len = buf.len() as u32;
                if RegEnumKeyExW(self.0, out.len() as u32, buf.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut()) != 0 {
                    break;
                }
                out.push(from_w(&buf[..len as usize]));
            }
        }
        out
    }
    pub fn values(&self) -> Vec<(String, u32, Vec<u8>)> {
        let mut out = vec![];
        let mut data = vec![0u8; 1 << 16];
        unsafe {
            loop {
                let mut name = vec![0u16; 16384];
                let (mut nl, mut dl, mut kind) = (name.len() as u32, data.len() as u32, 0u32);
                let rc = RegEnumValueW(self.0, out.len() as u32, name.as_mut_ptr(), &mut nl, null(), &mut kind, data.as_mut_ptr(), &mut dl);
                if rc == ERROR_MORE_DATA {
                    let bigger = data.len() * 4;
                    if bigger > 1 << 26 {
                        break;
                    }
                    data = vec![0u8; bigger];
                    continue;
                }
                if rc != 0 {
                    break;
                }
                out.push((from_w(&name[..nl as usize]), kind, data[..dl as usize].to_vec()));
            }
        }
        out
    }
}
pub fn reg_text(kind: u32, b: &[u8]) -> String {
    match kind {
        1 | 2 | 7 => utf16_bytes(b),
        4 => u32_at(b, 0).to_string(),
        11 => u64_at(b, 0).to_string(),
        _ => String::new(),
    }
}
pub fn reg_num(root: HKEY, path: &str, name: &str) -> Option<u64> {
    Key::open(root, path)?.num(name)
}
pub fn reg_str(root: HKEY, path: &str, name: &str) -> String {
    Key::open(root, path).and_then(|k| k.text(name)).unwrap_or_default()
}

// ---------------------------------------------------------------- who runs this
pub fn is_admin() -> bool {
    unsafe {
        let mut t: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) == 0 {
            return false;
        }
        let mut e: TOKEN_ELEVATION = zeroed();
        let mut n = 0;
        let ok = GetTokenInformation(t, TokenElevation, &mut e as *mut _ as *mut _, size_of::<TOKEN_ELEVATION>() as u32, &mut n);
        CloseHandle(t);
        ok != 0 && e.TokenIsElevated != 0
    }
}
pub fn my_sid() -> String {
    unsafe {
        let mut t: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) == 0 {
            return String::new();
        }
        let mut buf = [0u64; 64];
        let mut n = 0;
        let mut out = String::new();
        if GetTokenInformation(t, TokenUser, buf.as_mut_ptr() as *mut _, 512, &mut n) != 0 {
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut p: *mut u16 = null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut p) != 0 {
                out = from_p(p);
                LocalFree(p as *mut _);
            }
        }
        CloseHandle(t);
        out
    }
}
/// Lets an administrator read processes of other users and services.
pub fn enable_debug() {
    unsafe {
        let mut t: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut t) == 0 {
            return;
        }
        let mut p: TOKEN_PRIVILEGES = zeroed();
        p.PrivilegeCount = 1;
        p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if LookupPrivilegeValueW(null(), w("SeDebugPrivilege").as_ptr(), &mut p.Privileges[0].Luid) != 0 {
            AdjustTokenPrivileges(t, 0, &p, 0, null_mut(), null_mut());
        }
        CloseHandle(t);
    }
}
/// The list of files Windows expects on the clipboard: a header, then the paths, each ending in a zero, and one more zero.
fn drop_list(files: &[std::path::PathBuf]) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    // DROPFILES: where the paths start, a point, a flag, and "wide letters".
    let mut b: Vec<u8> = [20u32, 0, 0, 0, 1].iter().flat_map(|x| x.to_le_bytes()).collect();
    for f in files {
        b.extend(f.as_os_str().encode_wide().chain([0]).flat_map(|x| x.to_le_bytes()));
    }
    b.extend([0, 0]);
    b
}
/// Puts files on the clipboard, so that they can be pasted into a chat. Only called when the button is clicked.
pub fn copy_files(hwnd: HWND, files: &[std::path::PathBuf]) -> bool {
    use windows_sys::Win32::System::{DataExchange::*, Memory::*};
    const CF_HDROP: u32 = 15;
    let files: Vec<_> = files.iter().map(|f| std::path::absolute(f).unwrap_or_else(|_| f.clone())).collect();
    if files.is_empty() || !files.iter().all(|f| f.is_file()) {
        return false;
    }
    let list = drop_list(&files);
    unsafe {
        // Another program can hold the clipboard for a moment.
        if !(0..10).any(|i| OpenClipboard(hwnd) != 0 || { if i < 9 { Sleep(20) }; false }) {
            return false;
        }
        let mem = GlobalAlloc(GMEM_MOVEABLE, list.len());
        let at = if mem.is_null() { null_mut() } else { GlobalLock(mem) };
        let mut ok = false;
        if !at.is_null() {
            std::ptr::copy_nonoverlapping(list.as_ptr(), at as *mut u8, list.len());
            GlobalUnlock(mem);
            // After this the memory belongs to Windows.
            ok = EmptyClipboard() != 0 && !SetClipboardData(CF_HDROP, mem).is_null();
        }
        if !ok && !mem.is_null() {
            GlobalFree(mem);
        }
        CloseClipboard();
        ok
    }
}
pub fn known_folder(id: u128) -> String {
    unsafe {
        let g = windows_sys::core::GUID::from_u128(id);
        let mut p: *mut u16 = null_mut();
        let out = if SHGetKnownFolderPath(&g, 0, null_mut(), &mut p) == 0 { from_p(p) } else { String::new() };
        CoTaskMemFree(p as *const _);
        out.trim_end_matches('\\').to_string()
    }
}
pub fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default().trim_end_matches('\\').to_string()
}
/// Replaces %NAME% parts.
pub fn expand(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        if let Some(z) = rest[a + 1..].find('%') {
            let name = &rest[a + 1..a + 1 + z];
            if let Ok(v) = std::env::var(name) {
                out.push_str(&rest[..a]);
                out.push_str(&v);
                rest = &rest[a + z + 2..];
                continue;
            }
        }
        out.push_str(&rest[..a + 1]);
        rest = &rest[a + 1..];
    }
    out + rest
}

// ---------------------------------------------------------------- processes
#[derive(Clone, Default)]
pub struct Proc {
    pub pid: u32,
    pub parent: u32,
    pub name: String,
    pub path: String,
    pub started: Ft,
}
pub fn processes() -> Vec<Proc> {
    let mut out = vec![];
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: PROCESSENTRY32W = zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut e);
        while ok != 0 {
            let mut p = Proc { pid: e.th32ProcessID, parent: e.th32ParentProcessID, name: from_w(&e.szExeFile), ..Default::default() };
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, p.pid);
            if !h.is_null() {
                let mut buf = [0u16; 1024];
                let mut n = buf.len() as u32;
                if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) != 0 {
                    p.path = from_w(&buf[..n as usize]);
                }
                let mut t: [FILETIME; 4] = zeroed();
                let q = t.as_mut_ptr();
                if GetProcessTimes(h, q, q.add(1), q.add(2), q.add(3)) != 0 {
                    p.started = from_filetime(&t[0]);
                }
                CloseHandle(h);
            }
            out.push(p);
            ok = Process32NextW(snap, &mut e);
        }
        CloseHandle(snap);
    }
    out
}
pub fn command_line(pid: u32) -> String {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return String::new();
        }
        let mut buf = vec![0u64; 8192];
        let mut n = 0u32;
        // Class 60: the command line, as a counted string.
        let rc = NtQueryInformationProcess(h, 60, buf.as_mut_ptr() as *mut _, (buf.len() * 8) as u32, &mut n);
        CloseHandle(h);
        if rc != 0 {
            return String::new();
        }
        let len = (buf[0] & 0xFFFF) as usize / 2;
        let p = buf[1] as *const u16;
        if p.is_null() {
            return String::new();
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}
/// Raw answer of NtQuerySystemInformation, grown until it fits.
pub fn system_info(class: i32) -> Option<Vec<u64>> {
    let mut len = 1usize << 20;
    loop {
        let mut buf = vec![0u64; len / 8];
        let mut got = 0u32;
        let rc = unsafe { NtQuerySystemInformation(class, buf.as_mut_ptr() as *mut _, len as u32, &mut got) };
        if rc == 0 {
            return Some(buf);
        }
        if rc as u32 != 0xC000_0004 || len >= 1 << 29 {
            return None;
        }
        len = (len * 2).max(got as usize + (1 << 20)) & !7;
    }
}
pub fn as_bytes(v: &[u64]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(v.as_ptr() as *const u8, v.len() * 8) }
}
/// Thread count and frozen thread count of every process.
pub fn thread_states() -> HashMap<u32, (u32, u32)> {
    let mut out = HashMap::new();
    let Some(buf) = system_info(5) else { return out };
    let b = as_bytes(&buf);
    let mut at = 0;
    while at + 256 <= b.len() {
        let threads = u32_at(b, at + 4);
        let pid = u64_at(b, at + 80) as u32;
        let mut frozen = 0;
        for i in 0..threads as usize {
            let t = at + 256 + i * 80;
            let (state, reason) = (u32_at(b, t + 68), u32_at(b, t + 72));
            if state == 5 && (reason == 5 || reason == 12) {
                frozen += 1;
            }
        }
        out.insert(pid, (threads, frozen));
        let next = u32_at(b, at) as usize;
        if next == 0 {
            break;
        }
        at += next;
    }
    out
}
pub fn boot_time() -> Ft {
    let mut b = [0u64; 6];
    let mut n = 0;
    if unsafe { NtQuerySystemInformation(3, b.as_mut_ptr() as *mut _, 48, &mut n) } == 0 {
        b[0]
    } else {
        0
    }
}

// ---------------------------------------------------------------- services
#[derive(Clone)]
pub struct Svc {
    pub name: String,
    pub state: u32,
    pub pid: u32,
    pub driver: bool,
}
impl Svc {
    pub fn state_name(&self) -> &'static str {
        match self.state {
            1 => "Stopped",
            2 => "Start Pending",
            3 => "Stop Pending",
            4 => "Running",
            7 => "Paused",
            _ => "Unknown",
        }
    }
}
pub fn services() -> Vec<Svc> {
    let mut out = vec![];
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return out;
        }
        let mut buf = vec![0u64; 32768];
        let mut resume = 0u32;
        loop {
            let (mut need, mut n) = (0u32, 0u32);
            let ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL,
                buf.as_mut_ptr() as *mut u8, (buf.len() * 8) as u32, &mut need, &mut n, &mut resume, null());
            if ok == 0 && GetLastError() != ERROR_MORE_DATA {
                break;
            }
            let list = std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, n as usize);
            for s in list {
                let st = &s.ServiceStatusProcess;
                out.push(Svc { name: from_p(s.lpServiceName), state: st.dwCurrentState, pid: st.dwProcessId, driver: st.dwServiceType & 0xB != 0 });
            }
            if ok != 0 || n == 0 {
                break;
            }
        }
        CloseServiceHandle(scm);
    }
    out
}
/// Start mode text of a service, from its registry entry.
pub fn start_mode(name: &str) -> &'static str {
    match reg_num(HKLM, &format!("SYSTEM\\CurrentControlSet\\Services\\{name}"), "Start") {
        Some(0) => "Boot",
        Some(1) => "System",
        Some(2) => "Auto",
        Some(3) => "Manual",
        Some(4) => "Disabled",
        _ => "Unknown",
    }
}

// ---------------------------------------------------------------- drives
#[derive(Clone)]
pub struct Drive {
    pub letter: String, // "C:"
    pub fixed: bool,
    pub ready: bool,
    pub ntfs: bool,
    pub serial: u32,
    pub device: String, // "\Device\HarddiskVolume3"
}
pub fn drives() -> Vec<Drive> {
    let mut out = vec![];
    unsafe {
        let mask = GetLogicalDrives();
        for i in 0..26u8 {
            if mask >> i & 1 == 0 {
                continue;
            }
            let letter = format!("{}:", (b'A' + i) as char);
            let root = w(&format!("{letter}\\"));
            let kind = GetDriveTypeW(root.as_ptr());
            let (mut serial, mut fs, mut ready) = (0u32, [0u16; 64], false);
            // Only fixed and removable drives are asked; a dead network drive would stall the scan.
            if kind == 3 || kind == 2 {
                ready = GetVolumeInformationW(root.as_ptr(), null_mut(), 0, &mut serial, null_mut(), null_mut(), fs.as_mut_ptr(), 64) != 0;
            }
            let mut dev = [0u16; 520];
            QueryDosDeviceW(w(&letter).as_ptr(), dev.as_mut_ptr(), 520);
            out.push(Drive { fixed: kind == 3, ready, ntfs: from_w(&fs) == "NTFS", serial, device: from_w(&dev), letter });
        }
    }
    out
}
pub struct Volume {
    pub disk: u32,
    pub part: u32,
    pub size: u64,
    pub data: bool,
    pub mounts: Vec<String>,
}
fn open_query(path: &str) -> HANDLE {
    unsafe { CreateFileW(w(path).as_ptr(), 0, 7, null(), OPEN_EXISTING, 0, null_mut()) }
}
fn ioctl(h: HANDLE, code: u32, out: &mut [u64]) -> bool {
    let mut n = 0u32;
    unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(h, code, null(), 0, out.as_mut_ptr() as *mut _, (out.len() * 8) as u32, &mut n, null_mut()) != 0
    }
}
/// Volumes on fixed disks, with or without a drive letter.
pub fn volumes() -> Vec<Volume> {
    let mut out = vec![];
    unsafe {
        let mut name = [0u16; 260];
        let find = FindFirstVolumeW(name.as_mut_ptr(), 260);
        if find == INVALID_HANDLE_VALUE {
            return out;
        }
        loop {
            let vol = from_w(&name);
            if GetDriveTypeW(name.as_ptr()) == 3 {
                let h = open_query(vol.trim_end_matches('\\'));
                if h != INVALID_HANDLE_VALUE {
                    let mut p = [0u64; 18];
                    let mut d = [0u64; 2];
                    if ioctl(h, 0x70048, &mut p) {
                        let b = as_bytes(&p);
                        let data = match u32_at(b, 0) {
                            // GPT "basic data" type, or the ordinary MBR file system types.
                            1 => b[32..48] == [0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7],
                            0 => [6, 7, 11, 12].contains(&b[32]),
                            _ => false,
                        };
                        let disk = if ioctl(h, 0x2D1080, &mut d) { (d[0] >> 32) as u32 } else { u32::MAX };
                        let mut paths = [0u16; 2048];
                        let mut n = 0;
                        GetVolumePathNamesForVolumeNameW(name.as_ptr(), paths.as_mut_ptr(), 2048, &mut n);
                        let mounts = paths.split(|&c| c == 0).take_while(|s| !s.is_empty()).map(String::from_utf16_lossy).collect();
                        out.push(Volume { disk, part: u32_at(b, 24), size: u64_at(b, 16), data, mounts });
                    }
                    CloseHandle(h);
                }
            }
            if FindNextVolumeW(find, name.as_mut_ptr(), 260) == 0 {
                break;
            }
        }
        FindVolumeClose(find);
    }
    out
}
/// Numbers of the physical disks that are set offline.
pub fn offline_disks() -> Vec<u32> {
    let mut out = vec![];
    for i in 0..32 {
        let h = open_query(&format!("\\\\.\\PhysicalDrive{i}"));
        if h == INVALID_HANDLE_VALUE {
            continue;
        }
        let mut a = [0u64; 2];
        if ioctl(h, 0x700F0, &mut a) && a[1] & 1 != 0 {
            out.push(i);
        }
        unsafe { CloseHandle(h) };
    }
    out
}

/// Names in the DNS cache of Windows.
pub fn dns_cache() -> Option<Vec<String>> {
    use windows_sys::Win32::System::LibraryLoader::*;
    #[repr(C)]
    struct Entry {
        next: *mut Entry,
        name: *const u16,
        kind: u16,
        len: u16,
        flags: u32,
    }
    unsafe {
        let lib = LoadLibraryExW(w("dnsapi.dll").as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if lib.is_null() {
            return None;
        }
        let f = GetProcAddress(lib, c"DnsGetCacheDataTable".as_ptr() as *const u8)?;
        let f: extern "system" fn(*mut Entry) -> i32 = std::mem::transmute(f);
        let mut head: Entry = zeroed();
        if f(&mut head) == 0 {
            return None;
        }
        let mut out: Vec<String> = vec![];
        let mut p = head.next;
        while !p.is_null() && out.len() < 100_000 {
            out.push(from_p((*p).name));
            p = (*p).next;
        }
        out.sort();
        out.dedup();
        Some(out)
    }
}
pub fn device_present(id: &str) -> bool {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Locate_DevNodeW;
    let mut node = 0u32;
    unsafe { CM_Locate_DevNodeW(&mut node, w(id).as_ptr(), 0) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_list() {
        let b = drop_list(&["C:\\a.html".into(), "C:\\é.log".into()]);
        assert_eq!((b[0], b[16]), (20, 1));
        let text: Vec<u16> = b[20..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(String::from_utf16(&text).unwrap(), "C:\\a.html\0C:\\é.log\0\0");
        // Files that are not there are refused before the clipboard is touched.
        assert!(!copy_files(null_mut(), &["C:\\no such folder\\x.html".into()]));
        assert!(!copy_files(null_mut(), &[]));
    }
}
