// Code signatures: the one inside the file first, then the Windows catalogs.
// Nothing is looked up online: revocation is off and only cached certificates are used.
use crate::win::{from_w, w};
use std::cell::RefCell;
use std::collections::HashMap;
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, OnceLock};
use windows_sys::Win32::Security::Cryptography::Catalog::*;
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::Security::WinTrust::*;

#[derive(Clone, Default)]
pub struct Sig {
    pub status: &'static str,
    pub signer: String,
}
impl Sig {
    pub fn ok(&self) -> bool {
        self.status == "Valid" || self.status == "This scanner"
    }
    /// Valid, or was valid until the certificate ran out: the file is still exactly what the maker signed.
    pub fn known(&self) -> bool {
        self.ok() || (self.status == "Expired" && !self.signer.is_empty())
    }
}

unsafe fn verify(data: &mut WINTRUST_DATA) -> (u32, String) {
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let rc = WinVerifyTrust(-1isize as *mut _, &mut action, data as *mut _ as *mut _) as u32;
    let mut signer = String::new();
    let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
    if !prov.is_null() {
        let s = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if !s.is_null() && (*s).csCertChain > 0 && !(*s).pasCertChain.is_null() {
            let mut name = [0u16; 256];
            CertGetNameStringW((*(*s).pasCertChain).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null(), name.as_mut_ptr(), 256);
            signer = from_w(&name);
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(-1isize as *mut _, &mut action, data as *mut _ as *mut _);
    (rc, signer)
}

thread_local! {
    // One catalog handle per hash type and thread: SHA-256 first, SHA-1 for old catalogs.
    static ADMIN: RefCell<Option<[isize; 2]>> = const { RefCell::new(None) };
}

unsafe fn by_catalog(path: &[u16], file: &std::fs::File) -> Option<(u32, String)> {
    let admins = ADMIN.with(|a| {
        *a.borrow_mut().get_or_insert_with(|| {
            let mut h = [0isize; 2];
            for (i, alg) in ["SHA256", "SHA1"].iter().enumerate() {
                CryptCATAdminAcquireContext2(&mut h[i], null(), w(alg).as_ptr(), null(), 0);
            }
            h
        })
    });
    for admin in admins {
        if admin == 0 {
            continue;
        }
        let mut hash = [0u8; 64];
        let mut n = 64u32;
        if CryptCATAdminCalcHashFromFileHandle2(admin, file.as_raw_handle(), &mut n, hash.as_mut_ptr(), 0) == 0 {
            continue;
        }
        let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), n, 0, null_mut());
        if cat == 0 {
            continue;
        }
        let mut info: CATALOG_INFO = zeroed();
        info.cbStruct = size_of::<CATALOG_INFO>() as u32;
        let got = CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0;
        let mut result = None;
        if got {
            let tag: String = hash[..n as usize].iter().map(|b| format!("{b:02X}")).collect();
            let tag = w(&tag);
            let mut ci: WINTRUST_CATALOG_INFO = zeroed();
            ci.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
            ci.pcwszCatalogFilePath = info.wszCatalogFile.as_ptr();
            ci.pcwszMemberTag = tag.as_ptr();
            ci.pcwszMemberFilePath = path.as_ptr();
            ci.hMemberFile = file.as_raw_handle();
            ci.pbCalculatedFileHash = hash.as_mut_ptr();
            ci.cbCalculatedFileHash = n;
            ci.hCatAdmin = admin;
            let mut d: WINTRUST_DATA = zeroed();
            d.dwUnionChoice = WTD_CHOICE_CATALOG;
            d.Anonymous.pCatalog = &mut ci;
            result = Some(verify(&mut d));
        }
        CryptCATAdminReleaseCatalogContext(admin, cat, 0);
        if result.is_some() {
            return result;
        }
    }
    None
}

pub fn check(path: &str) -> Sig {
    let sig = |status, signer| Sig { status, signer };
    let Ok(file) = std::fs::File::open(path) else { return sig("Unreadable", String::new()) };
    let wide = w(path);
    unsafe {
        let mut fi: WINTRUST_FILE_INFO = zeroed();
        fi.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        fi.pcwszFilePath = wide.as_ptr();
        fi.hFile = file.as_raw_handle();
        let mut d: WINTRUST_DATA = zeroed();
        d.dwUnionChoice = WTD_CHOICE_FILE;
        d.Anonymous.pFile = &mut fi;
        let (mut rc, mut signer) = verify(&mut d);
        // No signature inside, or a file type that cannot hold one: Windows may vouch for it in a catalog.
        if matches!(rc, 0x800B0100 | 0x800B0003 | 0x800B0001) {
            match by_catalog(&wide, &file) {
                Some((c, s)) => {
                    rc = c;
                    signer = s;
                }
                None => return sig("NotSigned", String::new()),
            }
        }
        let status = match rc {
            0 => "Valid",
            0x80096010 => "HashMismatch",
            0x800B0109 | 0x800B010A | 0x800B0111 | 0x800B0004 => "NotTrusted",
            0x800B0101 => "Expired",
            0x800B010C => "Revoked",
            _ => "UnknownError",
        };
        sig(status, signer)
    }
}

/// Every file is checked once, whichever checks ask for it and however many ask at the same time.
pub struct Cache {
    map: Mutex<HashMap<String, Arc<OnceLock<Sig>>>>,
    own: String,
}
impl Cache {
    pub fn new(own: String) -> Cache {
        Cache { map: Default::default(), own }
    }
    pub fn get(&self, path: &str) -> Sig {
        let key = path.to_lowercase();
        if key == self.own {
            return Sig { status: "This scanner", signer: String::new() };
        }
        let cell = self.map.lock().unwrap().entry(key).or_default().clone();
        cell.get_or_init(|| check(path)).clone()
    }
    /// Checks many files on several threads, so the caller finds the answers ready.
    pub fn warm(&self, paths: &[String]) {
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..paths.len().min(8) {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(p) = paths.get(i) else { break };
                    self.get(p);
                });
            }
        });
    }
}
