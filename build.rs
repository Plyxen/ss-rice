// Puts the icon, the version details and the manifest into the program, with the resource
// compiler that comes with the Windows SDK.
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=res");
    let res = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("app.res");
    let kits = Path::new("C:\\Program Files (x86)\\Windows Kits\\10\\bin");
    let mut rc: Vec<PathBuf> = std::fs::read_dir(kits).into_iter().flatten().flatten().map(|e| e.path().join("x64\\rc.exe")).filter(|p| p.is_file()).collect();
    rc.sort();
    let rc = rc.pop().expect("rc.exe from the Windows SDK is needed");
    let sdk = rc.parent().unwrap().parent().unwrap().file_name().unwrap().to_owned();
    let include = kits.parent().unwrap().join("Include").join(sdk);
    let ok = Command::new(rc)
        .args(["/nologo", "/i"]).arg(include.join("um")).arg("/i").arg(include.join("shared"))
        .arg("/fo").arg(&res).arg("res\\app.rc")
        .status().expect("rc.exe did not start").success();
    assert!(ok, "rc.exe failed");
    println!("cargo:rustc-link-arg-bins={}", res.display());
}
