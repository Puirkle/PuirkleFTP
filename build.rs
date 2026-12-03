//! Windows: give each program its icon and file details (publisher "Puirkle",
//! product name, version), shown in Explorer, Task Manager and file Properties.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=installer/PuirkleFTP.ico");
    println!("cargo:rerun-if-changed=installer/PuirkleFTP-Server.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let root = std::env::var("CARGO_MANIFEST_DIR").unwrap().replace('\\', "/");
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let nums: Vec<u32> = version.split(['.', '-']).take(3).map(|p| p.parse().unwrap_or(0)).collect();
    let (a, b, c) = (nums[0], nums.get(1).copied().unwrap_or(0), nums.get(2).copied().unwrap_or(0));

    for (bin, icon, description, original) in [
        ("PuirkleFTP", "PuirkleFTP.ico", "PuirkleFTP", "PuirkleFTP.exe"),
        ("PuirkleFTP-Server", "PuirkleFTP-Server.ico", "PuirkleFTP Server", "PuirkleFTP-Server.exe"),
    ] {
        let rc = format!(
            r#"#include <winver.h>
1 ICON "{root}/installer/{icon}"
1 VERSIONINFO
FILEVERSION {a},{b},{c},0
PRODUCTVERSION {a},{b},{c},0
FILEOS VOS_NT_WINDOWS32
FILETYPE VFT_APP
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Puirkle"
      VALUE "FileDescription", "{description}"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "{bin}"
      VALUE "LegalCopyright", "Puirkle"
      VALUE "OriginalFilename", "{original}"
      VALUE "ProductName", "PuirkleFTP"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
        );
        let path = out.join(format!("{bin}.rc"));
        std::fs::write(&path, rc).unwrap();
        embed_resource::compile_for(&path, [bin], embed_resource::NONE).manifest_optional().unwrap();
    }
}
