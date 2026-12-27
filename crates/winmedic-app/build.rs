fn main() {
    #[cfg(target_os = "windows")]
    {
        let mut res = winres::WindowsResource::new();
        let icon_path = "../../assets/icons/icon.ico";
        if std::path::Path::new(icon_path).exists() {
            res.set_icon(icon_path);
        }
        let ver = env!("CARGO_PKG_VERSION");
        res.set("ProductName", "WinMedic");
        res.set("ProductVersion", ver);
        res.set("FileVersion", ver);
        res.set(
            "FileDescription",
            &format!("WinMedic v{ver} — Windows Storage Intelligence & Repair"),
        );
        res.set("LegalCopyright", "MIT License");
        if let Err(e) = res.compile() {
            println!("cargo:warning=winres resource compilation failed: {e}");
        }
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../assets/icons/icon.ico");
}
