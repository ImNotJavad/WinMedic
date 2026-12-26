fn main() {
    #[cfg(target_os = "windows")]
    {
        let mut res = winres::WindowsResource::new();
        if std::path::Path::new("assets/icons/icon.ico").exists() {
            res.set_icon("assets/icons/icon.ico");
        }
        res.set("ProductName", "WinMedic");
        res.set("FileDescription", "WinMedic v2 — Windows Storage Intelligence & Repair");
        res.set("LegalCopyright", "MIT License");
        if let Err(e) = res.compile() {
            println!("cargo:warning=winres resource compilation failed: {e}");
        }
    }
    println!("cargo:rerun-if-changed=assets/icons/icon.ico");
    println!("cargo:rerun-if-changed=assets/styles/tokens.css");
    println!("cargo:rerun-if-changed=assets/styles/app.css");
    println!("cargo:rerun-if-changed=assets/resources/knowledge_base.json");
}
