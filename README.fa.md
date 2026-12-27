# WinMedic v2.3 — مجموعه یکپارچه و ۱۰۰٪ خالص Rust برای تحلیل دیسک، پاک‌سازی ایمن و ترمیم ویندوز

> **۱۰۰٪ یکپارچه با زبان برنامه‌نویسی Rust** — رابط کاربری دسکتاپ (**Dioxus 0.7 Desktop**)، ایندکس کل دیسک با SQLite، تله‌متری بومی Win32/WMI، موتور ایمنی ۴ سطحی، ابزار خط فرمان (CLI) و لینتر طراحی همگی در **یک فایل اجرایی واحد و بومی ویندوز** کامپایل می‌شوند — **بدون Node.js**، **بدون TypeScript** و **بدون فراخوانی PowerShell**!

**مخزن و انتشارها:** [github.com/ImNotJavad/WinMedic](https://github.com/ImNotJavad/WinMedic) • **مستندات انگلیسی:** [README.md](README.md) • **معماری ایمنی:** [docs/SAFETY.md](docs/SAFETY.md)

---

## قابلیت‌های کلیدی

- **زبان طراحی Warm Graphite (الهام‌گرفته از Purge و Ballast):** حالت‌های روشن، تیره و کنتراست بالا، نمودار دیسک با پالت Okabe–Ito سازگار با کوررنگی، نقشه درختی (Squarified Treemap) با ۵ طیف عمق Ballast و پشتیبانی کامل **فارسی راست‌به‌چپ (RTL)** و **انگلیسی (LTR)**.
- **موتور ایمنی ۴ سطحی و بازگردانی فوری (Put Back):**
  - دسته‌بندی ایمن (`ایمن`، `بستن برنامه`، `بررسی`، `محافظت‌شده`) همراه با ۲۹ ورودی دوزبانه «این چیست؟».
  - بررسی لحظه‌ای پیش از حذف (تشخیص Symlink/Junction در اجداد مسیر، بررسی قفل فایل با `Restart Manager`، بررسی وضعیت Git، بستن محترمانه برنامه با `WM_CLOSE` بدون `TerminateProcess`).
  - بازگردانی مستقیم از `$Recycle.Bin` ویندوز بدون رونویسی فایل جدیدتر.
- **ایندکس کل دیسک با SQLite و ردیابی رشد:** پشتیبانی چنددرایوی با حافظه درایوهای جداشده، جست‌وجوی آنی، راهنمای ۴ بخشی سایر فضاها، خروجی CSV/JSON و ردیابی رشد روزانه بدون شمارش تکراری والد/فرزند.
- **ابزارهای توسعه، هوش مصنوعی، فایل‌های حجیم و Uninstaller:** ۴۶ نوع آرتیفکت پروژه تأییدشده با مارکر و `.gitignore`، بیش از ۱۸ ابزار توسعه، شمارش مرجع بلا‌ب‌های اشتراکی Ollama، سلامت Git Worktree، پاک‌سازی ایمن Docker (بدون دست‌کاری Volumeها)، فشرده‌سازی بومی `ext4.vhdx` در WSL2 با Win32 `VirtDisk`، انتقال امن با SHA-256، تخلیه ابری OneDrive با Win32، یافتن تکراری‌های ۳ مرحله‌ای و حذف کامل برنامه‌ها با محافظت از فایل‌های اشتراکی.
- **سلامت و ترمیم بومی ویندوز:** اجرای زنده `sfc /scannow` و `DISM /RestoreHealth`، پاک‌سازی رجیستری با بکاپ خودکار `.reg`، عیب‌یاب شبکه و پروکسی، سلامت دیسک SMART با WMI بومی Rust و خطاهای Device Manager (`CfgMgr32`)، مدیریت استارتاپ، بررسی امنیت آفلاین + بررسی اختیاری آسیب‌پذیری‌ها در OSV.dev با `ureq` خالص Rust، مانیتور زنده منابع، ساخت نقطه بازیابی با Win32 `SRSetRestorePointW` و هشدار درون‌برنامه‌ای انتشار نسخه جدید از `ImNotJavad/WinMedic` (قابل کنترل با `auto_check_updates` و بدون هیچ‌گونه تله‌متری).

---

## ساخت و اجرا (فقط Rust — Workspace چهارکریته و پروفایل‌های فوق‌سریع)

پروژه به‌صورت یک **Cargo Workspace چهارکریته** (`winmedic-core`، لایه PAL در `winmedic-platform`، موتور مستقل `winmedic-engine` و اپلیکیشن `winmedic-app`) با پشتیبانی از **ویندوز ۱۰، ویندوز ۱۱، ویندوز سرور و معماری‌های x64 و ARM64** و لینکر داخلی `rust-lld` طراحی شده است:

```powershell
# اجرای تمامی تست‌های کل Workspace (واحد، PAL، ایمنی، SSR و لینتر طراحی)
cargo test --workspace  # معادل: cargo t-all

# اجرای فوق‌سریع تست‌های هسته بدون نیاز به کامپایل Dioxus/WebView2
cargo t-engine

# بررسی کامپایل معماری Windows ARM64 (هسته و لایه Win32 روی هر سیستم x64، و کل Workspace روی سیستم دارای MSVC ARM64)
cargo check-arm64
cargo check-arm64-all

# اجرای سریع در حالت توسعه (بدون PDB سنگین برای وابستگی‌ها)
cargo run

# بیلد بهینه فوق‌سریع محلی (opt-level=2، incremental، بدون انتظار LTO)
cargo b-fast            # معادل: cargo build --profile release-fast
cargo r-fast            # معادل: cargo run --profile release-fast

# بیلد استاندارد Release (ThinLTO موازی روی همه هسته‌های CPU، فایل تک‌اجرایی کم‌حجم)
cargo build --release   # معادل: cargo b-rel

# بیلد نهایی با حداکثر فشردگی حجم (Fat LTO برای انتشار GitHub)
cargo b-dist            # معادل: cargo build --profile dist

# اجرای بررسی کامل CI محلی (خالص بودن Rust، توکن‌های CSS، لینک‌ها، clippy، تست‌ها، CLI و SSR)
.\scripts\test-ci-local.ps1

# ساخت بسته قابل‌حمل EXE، ZIP، نصب‌کننده Inno Setup 6، بسته WiX v4 MSI و SHA256SUMS:
.\scripts\build-release.ps1 -Profile release-fast -Arch x64 -SkipTests
.\scripts\build-release.ps1 -Version 2.3.0 -Profile release -Arch x64
.\scripts\build-release.ps1 -Version 2.3.0 -Profile dist -Arch arm64
```

### رابط خط فرمان (Headless CLI)

```powershell
winmedic --version
winmedic --capabilities --json
winmedic --check-space --threshold-gb 15 --json
winmedic --index --drive C:\ --json
winmedic --auto-clean --dry-run --json
winmedic --scan --json
winmedic --who-locks <path> --json
```
