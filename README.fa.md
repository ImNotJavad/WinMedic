<div dir="rtl">

<p align="center">
  <img src="docs/media/winmedic-hero-banner.png" alt="WinMedic v2.3 — مجموعه ۱۰۰٪ خالص Rust برای مدیریت فضا و ترمیم ویندوز" width="100%" />
</p>

<p align="center">
  <strong>مجموعه یکپارچه و ۱۰۰٪ خالص Rust برای تحلیل هوشمند دیسک، پاک‌سازی ایمن، بهینه‌سازی رم و ترمیم بومی ویندوز ۱۰، ویندوز ۱۱ و ویندوز سرور — در یک فایل اجرایی تک‌فایل (~۷.۸ مگابایت) بدون هیچ‌گونه تله‌متری.</strong>
</p>

<p align="center">
  <a href="https://github.com/ImNotJavad/WinMedic/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ImNotJavad/WinMedic/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="وضعیت CI" /></a>
  <a href="https://github.com/ImNotJavad/WinMedic/releases/latest"><img src="https://img.shields.io/github/v/release/ImNotJavad/WinMedic?style=flat-square&color=0EA5A4&logo=github&label=Release" alt="آخرین نسخه" /></a>
  <a href="https://github.com/ImNotJavad/WinMedic/releases"><img src="https://img.shields.io/github/downloads/ImNotJavad/WinMedic/total?style=flat-square&color=2563EB&label=Downloads" alt="تعداد دانلود" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22C55E?style=flat-square" alt="مجوز MIT" /></a>
  <img src="https://img.shields.io/badge/100%25_Pure_Rust-Dioxus_0.7-DEA584?style=flat-square&logo=rust&logoColor=white" alt="۱۰۰٪ Rust خالص" />
  <img src="https://img.shields.io/badge/Arch-x64_%7C_ARM64-6366F1?style=flat-square" alt="x64 و ARM64" />
  <img src="https://img.shields.io/badge/Telemetry-Zero-10B981?style=flat-square" alt="بدون تله‌متری" />
</p>

<p align="center">
  <a href="#-دانلود-و-نصب"><strong>دانلود و نصب</strong></a> &nbsp;·&nbsp;
  <a href="#-تصاویر-محیط-برنامه">تصاویر برنامه</a> &nbsp;·&nbsp;
  <a href="#-امکانات-کلیدی">امکانات</a> &nbsp;·&nbsp;
  <a href="#-معماری-ایمنی-۴-سطحی">ایمنی</a> &nbsp;·&nbsp;
  <a href="#-معماری-فنی">معماری</a> &nbsp;·&nbsp;
  <a href="#-ساخت-از-سورس">ساخت از سورس</a> &nbsp;·&nbsp;
  <a href="README.md"><strong>🇬🇧 English README</strong></a>
</p>

---

<p align="center">
  <img src="docs/screenshots/dashboard-fa-dark.png" alt="رابط فارسی راست‌به‌چپ WinMedic v2.3" width="100%" />
  <br />
  <sub><em>رابط کاربری بومی فارسی (RTL) با طراحی Warm Graphite، نمودار دیسک Okabe–Ito سازگار با کوررنگی و تشخیص خودکار امکانات ویندوز.</em></sub>
</p>

---

## چرا WinMedic؟

بسیاری از نرم‌افزارهای پاک‌سازی ویندوز یا بسیار سنگین هستند، یا اطلاعات کاربر را جمع‌آوری می‌کنند، یا با حذف‌های غیرمسئولانه به ویندوز آسیب می‌زنند. **WinMedic v2.3** با رویکردی کاملاً متفاوت ساخته شده است:

- **۱۰۰٪ خالص Rust در یک فایل اجرایی (~۷.۸ مگابایت):** رابط کاربری دسکتاپ (**Dioxus 0.7**)، ایندکس کل دیسک با SQLite، تشخیص بومی Win32/WMI، موتور ایمنی و خط فرمان — **بدون Node.js**، **بدون TypeScript** و **بدون اجرای PowerShell**.
- **بازگشت‌پذیر به‌صورت پیش‌فرض:** همه پاک‌سازی‌ها ابتدا به سطل بازیافت ویندوز منتقل می‌شوند و با یک کلیک (**Put Back**) قابل بازگردانی هستند (بدون رونویسی فایل‌های جدیدتر). هر تغییر رجیستری یا سرویس پیش از اجرا بکاپ `.reg` می‌گیرد.
- **قدرتمند برای برنامه‌نویسان و کاربران حرفه‌ای:** شناسایی ۴۶ نوع آرتیفکت ساخت پروژه با بررسی مارکر، مدیریت مدل‌های اشتراکی Ollama، فشرده‌سازی دیسک WSL2 (`ext4.vhdx`)، بهینه‌سازی رم و سرویس‌ها، و ترمیم هسته ویندوز.
- **کاملاً دوزبانه (فارسی RTL و انگلیسی LTR):** پشتیبانی کامل از حالت تیره، روشن و کنتراست بالا.
- **صفر تله‌متری + اعلان آپدیت GitHub:** کل پردازش‌ها ۱۰۰٪ محلی انجام می‌شود و در صورت انتشار نسخه جدید در `ImNotJavad/WinMedic` بنر و نشانگر آپدیت نمایش می‌دهد (قابل خاموش کردن در تنظیمات).

---

## 📦 دانلود و نصب

آخرین نسخه پایدار را از [**صفحه انتشار GitHub (`v2.3.0`)**](https://github.com/ImNotJavad/WinMedic/releases/latest) دریافت کنید:

| نوع بسته | معماری | مناسب برای | لینک دانلود مستقیم (`v2.3.0`) |
| :--- | :---: | :--- | :--- |
| **نصب‌کننده Inno Setup (`.exe`)** | `x64` | اکثر کاربران ویندوز ۱۰/۱۱ (منوی استارت، منوی راست‌کلیک و استارتاپ اختیاری) | [WinMedic-2.3.0-x64-inno-setup.exe](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-x64-inno-setup.exe) |
| **نصب‌کننده سازمانی (`.msi`)** | `x64` | استقرار سازمانی و نصب بی‌صدا (`msiexec /i`) | [WinMedic-2.3.0-x64.msi](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-x64.msi) |
| **نسخه پرتابل تک‌فایل (`.exe`)** | `x64` | اجرای فوری بدون نیاز به نصب (~۷.۸ مگابایت) | [WinMedic-2.3.0-portable-x64.exe](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-portable-x64.exe) |
| **آرشیو پرتابل (`.zip`)** | `x64` | فایل پرتابل به همراه مستندات و مجوز | [WinMedic-2.3.0-x64-portable.zip](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-x64-portable.zip) |
| **نصب‌کننده Inno Setup (`.exe`)** | `ARM64` | لپ‌تاپ‌های ویندوز ARM (اسنپدراگون) | [WinMedic-2.3.0-arm64-inno-setup.exe](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-arm64-inno-setup.exe) |
| **نسخه پرتابل تک‌فایل (`.exe`)** | `ARM64` | اجرای فوری بومی روی ARM64 (~۷.۳ مگابایت) | [WinMedic-2.3.0-portable-arm64.exe](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-portable-arm64.exe) |
| **آرشیو پرتابل (`.zip`)** | `ARM64` | بسته کامل پرتابل ARM64 | [WinMedic-2.3.0-arm64-portable.zip](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-arm64-portable.zip) |
| **هش‌های امنیتی (`SHA256SUMS.txt`)** | همه | تأیید اصالت و سلامت فایل‌ها | [SHA256SUMS.txt](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/SHA256SUMS.txt) |

> **پیش‌نیاز سیستم:** ویندوز ۱۰ (نسخه 1903 به بالا)، ویندوز ۱۱ یا ویندوز سرور 2019+ (`x64` یا `ARM64`). از Microsoft Edge WebView2 Runtime بومی استفاده می‌کند (در صورت نبودن روی نسخه‌های قدیمی، پیام راهنمای دانلود رسمی نمایش داده می‌شود).

---

## 🖼️ تصاویر محیط برنامه

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/dev-ai-tools.png" alt="ابزارهای توسعه و هوش مصنوعی" />
      <p align="center"><strong>توسعه و هوش مصنوعی</strong> — ۴۶ آرتیفکت پروژه، Ollama، Docker و WSL2</p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/ram-optimizer.png" alt="بهینه‌ساز رم و سرویس‌ها" />
      <p align="center"><strong>بهینه‌ساز رم و سرویس‌ها</strong> — تحلیل لحظه‌ای حافظه و پروفایل‌های هوشمند</p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/windows-health.png" alt="سلامت و ترمیم ویندوز" />
      <p align="center"><strong>سلامت و ترمیم ویندوز</strong> — SFC، DISM، رجیستری، شبکه و SMART</p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/dashboard-en-light.png" alt="حالت روشن انگلیسی" />
      <p align="center"><strong>حالت روشن و انگلیسی (LTR)</strong> — خوانایی بالا با پالت آرام</p>
    </td>
  </tr>
</table>

---

## ✨ امکانات کلیدی

| بخش | قابلیت‌ها |
| :--- | :--- |
| **تحلیل هوشمند فضا** | ایندکس چنددرایوی SQLite با حافظه درایوهای جداشده، جست‌وجوی آنی، نقشه درختی **Squarified Treemap**، نمودار دسته‌بندی Okabe–Ito، ردیاب رشد روزانه پوشه‌ها و خروجی CSV/JSON. |
| **پاک‌سازی توسعه و هوش مصنوعی** | ۴۶ نوع آرتیفکت پروژه با تأیید مارکر و `.gitignore`، بیش از ۱۸ کش ابزار توسعه، شمارش مرجع بلا‌ب‌های اشتراکی Ollama، سلامت Git Worktree، پاک‌سازی امن Docker (بدون دست‌کاری Volumeها) و فشرده‌سازی بومی `ext4.vhdx` در WSL2. |
| **فایل‌های حجیم، برنامه‌ها و قفل‌ها** | تکراری‌یاب ۳ مرحله‌ای SHA-256 + Smart Keeper، انتقال امن فایل با بررسی SHA-256، تخلیه ابری OneDrive، تحلیل بازی‌های Steam، حذف کامل برنامه‌ها با محافظت از فایل‌های اشتراکی و شناسایی قفل فایل (`RmGetList`). |
| **بهینه‌ساز رم و ابزارهای ویندوز** | مدیریت لحظه‌ای رم و سرویس‌های پس‌زمینه با پروفایل‌های خودکار، بهینه‌سازی حریم خصوصی سازگار با نسخه ویندوز (۱۰/۱۱/سرور)، مدیریت منوی راست‌کلیک و کنترل Hibernation (`hiberfil.sys`). |
| **سلامت و ترمیم هسته ویندوز** | اجرای زنده `sfc /scannow` و `DISM /RestoreHealth`، تحلیل‌گر Event Log (`wevtapi`)، پاک‌سازی رجیستری با بکاپ `.reg`، عیب‌یاب شبکه و پروکسی، سلامت دیسک SMART با WMI، ساخت نقطه بازیابی و بررسی اختیاری OSV.dev. |
| **خودکارسازی و بروزرسانی** | زمان‌بندی پاک‌سازی و هشدار کمبود فضا با Task Scheduler ویندوز، آیکون System Tray (`--minimized`)، بسته دیباگ امن (بدون اطلاعات شخصی) و اعلان خودکار نسخه جدید از GitHub. |

---

## 🛡️ معماری ایمنی ۴ سطحی

اطلاعات کامل فنی در [docs/SAFETY.md](docs/SAFETY.md) و [SECURITY.md](SECURITY.md) مستند شده است:

| سطح ایمنی | توضیح | رفتار برنامه |
| :--- | :--- | :--- |
| 🟢 **ایمن (`Safe`)** | کش قابل بازسازی یا آرتیفکت پروژه تأییدشده با مارکر | انتقال به سطل بازیافت ویندوز با امکان بازگردانی یک‌کلیکی (**Put Back**) |
| 🟡 **بستن برنامه (`Quit First`)** | فایل توسط یک برنامه باز قفل شده است (`RmGetList`) | درخواست بستن محترمانه با `WM_CLOSE` — هرگز `TerminateProcess` اجرا نمی‌شود |
| 🟠 **نیازمند بررسی (`Check`)** | نیازمند تأیید کاربر (پروژه فعال، بقایای برنامه و...) | نمایش همراه با ۲۹ توضیح دوزبانه «این چیست؟» |
| 🔴 **محافظت‌شده (`Protected`)** | مسیرهای حیاتی ویندوز (x64 و ARM64)، لینک‌های نمادین یا پوشه‌های اشتراکی | مسدودسازی قطعی در لحظه حذف (گیت TOCTOU در `guard.rs` و `guard_paths.rs`) |

---

## 🧱 معماری فنی

```mermaid
flowchart LR
    APP["winmedic-app<br/>(Dioxus 0.7 UI · Tray · SSR)"] --> ENG["winmedic-engine<br/>(Scanners · SQLite · Safety · CLI)"]
    ENG --> PAL["winmedic-platform<br/>(Win32 PAL · SafeFs · WebView2 · ARM64)"]
    ENG --> CORE["winmedic-core<br/>(Models · Capabilities · Verdicts)"]
    PAL --> CORE
    APP --> PAL
    APP --> CORE
```

---

## 🛠️ ساخت از سورس و خط فرمان (CLI)

</div>

```powershell
# اجرای سریع در حالت دمو (بدون تغییر روی سیستم)
cargo run -- --demo

# اجرای تمام ۱۶۱ تست Workspace (یا فقط تست‌های سریع هسته)
cargo test --workspace
cargo t-engine

# بیلدهای محلی و انتشار
cargo b-fast            # بیلد سریع محلی (~۵ ثانیه)
cargo build --release   # بیلد ThinLTO
cargo b-dist            # بیلد Fat LTO با کمترین حجم

# بررسی کامل CI محلی و ساخت بسته‌های نصبی و پرتابل
.\scripts\test-ci-local.ps1
.\scripts\build-release.ps1 -Version 2.3.0 -Profile release -Arch x64

# دستورات کلیدی خط فرمان (CLI)
winmedic --version --json
winmedic --capabilities --json
winmedic --check-space --threshold-gb 15 --json
winmedic --scan --json
winmedic --who-locks C:\path\to\file --json
```

<div dir="rtl">

---

## 🤝 مشارکت و مجوز

- از مشارکت، گزارش خطا و پیشنهادهای شما استقبال می‌کنیم — پیش از ارسال PR فایل‌های [CONTRIBUTING.md](CONTRIBUTING.md) و [SECURITY.md](SECURITY.md) را مطالعه کنید.
- منتشرشده تحت [**مجوز MIT**](LICENSE) (`Copyright © 2026 MoHammad Javad`) — استفاده، ویرایش و انتشار آزاد برای مقاصد شخصی و تجاری.

</div>
