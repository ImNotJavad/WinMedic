use crate::utils::fs_utils::get_drive_space;
use dioxus_desktop::trayicon::menu::{Menu, MenuItem};
use dioxus_desktop::trayicon::{init_tray_icon, DioxusTray, Icon};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Open,
    SafeClean,
    RamTrim,
    Rescan,
    Quit,
}

/// Builds a compact status string for the Windows System Tray tooltip and header item.
pub fn tray_status_summary() -> (String, String) {
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let root = format!("{sys_drive}\\");
    let (total, free) = get_drive_space(&root);
    let free_gb = free as f64 / (1024.0 * 1024.0 * 1024.0);
    let total_gb = total as f64 / (1024.0 * 1024.0 * 1024.0);
    let ram = crate::scanners::ram_optimizer::query_memory_breakdown();
    (
        format!(
            "WinMedic — {sys_drive} {free_gb:.1} GB free • RAM {:.0}%",
            ram.used_percent
        ),
        format!(
            "{sys_drive} {free_gb:.1} / {total_gb:.0} GB free • RAM {:.0}%",
            ram.used_percent
        ),
    )
}

/// Loads WinMedic's embedded Windows executable icon resource (ID 1 from `build.rs`),
/// falling back to a crisp 16x16 brand-teal RGBA badge so the tray icon is never blank or panicking.
fn load_tray_icon() -> Option<Icon> {
    if let Ok(icon) = Icon::from_resource(1, Some((32, 32))) {
        return Some(icon);
    }
    let mut rgba = vec![0u8; 16 * 16 * 4];
    for y in 0..16usize {
        for x in 0..16usize {
            let idx = (y * 16 + x) * 4;
            let in_cross = (6..=9).contains(&x) && (3..=12).contains(&y)
                || (3..=12).contains(&x) && (6..=9).contains(&y);
            if in_cross {
                rgba[idx..idx + 4].copy_from_slice(&[255, 255, 255, 255]);
            } else {
                // Brand teal (#0EA5A4)
                rgba[idx..idx + 4].copy_from_slice(&[14, 165, 164, 255]);
            }
        }
    }
    Icon::from_rgba(rgba, 16, 16).ok()
}

/// Initializes the native Windows System Tray companion via `dioxus_desktop::trayicon`.
pub fn setup_desktop_tray() -> Option<DioxusTray> {
    let (tooltip, status_line) = tray_status_summary();
    let menu = Menu::new();
    let status_item = MenuItem::with_id("status", status_line, false, None);
    let open_item = MenuItem::with_id("open", "Open WinMedic", true, None);
    let safe_clean_item = MenuItem::with_id("safe_clean", "1-Click Safe Clean", true, None);
    let ram_trim_item = MenuItem::with_id("ram_trim", "Quick RAM Trim", true, None);
    let rescan_item = MenuItem::with_id("rescan", "Rescan Storage", true, None);
    let quit_item = MenuItem::with_id("quit", "Quit WinMedic", true, None);

    menu.append_items(&[
        &status_item,
        &open_item,
        &safe_clean_item,
        &ram_trim_item,
        &rescan_item,
        &quit_item,
    ])
    .ok()?;

    let icon = load_tray_icon();
    let tray = init_tray_icon(menu, icon);
    let _ = tray.set_tooltip(Some(tooltip));
    Some(tray)
}
