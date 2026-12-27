use serde::{Deserialize, Serialize};

/// Operating system family descriptor for cross-platform PAL readiness.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    Windows,
    Linux,
    MacOs,
    Other,
}

/// CPU architecture descriptor (`x64` / `ARM64` / `x86`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CpuArch {
    X64,
    Arm64,
    X86,
    Other,
}

impl CpuArch {
    pub fn current() -> Self {
        match std::env::consts::ARCH {
            "x86_64" => Self::X64,
            "aarch64" => Self::Arm64,
            "x86" => Self::X86,
            _ => Self::Other,
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::Arm64 => "ARM64",
            Self::X86 => "x86",
            Self::Other => "Other",
        }
    }
}

/// Windows edition family detected from registry build number & installation type.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WindowsEditionKind {
    Windows11,
    Windows10,
    WindowsServer,
    LegacyOrUnknown,
}

impl WindowsEditionKind {
    pub fn display_label_en(self) -> &'static str {
        match self {
            Self::Windows11 => "Windows 11",
            Self::Windows10 => "Windows 10",
            Self::WindowsServer => "Windows Server",
            Self::LegacyOrUnknown => "Windows",
        }
    }

    pub fn display_label_fa(self) -> &'static str {
        match self {
            Self::Windows11 => "ویندوز ۱۱",
            Self::Windows10 => "ویندوز ۱۰",
            Self::WindowsServer => "ویندوز سرور",
            Self::LegacyOrUnknown => "ویندوز",
        }
    }
}

/// Runtime platform capability flags used by both backend scanners and UI pages
/// so features adapt cleanly across Windows 10, Windows 11, Windows Server, x64, ARM64,
/// and future Linux/macOS targets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformCapabilities {
    pub os_family: OsFamily,
    pub arch: CpuArch,
    pub arch_label: String,
    pub edition_kind: WindowsEditionKind,
    pub os_name: String,
    pub display_version: String,
    pub os_build: u32,
    pub os_ubr: u32,
    pub is_win11: bool,
    pub is_win10: bool,
    pub is_server: bool,
    pub is_arm64: bool,
    pub has_registry: bool,
    pub has_restore_points: bool,
    pub has_classic_context_menu_tweak: bool,
    pub has_modern_appx_context_menu: bool,
    pub has_widgets_tweak: bool,
    pub has_copilot_tweak: bool,
    pub has_wsl2_support: bool,
    pub has_battery: bool,
    pub webview2_version: Option<String>,
}

impl PlatformCapabilities {
    /// Derives all Windows feature flags deterministically from OS metadata (pure, unit-testable).
    #[allow(clippy::too_many_arguments)]
    pub fn from_windows_info(
        product_name: &str,
        display_version: &str,
        build: u32,
        ubr: u32,
        installation_type: &str,
        arch: CpuArch,
        has_battery: bool,
        webview2_version: Option<String>,
    ) -> Self {
        let low_prod = product_name.to_lowercase();
        let low_inst = installation_type.to_lowercase();
        let is_server = low_inst.contains("server") || low_prod.contains("server");
        let is_win11 = !is_server && build >= 22000;
        let is_win10 = !is_server && (10240..22000).contains(&build);

        let edition_kind = if is_server {
            WindowsEditionKind::WindowsServer
        } else if is_win11 {
            WindowsEditionKind::Windows11
        } else if is_win10 {
            WindowsEditionKind::Windows10
        } else {
            WindowsEditionKind::LegacyOrUnknown
        };

        let mut normalized_name = product_name.trim().to_string();
        if is_win11 && normalized_name.contains("Windows 10") {
            normalized_name = normalized_name.replace("Windows 10", "Windows 11");
        }
        if normalized_name.is_empty() {
            normalized_name = edition_kind.display_label_en().to_string();
        }

        Self {
            os_family: OsFamily::Windows,
            arch,
            arch_label: arch.display_label().to_string(),
            edition_kind,
            os_name: normalized_name,
            display_version: display_version.trim().to_string(),
            os_build: build,
            os_ubr: ubr,
            is_win11,
            is_win10,
            is_server,
            is_arm64: arch == CpuArch::Arm64,
            has_registry: true,
            has_restore_points: !is_server,
            has_classic_context_menu_tweak: is_win11,
            has_modern_appx_context_menu: is_win11,
            has_widgets_tweak: is_win11,
            has_copilot_tweak: is_win11 && build >= 22621,
            has_wsl2_support: build >= 18362,
            has_battery,
            webview2_version,
        }
    }

    pub fn full_build_string(&self) -> String {
        if self.os_build == 0 {
            String::new()
        } else if self.os_ubr > 0 {
            format!("{}.{}", self.os_build, self.os_ubr)
        } else {
            self.os_build.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_capabilities_win11_x64_and_arm64() {
        let caps = PlatformCapabilities::from_windows_info(
            "Windows 10 Pro",
            "25H2",
            26200,
            1234,
            "Client",
            CpuArch::Arm64,
            true,
            Some("132.0.2957.115".to_string()),
        );
        assert_eq!(caps.edition_kind, WindowsEditionKind::Windows11);
        assert_eq!(caps.os_name, "Windows 11 Pro");
        assert!(caps.is_win11);
        assert!(!caps.is_win10);
        assert!(!caps.is_server);
        assert!(caps.is_arm64);
        assert_eq!(caps.arch_label, "ARM64");
        assert!(caps.has_restore_points);
        assert!(caps.has_classic_context_menu_tweak);
        assert!(caps.has_modern_appx_context_menu);
        assert!(caps.has_widgets_tweak);
        assert!(caps.has_copilot_tweak);
        assert!(caps.has_wsl2_support);
        assert_eq!(caps.full_build_string(), "26200.1234");
    }

    #[test]
    fn test_capabilities_win10_22h2() {
        let caps = PlatformCapabilities::from_windows_info(
            "Windows 10 Pro",
            "22H2",
            19045,
            5131,
            "Client",
            CpuArch::X64,
            false,
            None,
        );
        assert_eq!(caps.edition_kind, WindowsEditionKind::Windows10);
        assert!(caps.is_win10);
        assert!(!caps.is_win11);
        assert!(!caps.is_server);
        assert!(caps.has_restore_points);
        assert!(!caps.has_classic_context_menu_tweak);
        assert!(!caps.has_modern_appx_context_menu);
        assert!(!caps.has_widgets_tweak);
        assert!(!caps.has_copilot_tweak);
        assert!(caps.has_wsl2_support);
        assert!(caps.webview2_version.is_none());
    }

    #[test]
    fn test_capabilities_windows_server_2025() {
        let caps = PlatformCapabilities::from_windows_info(
            "Windows Server 2025 Standard",
            "24H2",
            26100,
            2033,
            "Server",
            CpuArch::X64,
            false,
            Some("130.0.0.1".to_string()),
        );
        assert_eq!(caps.edition_kind, WindowsEditionKind::WindowsServer);
        assert!(caps.is_server);
        assert!(!caps.is_win11);
        assert!(!caps.is_win10);
        assert!(!caps.has_restore_points);
        assert!(!caps.has_classic_context_menu_tweak);
        assert!(!caps.has_widgets_tweak);
        assert!(!caps.has_copilot_tweak);
    }
}
