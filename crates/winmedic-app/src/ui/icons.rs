use dioxus::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Shield,
    ShieldCheck,
    ShieldAlert,
    Overview,
    Layers,
    Code,
    FileBox,
    Package,
    HardDrive,
    HeartPulse,
    Settings,
    EyeOff,
    Sun,
    Moon,
    Globe,
    Refresh,
    Sparkles,
    Trash,
    Undo,
    FolderOpen,
    Search,
    CheckCircle,
    AlertTriangle,
    PauseSquare,
    Lock,
    HelpCircle,
    ChevronRight,
    ChevronDown,
    X,
    Terminal,
    Cpu,
    Wifi,
    Power,
    Archive,
    Download,
    Upload,
    GitBranch,
    Box,
    Cloud,
    TrendingUp,
    Calendar,
    Activity,
    Plus,
    Filter,
    Memory,
    Pin,
    Wrench,
    Sliders,
    Network,
}

#[component]
pub fn Icon(
    kind: IconKind,
    #[props(default = 16)] size: u32,
    #[props(into, default)] class: String,
) -> Element {
    let s = size.to_string();
    rsx! {
        svg {
            xmlns: "http://www.w3.org/2000/svg",
            width: "{s}",
            height: "{s}",
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.85",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            class: "wm-shrink-0 {class}",
            match kind {
                IconKind::Shield => rsx! {
                    path { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }
                },
                IconKind::ShieldCheck => rsx! {
                    path { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }
                    path { d: "m9 12 2 2 4-4" }
                },
                IconKind::ShieldAlert => rsx! {
                    path { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }
                    path { d: "M12 8v4" }
                    path { d: "M12 16h.01" }
                },
                IconKind::Overview => rsx! {
                    rect { x: "3", y: "3", width: "7", height: "7", rx: "1" }
                    rect { x: "14", y: "3", width: "7", height: "7", rx: "1" }
                    rect { x: "14", y: "14", width: "7", height: "7", rx: "1" }
                    rect { x: "3", y: "14", width: "7", height: "7", rx: "1" }
                },
                IconKind::Layers => rsx! {
                    polygon { points: "12 2 2 7 12 12 22 7 12 2" }
                    polyline { points: "2 17 12 22 22 17" }
                    polyline { points: "2 12 12 17 22 12" }
                },
                IconKind::Code => rsx! {
                    polyline { points: "16 18 22 12 16 6" }
                    polyline { points: "8 6 2 12 8 18" }
                },
                IconKind::FileBox => rsx! {
                    path { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }
                    polyline { points: "14 2 14 8 20 8" }
                },
                IconKind::Package => rsx! {
                    path { d: "m7.5 4.27 9 5.15" }
                    path { d: "M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z" }
                    path { d: "m3.3 7 8.7 5 8.7-5" }
                    path { d: "M12 22V12" }
                },
                IconKind::HardDrive => rsx! {
                    line { x1: "22", y1: "12", x2: "2", y2: "12" }
                    path { d: "M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z" }
                    line { x1: "6", y1: "16", x2: "6.01", y2: "16" }
                    line { x1: "10", y1: "16", x2: "10.01", y2: "16" }
                },
                IconKind::HeartPulse => rsx! {
                    path { d: "M22 12h-4l-3 9L9 3l-3 9H2" }
                },
                IconKind::Settings => rsx! {
                    circle { cx: "12", cy: "12", r: "3" }
                    path { d: "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" }
                },
                IconKind::EyeOff => rsx! {
                    path { d: "M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" }
                    path { d: "M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" }
                    line { x1: "1", y1: "1", x2: "23", y2: "23" }
                },
                IconKind::Sun => rsx! {
                    circle { cx: "12", cy: "12", r: "4" }
                    path { d: "M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" }
                },
                IconKind::Moon => rsx! {
                    path { d: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" }
                },
                IconKind::Globe => rsx! {
                    circle { cx: "12", cy: "12", r: "10" }
                    line { x1: "2", y1: "12", x2: "22", y2: "12" }
                    path { d: "M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" }
                },
                IconKind::Refresh => rsx! {
                    path { d: "M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8" }
                    path { d: "M21 3v5h-5" }
                    path { d: "M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16" }
                    path { d: "M3 21v-5h5" }
                },
                IconKind::Sparkles => rsx! {
                    path { d: "m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3L12 3z" }
                },
                IconKind::Trash => rsx! {
                    polyline { points: "3 6 5 6 21 6" }
                    path { d: "M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" }
                },
                IconKind::Undo => rsx! {
                    path { d: "M3 7v6h6" }
                    path { d: "M21 17a9 9 0 0 0-9-9 9 9 0 0 0-6 2.3L3 13" }
                },
                IconKind::FolderOpen => rsx! {
                    path { d: "M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" }
                },
                IconKind::Search => rsx! {
                    circle { cx: "11", cy: "11", r: "8" }
                    line { x1: "21", y1: "21", x2: "16.65", y2: "16.65" }
                },
                IconKind::CheckCircle => rsx! {
                    path { d: "M22 11.08V12a10 10 0 1 1-5.93-9.14" }
                    polyline { points: "22 4 12 14.01 9 11.01" }
                },
                IconKind::AlertTriangle => rsx! {
                    path { d: "m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3z" }
                    line { x1: "12", y1: "9", x2: "12", y2: "13" }
                    line { x1: "12", y1: "17", x2: "12.01", y2: "17" }
                },
                IconKind::PauseSquare => rsx! {
                    rect { x: "3", y: "3", width: "18", height: "18", rx: "3" }
                    line { x1: "10", y1: "8", x2: "10", y2: "16" }
                    line { x1: "14", y1: "8", x2: "14", y2: "16" }
                },
                IconKind::Lock => rsx! {
                    rect { x: "3", y: "11", width: "18", height: "11", rx: "2", ry: "2" }
                    path { d: "M7 11V7a5 5 0 0 1 10 0v4" }
                },
                IconKind::HelpCircle => rsx! {
                    circle { cx: "12", cy: "12", r: "10" }
                    path { d: "M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3" }
                    line { x1: "12", y1: "17", x2: "12.01", y2: "17" }
                },
                IconKind::ChevronRight => rsx! {
                    polyline { points: "9 18 15 12 9 6" }
                },
                IconKind::ChevronDown => rsx! {
                    polyline { points: "6 9 12 15 18 9" }
                },
                IconKind::X => rsx! {
                    line { x1: "18", y1: "6", x2: "6", y2: "18" }
                    line { x1: "6", y1: "6", x2: "18", y2: "18" }
                },
                IconKind::Terminal => rsx! {
                    polyline { points: "4 17 10 11 4 5" }
                    line { x1: "12", y1: "19", x2: "20", y2: "19" }
                },
                IconKind::Cpu => rsx! {
                    rect { x: "4", y: "4", width: "16", height: "16", rx: "2" }
                    rect { x: "9", y: "9", width: "6", height: "6" }
                    path { d: "M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3" }
                },
                IconKind::Wifi => rsx! {
                    path { d: "M5 12.55a11 11 0 0 1 14.08 0" }
                    path { d: "M1.42 9a16 16 0 0 1 21.16 0" }
                    path { d: "M8.53 16.11a6 6 0 0 1 6.95 0" }
                    line { x1: "12", y1: "20", x2: "12.01", y2: "20" }
                },
                IconKind::Power => rsx! {
                    path { d: "M18.36 6.64a9 9 0 1 1-12.73 0" }
                    line { x1: "12", y1: "2", x2: "12", y2: "12" }
                },
                IconKind::Archive => rsx! {
                    polyline { points: "21 8 21 21 3 21 3 8" }
                    rect { x: "1", y: "3", width: "22", height: "5" }
                    line { x1: "10", y1: "12", x2: "14", y2: "12" }
                },
                IconKind::Download => rsx! {
                    path { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }
                    polyline { points: "7 10 12 15 17 10" }
                    line { x1: "12", y1: "15", x2: "12", y2: "3" }
                },
                IconKind::Upload => rsx! {
                    path { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }
                    polyline { points: "17 8 12 3 7 8" }
                    line { x1: "12", y1: "3", x2: "12", y2: "15" }
                },
                IconKind::GitBranch => rsx! {
                    line { x1: "6", y1: "3", x2: "6", y2: "15" }
                    circle { cx: "18", cy: "6", r: "3" }
                    circle { cx: "6", cy: "18", r: "3" }
                    path { d: "M18 9a9 9 0 0 1-9 9" }
                },
                IconKind::Box => rsx! {
                    path { d: "M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" }
                },
                IconKind::Cloud => rsx! {
                    path { d: "M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z" }
                },
                IconKind::TrendingUp => rsx! {
                    polyline { points: "23 6 13.5 15.5 8.5 10.5 1 18" }
                    polyline { points: "17 6 23 6 23 12" }
                },
                IconKind::Calendar => rsx! {
                    rect { x: "3", y: "4", width: "18", height: "18", rx: "2", ry: "2" }
                    line { x1: "16", y1: "2", x2: "16", y2: "6" }
                    line { x1: "8", y1: "2", x2: "8", y2: "6" }
                    line { x1: "3", y1: "10", x2: "21", y2: "10" }
                },
                IconKind::Activity => rsx! {
                    polyline { points: "22 12 18 12 15 21 9 3 6 12 2 12" }
                },
                IconKind::Plus => rsx! {
                    line { x1: "12", y1: "5", x2: "12", y2: "19" }
                    line { x1: "5", y1: "12", x2: "19", y2: "12" }
                },
                IconKind::Filter => rsx! {
                    polygon { points: "22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3" }
                },
                IconKind::Memory => rsx! {
                    rect { x: "2", y: "7", width: "20", height: "10", rx: "2" }
                    line { x1: "6", y1: "17", x2: "6", y2: "20" }
                    line { x1: "10", y1: "17", x2: "10", y2: "20" }
                    line { x1: "14", y1: "17", x2: "14", y2: "20" }
                    line { x1: "18", y1: "17", x2: "18", y2: "20" }
                    line { x1: "6", y1: "11", x2: "6", y2: "13" }
                    line { x1: "10", y1: "11", x2: "10", y2: "13" }
                    line { x1: "14", y1: "11", x2: "14", y2: "13" }
                    line { x1: "18", y1: "11", x2: "18", y2: "13" }
                },
                IconKind::Pin => rsx! {
                    line { x1: "12", y1: "17", x2: "12", y2: "22" }
                    path { d: "M5 17h14v-1.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V6h1a2 2 0 0 0 0-4H8a2 2 0 0 0 0 4h1v4.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24Z" }
                },
                IconKind::Wrench => rsx! {
                    path { d: "M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z" }
                },
                IconKind::Sliders => rsx! {
                    line { x1: "4", y1: "21", x2: "4", y2: "14" }
                    line { x1: "4", y1: "10", x2: "4", y2: "3" }
                    line { x1: "12", y1: "21", x2: "12", y2: "12" }
                    line { x1: "12", y1: "8", x2: "12", y2: "3" }
                    line { x1: "20", y1: "21", x2: "20", y2: "16" }
                    line { x1: "20", y1: "12", x2: "20", y2: "3" }
                    line { x1: "1", y1: "14", x2: "7", y2: "14" }
                    line { x1: "9", y1: "8", x2: "15", y2: "8" }
                    line { x1: "17", y1: "16", x2: "23", y2: "16" }
                },
                IconKind::Network => rsx! {
                    rect { x: "16", y: "16", width: "6", height: "6", rx: "1" }
                    rect { x: "2", y: "16", width: "6", height: "6", rx: "1" }
                    rect { x: "9", y: "2", width: "6", height: "6", rx: "1" }
                    path { d: "M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3" }
                    path { d: "M12 12V8" }
                },
            }
        }
    }
}
