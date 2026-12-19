use std::sync::atomic::{AtomicU8, Ordering};

/// Supported UI languages (column order matches `locales = ["zh_CN", "zh_TW", "en"]` in `warden.toml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Language {
    #[default]
    ZhCn = 0,
    ZhTw = 1,
    EnUs = 2,
}

static ACTIVE_LANG: AtomicU8 = AtomicU8::new(0);

impl Language {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            0 => Self::ZhCn,
            1 => Self::ZhTw,
            _ => Self::EnUs,
        }
    }

    pub fn to_index(self) -> i32 {
        self as i32
    }

    /// Detect initial UI language from OS locale.
    pub fn detect_system() -> Self {
        if let Some(locale) = sys_locale::get_locale() {
            let loc = locale.to_lowercase();
            if loc.starts_with("zh") {
                if loc.contains("tw")
                    || loc.contains("hk")
                    || loc.contains("mo")
                    || loc.contains("hant")
                {
                    return Self::ZhTw;
                }
                return Self::ZhCn;
            }
        }
        Self::EnUs
    }

    /// Directory name under `crates/vault-desktop/lang/`.
    pub fn as_code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh_CN",
            Self::ZhTw => "zh_TW",
            Self::EnUs => "en",
        }
    }

    pub(crate) fn catalog_index(self) -> usize {
        self as usize
    }
}

pub fn current_language() -> Language {
    Language::from_index(ACTIVE_LANG.load(Ordering::Relaxed) as i32)
}

pub fn set_current_language(lang: Language) {
    ACTIVE_LANG.store(lang as u8, Ordering::Relaxed);
}

/// Activate the bundled Slint translation catalog and update the Rust-side active language.
pub fn apply_translation(lang: Language) {
    set_current_language(lang);
    let _ = slint::select_bundled_translation(lang.as_code());
}
