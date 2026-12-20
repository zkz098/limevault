//! Cryptographically secure random password & Diceware passphrase generator
//! plus local password strength/entropy estimator.

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

/// Options for cryptographically secure random password generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordGenOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordGenOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        }
    }
}

/// Generate a cryptographically random password honoring all enabled character classes.
pub fn generate_password(opts: &PasswordGenOptions) -> String {
    let len = opts.length.clamp(8, 128);
    let mut classes: Vec<&[u8]> = Vec::new();
    if opts.uppercase {
        classes.push(if opts.exclude_ambiguous {
            b"ABCDEFGHJKLMNPQRSTUVWXYZ"
        } else {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        });
    }
    if opts.lowercase {
        classes.push(if opts.exclude_ambiguous {
            b"abcdefghijkmnopqrstuvwxyz"
        } else {
            b"abcdefghijklmnopqrstuvwxyz"
        });
    }
    if opts.digits {
        classes.push(if opts.exclude_ambiguous {
            b"23456789"
        } else {
            b"0123456789"
        });
    }
    if opts.symbols {
        classes.push(b"!@#$%^&*()-_=+[]{}:;,.?");
    }
    if classes.is_empty() {
        classes.push(b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789");
    }

    let pool: Vec<u8> = classes.iter().flat_map(|c| c.iter().copied()).collect();
    let mut chars: Vec<u8> = Vec::with_capacity(len);
    for class in &classes {
        if chars.len() < len {
            chars.push(class[rand_index(class.len())]);
        }
    }
    while chars.len() < len {
        chars.push(pool[rand_index(pool.len())]);
    }
    for i in (1..chars.len()).rev() {
        let j = rand_index(i + 1);
        chars.swap(i, j);
    }
    String::from_utf8(chars).unwrap_or_default()
}

const PASSPHRASE_WORDS: &[&str] = &[
    "acorn",
    "alpine",
    "amber",
    "anchor",
    "apple",
    "arctic",
    "arrow",
    "aspen",
    "atlas",
    "autumn",
    "bamboo",
    "beacon",
    "berry",
    "birch",
    "bison",
    "bloom",
    "breeze",
    "bridge",
    "brook",
    "canyon",
    "cedar",
    "cipher",
    "citrus",
    "cloud",
    "clover",
    "cobalt",
    "comet",
    "copper",
    "coral",
    "crane",
    "crest",
    "crystal",
    "cypress",
    "dawn",
    "delta",
    "desert",
    "dolphin",
    "drift",
    "dune",
    "eagle",
    "echo",
    "ember",
    "emerald",
    "falcon",
    "fern",
    "fjord",
    "flame",
    "flint",
    "forest",
    "frost",
    "galaxy",
    "garden",
    "geyser",
    "glacier",
    "granite",
    "grove",
    "harbor",
    "hazel",
    "horizon",
    "indigo",
    "island",
    "ivory",
    "jade",
    "jasper",
    "jungle",
    "kestrel",
    "lagoon",
    "lantern",
    "laurel",
    "lemon",
    "linden",
    "lotus",
    "lunar",
    "maple",
    "marble",
    "meadow",
    "meteor",
    "mist",
    "monarch",
    "moss",
    "nebula",
    "nectar",
    "oak",
    "oasis",
    "obsidian",
    "ocean",
    "olive",
    "onyx",
    "opal",
    "orbit",
    "orchid",
    "osprey",
    "otter",
    "palm",
    "pebble",
    "pelican",
    "pepper",
    "phoenix",
    "pine",
    "planet",
    "plume",
    "polar",
    "prairie",
    "prism",
    "quartz",
    "raven",
    "reef",
    "ridge",
    "river",
    "robin",
    "ruby",
    "saffron",
    "sage",
    "salmon",
    "sapphire",
    "sequoia",
    "shadow",
    "shell",
    "sierra",
    "silver",
    "skyline",
    "slate",
    "solar",
    "sparrow",
    "spruce",
    "star",
    "stone",
    "storm",
    "stream",
    "summit",
    "sunset",
    "swift",
    "tangerine",
    "thistle",
    "thunder",
    "tiger",
    "timber",
    "topaz",
    "trail",
    "tulip",
    "tundra",
    "valley",
    "velvet",
    "verbena",
    "violet",
    "voyage",
    "walnut",
    "wave",
    "willow",
    "wind",
    "winter",
    "wolf",
    "zenith",
    "zephyr",
];

/// Generate a memorable Diceware-style passphrase (e.g. `4..=10` words).
pub fn generate_passphrase(words: usize, separator: &str) -> String {
    let count = words.clamp(3, 12);
    let sep = if separator.is_empty() { "-" } else { separator };
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        parts.push(PASSPHRASE_WORDS[rand_index(PASSPHRASE_WORDS.len())]);
    }
    parts.join(sep)
}

fn rand_index(bound: usize) -> usize {
    if bound <= 1 {
        return 0;
    }
    let bound_u64 = bound as u64;
    let zone = u64::MAX - (u64::MAX % bound_u64);
    loop {
        let v = OsRng.next_u64();
        if v < zone {
            return (v % bound_u64) as usize;
        }
    }
}

/// Qualitative password strength tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasswordStrength {
    Weak,
    Fair,
    Good,
    Strong,
}

/// Estimate password strength returning `(score_0_to_100, tier)`.
pub fn estimate_password_strength(password: &str) -> (u8, PasswordStrength) {
    let len = password.chars().count();
    if len == 0 {
        return (0, PasswordStrength::Weak);
    }
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_ascii_alphanumeric());

    let mut charset = 0u32;
    if has_lower {
        charset += 26;
    }
    if has_upper {
        charset += 26;
    }
    if has_digit {
        charset += 10;
    }
    if has_symbol {
        charset += 32;
    }
    let entropy = (len as f64) * (charset.max(1) as f64).log2();
    let unique_chars: std::collections::HashSet<char> = password.chars().collect();
    let diversity_penalty = if unique_chars.len() * 3 < len {
        25.0
    } else {
        0.0
    };
    let score = (entropy - diversity_penalty).clamp(0.0, 100.0) as u8;
    let tier = match score {
        0..=34 => PasswordStrength::Weak,
        35..=59 => PasswordStrength::Fair,
        60..=79 => PasswordStrength::Good,
        _ => PasswordStrength::Strong,
    };
    (score, tier)
}
