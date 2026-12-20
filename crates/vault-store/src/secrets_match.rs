//! Origin, domain, and Android package matching for Password Autofill services.

use crate::{SecretEntry, StoreError, Vault};

/// Extract a lowercase normalized hostname from a URL, origin, or bare domain.
///
/// Examples:
/// - `https://Login.GitHub.com:443/session` -> `Some("login.github.com")`
/// - `androidapp://com.github.android` -> `None` (handled by `extract_android_package`)
/// - `github.com` -> `Some("github.com")`
pub fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.starts_with("androidapp://") {
        return None;
    }
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed.as_str());
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .map(|s| s.trim_start_matches('['))
            .unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    let host = host.trim_matches('.');
    if host.is_empty() || host.contains(char::is_whitespace) {
        None
    } else {
        Some(host.to_string())
    }
}

/// Extract an Android package name from `androidapp://<pkg>` or a reverse-DNS package string.
pub fn extract_android_package(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(pkg) = trimmed.strip_prefix("androidapp://") {
        let clean = pkg.split(['/', '?', '#']).next().unwrap_or_default().trim();
        return (!clean.is_empty()).then(|| clean.to_string());
    }
    None
}

/// Compute a lightweight registrable base domain (eTLD+1 approximation) for subdomain matching.
///
/// Handles common two-part public suffixes (`.co.uk`, `.com.cn`, `.com.au`, `.co.jp`, `.org.uk`).
pub fn base_domain(host: &str) -> &str {
    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return host;
    }
    let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    let is_two_part_tld = matches!(
        last_two.as_str(),
        "co.uk"
            | "org.uk"
            | "ac.uk"
            | "com.cn"
            | "net.cn"
            | "org.cn"
            | "gov.cn"
            | "com.au"
            | "co.jp"
            | "co.kr"
            | "com.hk"
            | "com.tw"
            | "com.sg"
            | "com.br"
    );
    let keep = if is_two_part_tld && parts.len() >= 3 {
        3
    } else {
        2
    };
    let start_idx = parts.len() - keep;
    let byte_offset: usize = parts[..start_idx].iter().map(|p| p.len() + 1).sum();
    host.get(byte_offset..).unwrap_or(host)
}

fn score_entry_for_origin(
    entry: &SecretEntry,
    query_host: Option<&str>,
    query_pkg: Option<&str>,
) -> u8 {
    let mut best = 0u8;
    for raw_url in &entry.urls {
        if let Some(qpkg) = query_pkg
            && let Some(epkg) = extract_android_package(raw_url)
            && epkg == qpkg
        {
            return 100;
        }
        if let Some(qhost) = query_host
            && let Some(ehost) = normalize_host(raw_url)
        {
            if ehost == qhost {
                best = best.max(95);
            } else if base_domain(&ehost) == base_domain(qhost) {
                best = best.max(80);
            }
        }
    }
    // Heuristic fallback for Android apps without an explicit `androidapp://` URI:
    // e.g. `com.github.android` matching an entry whose domain contains `github`
    if best == 0
        && let Some(qpkg) = query_pkg
    {
        let pkg_tokens: Vec<&str> = qpkg
            .split('.')
            .filter(|t| {
                t.len() >= 3
                    && !matches!(
                        *t,
                        "com" | "org" | "net" | "app" | "android" | "mobile" | "client"
                    )
            })
            .collect();
        for token in pkg_tokens {
            if entry.urls.iter().any(|u| {
                normalize_host(u)
                    .map(|h| base_domain(&h).split('.').next() == Some(token))
                    .unwrap_or(false)
            }) {
                best = best.max(60);
            } else if entry.title.to_ascii_lowercase().contains(token) {
                best = best.max(40);
            }
        }
    }
    best
}

impl Vault {
    /// Find non-trashed secrets matching a web origin/URL (`https://github.com/login`)
    /// or an Android app identifier (`androidapp://com.github.android`).
    /// Results are ranked by match specificity (exact > subdomain > heuristic), then title.
    pub fn find_secrets_for_origin(&self, origin: &str) -> Result<Vec<SecretEntry>, StoreError> {
        let query_pkg = extract_android_package(origin);
        let query_host = normalize_host(origin);
        self.match_autofill_secrets(query_host.as_deref(), query_pkg.as_deref())
    }

    /// Find non-trashed secrets for an OS autofill request supplying a web domain and/or
    /// Android package name (without `androidapp://` prefix).
    pub fn match_autofill_secrets(
        &self,
        web_domain: Option<&str>,
        android_package: Option<&str>,
    ) -> Result<Vec<SecretEntry>, StoreError> {
        let qhost = web_domain.and_then(normalize_host);
        let qpkg = android_package
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .map(|p| p.strip_prefix("androidapp://").unwrap_or(&p).to_string());

        if qhost.is_none() && qpkg.is_none() {
            return Ok(Vec::new());
        }

        let mut scored: Vec<(u8, SecretEntry)> = self
            .list_secrets(false)?
            .into_iter()
            .filter_map(|entry| {
                let score = score_entry_for_origin(&entry, qhost.as_deref(), qpkg.as_deref());
                (score > 0).then_some((score, entry))
            })
            .collect();

        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.favorite.cmp(&a.1.favorite))
                .then_with(|| a.1.title.to_lowercase().cmp(&b.1.title.to_lowercase()))
        });

        Ok(scored.into_iter().map(|(_, e)| e).collect())
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use vault_crypto::Argon2Params;

    use super::*;

    #[test]
    fn host_and_base_domain_normalization_works() {
        assert_eq!(
            normalize_host("https://Login.GitHub.com:443/session"),
            Some("login.github.com".into())
        );
        assert_eq!(base_domain("login.github.com"), "github.com");
        assert_eq!(base_domain("mail.example.co.uk"), "example.co.uk");
        assert_eq!(
            extract_android_package("androidapp://com.github.android"),
            Some("com.github.android".into())
        );
    }

    #[test]
    fn autofill_matching_ranks_exact_subdomain_and_android_package() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"match-pw", Argon2Params::fast_for_tests()).unwrap();

        let mut exact = SecretEntry::new_login("GitHub Login", "alice", "pw1");
        exact.urls = vec!["https://login.github.com".into()];
        vault.upsert_secret(exact).unwrap();

        let mut root = SecretEntry::new_login("GitHub Root", "bob", "pw2");
        root.urls = vec!["https://github.com".into()];
        vault.upsert_secret(root).unwrap();

        let mut app = SecretEntry::new_login("GitHub Mobile", "carol", "pw3");
        app.urls = vec!["androidapp://com.github.android".into()];
        vault.upsert_secret(app).unwrap();

        let web_matches = vault
            .find_secrets_for_origin("https://login.github.com/oauth")
            .unwrap();
        assert_eq!(web_matches.len(), 2);
        assert_eq!(web_matches[0].title, "GitHub Login");
        assert_eq!(web_matches[1].title, "GitHub Root");

        let android_matches = vault
            .match_autofill_secrets(None, Some("com.github.android"))
            .unwrap();
        assert!(!android_matches.is_empty());
        assert_eq!(android_matches[0].title, "GitHub Mobile");
    }
}
