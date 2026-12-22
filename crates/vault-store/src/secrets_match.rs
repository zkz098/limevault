//! Origin, domain, and Android package matching for Password Autofill services.

use url::Url;

use crate::{
    SecretEntry, StoreError, Vault,
    psl::{is_ip_literal, registrable_domain},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OriginScheme {
    Https,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedOrigin {
    scheme: OriginScheme,
    host: String,
    is_ip: bool,
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn parse_web_origin(raw: &str) -> Option<ParsedOrigin> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("androidapp://") {
        return None;
    }

    let candidate = if lower.contains("://") {
        trimmed.to_string()
    } else if matches!(
        lower.split(':').next(),
        Some("javascript" | "data" | "file" | "blob" | "about" | "vbscript" | "intent")
    ) {
        return None;
    } else {
        format!("https://{trimmed}")
    };

    let parsed = Url::parse(&candidate).ok()?;
    let scheme = match parsed.scheme() {
        "https" => OriginScheme::Https,
        "http" => OriginScheme::Http,
        _ => return None,
    };

    let host_raw = parsed.host_str()?.trim_matches('.').to_ascii_lowercase();
    let host = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() || host.contains(char::is_whitespace) || host.contains('\\') {
        return None;
    }
    let is_ip = is_ip_literal(&host);
    Some(ParsedOrigin {
        scheme,
        host,
        is_ip,
    })
}

/// Extract a lowercase normalized hostname from a URL, origin, or bare domain.
pub fn normalize_host(raw: &str) -> Option<String> {
    parse_web_origin(raw).map(|o| o.host)
}

/// Extract an Android package name from `androidapp://<pkg>`.
pub fn extract_android_package(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let pkg = trimmed.strip_prefix("androidapp://")?;
    let clean = pkg.split(['/', '?', '#']).next().unwrap_or_default().trim();
    if clean.is_empty()
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(clean.to_string())
}

/// Compute the registrable base domain (eTLD+1) for subdomain matching.
pub fn base_domain(host: &str) -> &str {
    registrable_domain(host)
}

fn schemes_compatible(query: &ParsedOrigin, entry: &ParsedOrigin) -> bool {
    match (query.scheme, entry.scheme) {
        // HTTPS page can match stored HTTPS or legacy HTTP entries
        (OriginScheme::Https, _) => true,
        // Plaintext HTTP may match loopback or entries explicitly saved as HTTP
        (OriginScheme::Http, OriginScheme::Http) => true,
        (OriginScheme::Http, OriginScheme::Https) => is_loopback_host(&query.host),
    }
}

fn score_entry_for_origin(
    entry: &SecretEntry,
    query: Option<&ParsedOrigin>,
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
        if let Some(q) = query
            && let Some(e) = parse_web_origin(raw_url)
        {
            if !schemes_compatible(q, &e) {
                continue;
            }
            if e.host == q.host {
                best = best.max(95);
            } else if !q.is_ip
                && !e.is_ip
                && base_domain(&e.host) == base_domain(&q.host)
                && base_domain(&q.host).contains('.')
            {
                best = best.max(80);
            }
        }
    }
    best
}

/// Pure in-memory matching helper exposed for fuzz testing origin/PSL/downgrade invariants.
pub fn score_origin_for_fuzz(
    entry_url: &str,
    query_origin: &str,
    query_android_pkg: Option<&str>,
) -> u8 {
    let entry = SecretEntry {
        urls: vec![entry_url.to_string()],
        ..SecretEntry::new_login("", "", "")
    };
    let parsed_query = parse_web_origin(query_origin);
    score_entry_for_origin(&entry, parsed_query.as_ref(), query_android_pkg)
}

impl Vault {
    /// Find non-trashed secrets matching a web origin/URL (`https://github.com/login`)
    /// or an Android app identifier (`androidapp://com.github.android`).
    /// Results are ranked by match specificity (exact > subdomain), then title.
    pub fn find_secrets_for_origin(&self, origin: &str) -> Result<Vec<SecretEntry>, StoreError> {
        let query_pkg = extract_android_package(origin);
        let query_origin = parse_web_origin(origin);
        self.match_autofill_parsed(query_origin.as_ref(), query_pkg.as_deref())
    }

    /// Find non-trashed secrets for an OS autofill request supplying a web origin/domain
    /// and/or Android package name (without `androidapp://` prefix).
    pub fn match_autofill_secrets(
        &self,
        web_domain: Option<&str>,
        android_package: Option<&str>,
    ) -> Result<Vec<SecretEntry>, StoreError> {
        let query_origin = web_domain.and_then(parse_web_origin);
        let query_pkg = android_package
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .map(|p| p.strip_prefix("androidapp://").unwrap_or(&p).to_string())
            .filter(|p| {
                p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
            });
        self.match_autofill_parsed(query_origin.as_ref(), query_pkg.as_deref())
    }

    fn match_autofill_parsed(
        &self,
        query_origin: Option<&ParsedOrigin>,
        query_pkg: Option<&str>,
    ) -> Result<Vec<SecretEntry>, StoreError> {
        if query_origin.is_none() && query_pkg.is_none() {
            return Ok(Vec::new());
        }

        let mut scored: Vec<(u8, SecretEntry)> = self
            .list_secrets(false)?
            .into_iter()
            .filter_map(|entry| {
                let score = score_entry_for_origin(&entry, query_origin, query_pkg);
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
        assert_eq!(
            normalize_host(r"https://attacker.com\@github.com"),
            Some("attacker.com".into())
        );
        assert_eq!(normalize_host("javascript://github.com/alert(1)"), None);
        assert_eq!(base_domain("login.github.com"), "github.com");
        assert_eq!(base_domain("mail.example.co.uk"), "example.co.uk");
        assert_eq!(base_domain("evil.github.io"), "evil.github.io");
        assert_eq!(base_domain("10.0.1.10"), "10.0.1.10");
        assert_eq!(
            extract_android_package("androidapp://com.github.android"),
            Some("com.github.android".into())
        );
    }

    #[test]
    fn autofill_matching_blocks_downgrade_psl_backslash_and_pkg_spoofing() {
        let dir = tempdir().unwrap();
        let (vault, _) =
            Vault::init(dir.path(), b"match-pw", Argon2Params::fast_for_tests()).unwrap();

        let mut gh = SecretEntry::new_login("GitHub", "alice", "pw1");
        gh.urls = vec!["https://github.com".into()];
        vault.upsert_secret(gh).unwrap();

        let mut pages = SecretEntry::new_login("Victim Pages", "bob", "pw2");
        pages.urls = vec!["https://victim.github.io".into()];
        vault.upsert_secret(pages).unwrap();

        let mut ip_entry = SecretEntry::new_login("NAS", "admin", "pw3");
        ip_entry.urls = vec!["https://10.0.1.10".into()];
        vault.upsert_secret(ip_entry).unwrap();

        let mut app = SecretEntry::new_login("GitHub Mobile", "carol", "pw4");
        app.urls = vec!["androidapp://com.github.android".into()];
        vault.upsert_secret(app).unwrap();

        // Backslash confusion blocked
        assert!(
            vault
                .find_secrets_for_origin(r"https://attacker.com\@github.com")
                .unwrap()
                .is_empty()
        );
        // HTTP downgrade blocked for HTTPS credentials
        assert!(
            vault
                .find_secrets_for_origin("http://github.com/login")
                .unwrap()
                .is_empty()
        );
        // Multi-tenant PSL isolation
        assert!(
            vault
                .find_secrets_for_origin("https://evil.github.io")
                .unwrap()
                .is_empty()
        );
        // IP literal isolation
        assert!(
            vault
                .find_secrets_for_origin("https://192.168.1.10")
                .unwrap()
                .is_empty()
        );
        // Malicious Android package name heuristic blocked
        assert!(
            vault
                .match_autofill_secrets(None, Some("com.evil.github"))
                .unwrap()
                .is_empty()
        );
        // Explicit androidapp:// exact match still works
        let exact_app = vault
            .match_autofill_secrets(None, Some("com.github.android"))
            .unwrap();
        assert_eq!(exact_app.len(), 1);
        assert_eq!(exact_app[0].title, "GitHub Mobile");
    }
}
