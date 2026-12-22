//! Lightweight Public Suffix List (PSL) registrable-domain matching.
//!
//! Prevents multi-tenant hosting suffixes (`github.io`, `vercel.app`, etc.) and
//! two-part ccTLDs (`co.uk`, `co.nz`, `com.cn`, etc.) from collapsing to a shared
//! base domain across unrelated tenants.

use std::net::IpAddr;

const TWO_PART_PUBLIC_SUFFIXES: &[&str] = &[
    // Country-code second-level domains
    "ac.uk",
    "co.uk",
    "gov.uk",
    "ltd.uk",
    "me.uk",
    "net.uk",
    "org.uk",
    "plc.uk",
    "sch.uk",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "ac.cn",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "ad.jp",
    "ed.jp",
    "go.jp",
    "gr.jp",
    "co.kr",
    "ne.kr",
    "or.kr",
    "go.kr",
    "re.kr",
    "com.hk",
    "org.hk",
    "net.hk",
    "edu.hk",
    "gov.hk",
    "com.tw",
    "org.tw",
    "net.tw",
    "edu.tw",
    "gov.tw",
    "com.sg",
    "org.sg",
    "net.sg",
    "edu.sg",
    "gov.sg",
    "com.br",
    "org.br",
    "net.br",
    "gov.br",
    "co.nz",
    "net.nz",
    "org.nz",
    "govt.nz",
    "ac.nz",
    "co.in",
    "net.in",
    "org.in",
    "gen.in",
    "firm.in",
    "ind.in",
    "gov.in",
    "ac.in",
    "co.za",
    "org.za",
    "net.za",
    "gov.za",
    "ac.za",
    "com.mx",
    "org.mx",
    "net.mx",
    "gob.mx",
    "edu.mx",
    "com.ar",
    "org.ar",
    "net.ar",
    "gov.ar",
    "com.tr",
    "org.tr",
    "net.tr",
    "gov.tr",
    "com.my",
    "org.my",
    "net.my",
    "gov.my",
    "com.ph",
    "org.ph",
    "net.ph",
    "gov.ph",
    "com.vn",
    "org.vn",
    "net.vn",
    "gov.vn",
    "co.id",
    "or.id",
    "web.id",
    "go.id",
    "co.il",
    "org.il",
    "net.il",
    "ac.il",
    "gov.il",
    "co.th",
    "in.th",
    "or.th",
    "ac.th",
    "go.th",
    "com.es",
    "nom.es",
    "org.es",
    "co.ke",
    "or.ke",
    "co.ug",
    "com.ng",
    "org.ng",
    "com.eg",
    "com.pk",
    "com.bd",
    "com.pe",
    "com.co",
    "com.uy",
    "com.ve",
    "com.ec",
    "com.sa",
    "com.ua",
    "com.pl",
    "waw.pl",
    // Multi-tenant hosting / PaaS / cloud suffixes
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "r2.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "fly.dev",
    "onrender.com",
    "firebaseapp.com",
    "web.app",
    "blogspot.com",
    "wordpress.com",
    "tumblr.com",
    "notion.site",
    "myshopify.com",
    "deno.dev",
    "railway.app",
    "pythonanywhere.com",
    "glitch.me",
    "repl.co",
    "bitbucket.io",
    "surge.sh",
];

const THREE_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "s3.amazonaws.com",
    "s3-website.amazonaws.com",
    "compute.amazonaws.com",
    "execute-api.amazonaws.com",
    "cloudapp.azure.com",
];

/// Returns `true` if `host` is an IPv4 or IPv6 literal (with or without brackets).
pub fn is_ip_literal(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<IpAddr>().is_ok()
}

/// Compute the registrable base domain (eTLD+1) for a normalized lowercase hostname.
///
/// IP literals and bare public suffixes are returned unchanged so unrelated tenants or
/// IP addresses never collapse onto the same base domain.
pub fn registrable_domain(host: &str) -> &str {
    if is_ip_literal(host) {
        return host;
    }
    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return host;
    }

    let last_three = format!(
        "{}.{}.{}",
        parts[parts.len() - 3],
        parts[parts.len() - 2],
        parts[parts.len() - 1]
    );
    let keep = if THREE_PART_PUBLIC_SUFFIXES.contains(&last_three.as_str()) {
        if parts.len() >= 4 { 4 } else { return host }
    } else {
        let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        if TWO_PART_PUBLIC_SUFFIXES.contains(&last_two.as_str()) {
            3
        } else {
            2
        }
    };

    let start_idx = parts.len() - keep;
    let byte_offset: usize = parts[..start_idx].iter().map(|p| p.len() + 1).sum();
    host.get(byte_offset..).unwrap_or(host)
}
