use std::fmt::{self, Write as _};

use super::{Language, catalog::CATALOG, current_language};

/// Translate an English source literal `msgid` into the currently active UI language.
pub fn tr(msgid: &'static str) -> &'static str {
    tr_lang(msgid, current_language())
}

/// Translate `msgid` explicitly into `lang`.
pub fn tr_lang(msgid: &'static str, lang: Language) -> &'static str {
    match CATALOG.binary_search_by(|entry| entry.msgid.cmp(msgid)) {
        Ok(index) => CATALOG[index].translations[lang.catalog_index()],
        Err(_) => msgid,
    }
}

/// Translate `msgid` and substitute positional `{}` placeholders in the active language.
pub fn tr_fmt(msgid: &'static str, args: &[&dyn fmt::Display]) -> String {
    let template = tr(msgid);
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    for arg in args {
        let Some(index) = rest.find("{}") else { break };
        out.push_str(&rest[..index]);
        let _ = write!(out, "{arg}");
        rest = &rest[index + 2..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::super::language::set_current_language;
    use super::*;

    #[test]
    fn catalog_columns_match_language_variants() {
        assert_eq!(tr_lang("Ready", Language::ZhCn), "就绪");
        assert_eq!(tr_lang("Ready", Language::ZhTw), "就緒");
        assert_eq!(tr_lang("Ready", Language::EnUs), "Ready");
    }

    #[test]
    fn tr_fmt_replaces_placeholders() {
        set_current_language(Language::EnUs);
        assert_eq!(
            tr_fmt("Imported {} files ({} failed)", &[&4, &1]),
            "Imported 4 files (1 failed)"
        );
    }
}
