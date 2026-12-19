//! Internationalization (i18n) support backed by gettext `.po` catalogs shared between
//! Slint `@tr(...)` and Rust `tr(...)` / `tr_fmt(...)` (managed by `cargo-warden i18n`).

pub mod catalog;
pub mod language;
pub mod tr;

pub use language::{Language, apply_translation, current_language};
pub use tr::{tr, tr_fmt};
