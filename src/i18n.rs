//! Interface language. Texts are written in English in the code and looked up in a table
//! for other languages; anything not translated yet stays in English.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum Lang {
    #[default]
    English,
    Thai,
}

impl Lang {
    pub const ALL: [Lang; 2] = [Lang::English, Lang::Thai];

    /// The language's own name, so people can find theirs.
    pub fn label(self) -> &'static str {
        match self {
            Lang::English => "English",
            Lang::Thai => "ไทย (Thai)",
        }
    }
}

static LANG: AtomicU8 = AtomicU8::new(0);

pub fn set(lang: Lang) {
    LANG.store(lang as u8, Ordering::Relaxed);
}

pub fn current() -> Lang {
    match LANG.load(Ordering::Relaxed) {
        1 => Lang::Thai,
        _ => Lang::English,
    }
}

fn thai() -> &'static HashMap<&'static str, &'static str> {
    static MAP: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| crate::i18n_th::TH.iter().copied().collect())
}

/// Translate a fixed text.
pub fn tr(s: &'static str) -> &'static str {
    match current() {
        Lang::English => s,
        Lang::Thai => thai().get(s).copied().unwrap_or(s),
    }
}

/// Translate a text with `{}` placeholders, then fill them in order.
pub fn trf(template: &'static str, args: &[&dyn std::fmt::Display]) -> String {
    let t = tr(template);
    let mut out = String::with_capacity(t.len() + 16);
    let mut it = args.iter();
    let mut rest = t;
    while let Some(i) = rest.find("{}") {
        out.push_str(&rest[..i]);
        if let Some(a) = it.next() {
            out.push_str(&a.to_string());
        }
        rest = &rest[i + 2..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_and_falls_back() {
        set(Lang::Thai);
        assert_ne!(tr("Save"), "Save");
        assert_eq!(tr("no such text, stays English"), "no such text, stays English");
        assert_eq!(trf("{} of {}", &[&1, &"2"]).contains('1'), true);
        set(Lang::English);
        assert_eq!(tr("Save"), "Save");
        assert_eq!(trf("{} of {}", &[&1, &"2"]), "1 of 2");
    }

    /// Every Thai entry must keep the same `{}` placeholders as its English text.
    #[test]
    fn placeholders_match() {
        for (en, th) in crate::i18n_th::TH {
            assert_eq!(en.matches("{}").count(), th.matches("{}").count(), "{en}");
        }
    }
}
