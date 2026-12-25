//! The settings of an app, from the environment, declared in one place with [`settings!`](crate::settings!).
//!
//! The declaration is also in the compiled program as text. A tool that runs the program (jambox) finds it there with
//! [`read`], without starting it: it can show a form, and tell what is missing before it switches to a new version.

use std::{collections::BTreeSet, fmt::Display, path::PathBuf, str::FromStr};

/// What is wrong, all of it at once.
#[derive(Debug, thiserror::Error)]
#[error("settings: {}", .0.join("; "))]
pub struct SettingsError(pub Vec<String>);

/// Declares a struct with settings. The name of the variable is that of the field in capitals (`smtp_url`: `SMTP_URL`),
/// and the doc comment is the explanation people see.
///
/// ```
/// axum_tools::settings! {
///     pub struct Settings {
///         /// The mail server, such as smtps://user:password@host. Empty: no mail
///         smtp_url: Option<String>, secret;
///         /// The first administrator
///         admin_email: String;
///         /// Pictures converted at the same time
///         image_jobs: usize = 2;
///     }
/// }
/// # let _ = |s: Settings| (s.smtp_url, s.admin_email, s.image_jobs);
/// ```
///
/// - `Option<..>`: may be absent. A default (a literal): used when absent. Neither: required.
/// - `secret`: tools do not show the value.
/// - A type is anything with `FromStr`, except `bool`, which takes `true` and `false`.
/// - An empty variable counts as absent.
#[macro_export]
macro_rules! settings {
    ($(#[$meta:meta])* $vis:vis struct $name:ident {
        $($(#[doc = $doc:literal])* $field:ident : $ty:ty $(= $default:literal)? $(, $secret:ident)? ;)*
    }) => {
        $(#[$meta])*
        $vis struct $name { $($(#[doc = $doc])* pub $field: $ty,)* }

        impl $name {
            /// From the environment.
            pub fn from_env() -> ::std::result::Result<Self, $crate::settings::SettingsError> {
                Self::from(|name| ::std::env::var(name).ok())
            }

            /// From anywhere, for tests.
            pub fn from(get: impl Fn(&str) -> Option<String>) -> ::std::result::Result<Self, $crate::settings::SettingsError> {
                #[used]
                static DECLARED: &str = concat!(
                    "\u{1}axum-tools", " settings 1\u{1}",
                    $("\u{1e}", stringify!($field), "\u{1f}", stringify!($ty), "\u{1f}", $("=", $default,)? "\u{1f}", $(stringify!($secret),)? "\u{1f}", $($doc, "\n",)*)*
                    "\u{4}"
                );
                // (used here, so the linker cannot leave it out)
                ::std::hint::black_box(DECLARED);
                $($(const _: () = $crate::settings::is_secret(stringify!($secret));)?)*
                let mut wrong = ::std::vec::Vec::new();
                $(let $field = $crate::settings::load::<$ty>(stringify!($field), &get, None$(.or(Some(concat!($default))))?, &mut wrong);)*
                if !wrong.is_empty() {
                    return Err($crate::settings::SettingsError(wrong));
                }
                Ok(Self { $($field: $field.expect("checked"),)* })
            }
        }
    };
}

#[doc(hidden)]
pub const fn is_secret(word: &str) {
    assert!(matches!(word.as_bytes(), b"secret"), "settings!: after the comma only `secret` is possible");
}

/// The type of a setting.
pub trait Value: Sized {
    /// `None`: it has to be there.
    fn absent() -> Option<Self> {
        None
    }
    fn parse(text: &str) -> Result<Self, String>;
}

macro_rules! values {
    ($($ty:ty)*) => { $(impl Value for $ty {
        fn parse(text: &str) -> Result<Self, String> {
            from_str(text)
        }
    })* };
}
values!(String PathBuf bool u16 u32 u64 usize i32 i64 f64 std::net::SocketAddr);

fn from_str<T: FromStr<Err: Display>>(text: &str) -> Result<T, String> {
    text.parse().map_err(|e: T::Err| e.to_string())
}

impl<T: Value> Value for Option<T> {
    fn absent() -> Option<Self> {
        Some(None)
    }
    fn parse(text: &str) -> Result<Self, String> {
        T::parse(text).map(Some)
    }
}

#[doc(hidden)]
pub fn load<T: Value>(field: &str, get: &impl Fn(&str) -> Option<String>, default: Option<&str>, wrong: &mut Vec<String>) -> Option<T> {
    let name = field.to_uppercase();
    let set = get(&name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    let Some(text) = set.as_deref().or(default) else {
        let absent = T::absent();
        if absent.is_none() {
            wrong.push(format!("{name} is missing"));
        }
        return absent;
    };
    // (not the value itself: it could be a password)
    T::parse(text).map_err(|e| wrong.push(format!("{name}: {e}"))).ok()
}

// ---------------------------------------------------------------- for tools

/// One declared setting, as a tool sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// Of the variable, such as `SMTP_URL`.
    pub name: String,
    pub kind: Kind,
    pub required: bool,
    pub default: Option<String>,
    pub secret: bool,
    /// The doc comment.
    pub about: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Text,
    Number,
    Bool,
}

impl Field {
    /// Would the app accept this value? (For its own types it only knows at the start.)
    pub fn accepts(&self, value: &str) -> bool {
        match self.kind {
            Kind::Text => true,
            Kind::Number => value.parse::<f64>().is_ok(),
            Kind::Bool => value.parse::<bool>().is_ok(),
        }
    }
}

/// Finds the settings in a compiled program. `None`: it has none (it does not use [`settings!`](crate::settings!)).
/// The program can be anything: what is not understood is left out.
pub fn read(program: &[u8]) -> Option<Vec<Field>> {
    // (put together here, or this function would find itself)
    let start = ["\u{1}axum-tools", "settings 1\u{1}"].join(" ");
    let mut found: Option<Vec<Field>> = None;
    let mut seen = BTreeSet::new();
    let mut rest = program;
    while let Some(at) = find(rest, start.as_bytes()) {
        rest = &rest[at + start.len()..];
        let Some(end) = rest.iter().position(|b| *b == 4) else { break };
        let Ok(text) = std::str::from_utf8(&rest[..end]) else { continue };
        let fields = text.split('\u{1e}').filter_map(field).filter(|f| seen.insert(f.name.clone()));
        found.get_or_insert_default().extend(fields);
    }
    found
}

fn find(all: &[u8], what: &[u8]) -> Option<usize> {
    let first = what[0];
    let mut from = 0;
    while let Some(at) = all[from..].iter().position(|b| *b == first) {
        if all[from + at..].starts_with(what) {
            return Some(from + at);
        }
        from += at + 1;
    }
    None
}

fn field(record: &str) -> Option<Field> {
    let [name, ty, default, secret, about] = record.split('\u{1f}').collect::<Vec<_>>().try_into().ok()?;
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let ty: String = ty.split_whitespace().collect();
    let inner = ty.strip_prefix("Option<").and_then(|t| t.strip_suffix('>'));
    let default = default.strip_prefix('=').map(str::to_owned);
    Some(Field {
        name: name.to_uppercase(),
        kind: match inner.unwrap_or(&ty) {
            "bool" => Kind::Bool,
            "u16" | "u32" | "u64" | "usize" | "i32" | "i64" | "f64" => Kind::Number,
            _ => Kind::Text,
        },
        required: inner.is_none() && default.is_none(),
        default,
        secret: !secret.is_empty(),
        about: about.split_whitespace().collect::<Vec<_>>().join(" "),
    })
}
