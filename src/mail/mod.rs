//! E-mails from templates ([Jinja](https://docs.rs/minijinja)): subject, text version and HTML. Send them with the
//! feature `mail-smtp` (module `smtp`) or with your own mailer.
//!
//! A mail is `<name>.txt` with, if you like, `<name>.html` next to it. The text file starts with the subject:
//!
//! ```text
//! Subject: Welcome to {{ globals.site }}
//!
//! Dear {{ name }},
//! ```
//!
//! - The fields of your struct are available as they are, the values from [`MailBuilder::global`] under `globals`.
//! - In `.html` values are escaped; in the text and subject they are not, because there is no markup. Never use `|safe`
//!   for user input.
//! - A missing field is an error.
//! - `{% extends "layout.html" %}`, `{% include %}` and subdirectories work as you would expect.
//! - CSS from `<style>` is moved into the elements themselves, because many mail clients drop `<style>`. Only what cannot go
//!   into an element (`@media`) stays in `<style>`.
//! - `<img src="cid:logo.png">` refers to an image (PNG, JPEG, GIF) from the template directory; you get it in [`Mail::images`].
//!   Mail clients do not show SVG.

use std::{path::PathBuf, sync::Arc};

use css_inline::{CssInliner, KeepUninlinedCss, TagHandling};
use minijinja::{AutoEscape, Environment, UndefinedBehavior};
use serde::Serialize;
use serde_json::{Map, Value};
use crate::templates::{Files, Live, Sources};

pub use minijinja;
#[cfg(feature = "embed")]
pub use crate::{embed_templates, templates::Dir};

#[cfg(feature = "mail-queue")]
pub mod queue;
#[cfg(feature = "mail-smtp")]
pub mod smtp;

const SUBJECT: &str = "Subject:";

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
    /// With file and line, and the cause.
    #[error("template: {0}")]
    Template(String),
    #[error("mail template not found: {0}")]
    NotFound(String),
    #[error("{0}.txt has to begin with a line `Subject: ...`")]
    NoSubject(String),
    #[error("template data: {0}")]
    Data(#[from] serde_json::Error),
    #[error("css: {0}")]
    Css(#[from] css_inline::InlineError),
}

impl From<minijinja::Error> for MailError {
    fn from(e: minijinja::Error) -> Self {
        // The cause of an error in an include or a parent template is underneath.
        let mut text = e.to_string();
        let mut below = std::error::Error::source(&e);
        while let Some(e) = below {
            text.push_str(&format!(": {e}"));
            below = e.source();
        }
        Self::Template(text)
    }
}

/// Ties a data struct to a mail.
///
/// ```ignore
/// impl MailTemplate for Welcome { const NAME: &'static str = "welcome"; }   // welcome.txt and welcome.html
/// ```
pub trait MailTemplate: Serialize {
    const NAME: &'static str;
}

/// A mail, without a sender and recipient yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mail {
    /// Always a single line.
    pub subject: String,
    pub text: String,
    pub html: Option<String>,
    /// The images that appear in `html`.
    pub images: Vec<MailImage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailImage {
    /// The `Content-ID`: `logo.png` for `cid:logo.png`.
    pub cid: String,
    pub mime: &'static str,
    pub bytes: Arc<[u8]>,
}

type Configure = Box<dyn Fn(&mut Environment<'static>) + Send + Sync>;

#[derive(Default)]
pub struct MailBuilder {
    sources: Sources,
    required: Vec<&'static str>,
    globals: Map<String, Value>,
    configure: Vec<Configure>,
}

impl MailBuilder {
    /// Template directory on disk. Must exist.
    pub fn template_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.sources.dir(dir);
        self
    }

    /// Template directory embedded in the binary at compile time (feature `embed`).
    /// Combine with [`Self::template_dir`] to override individual files from disk.
    #[cfg(feature = "embed")]
    pub fn embedded(mut self, dir: &'static crate::templates::Dir<'static>) -> Self {
        self.sources.embedded(dir);
        self
    }

    /// File from code: `welcome.txt`, `layout.html`, `logo.png`.
    pub fn file(mut self, name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        self.sources.file(name, bytes);
        self
    }

    /// Makes `build` (and every reload) fail if the mail of `T` is missing or has no subject.
    pub fn require<T: MailTemplate>(mut self) -> Self {
        self.required.push(T::NAME);
        self
    }

    /// Value available in every mail as `{{ globals.<key> }}`.
    pub fn global(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.globals.insert(key.into(), value.into());
        self
    }

    /// Your own filters and functions, for amounts or translations, for example.
    pub fn configure(mut self, f: impl Fn(&mut Environment<'static>) + Send + Sync + 'static) -> Self {
        self.configure.push(Box::new(f));
        self
    }

    /// Reload when the template directory changes. A broken change keeps the previous version.
    #[cfg(feature = "watch")]
    pub fn watch(mut self, enabled: bool) -> Self {
        self.sources.watch(enabled);
        self
    }

    pub fn build(self) -> Result<MailRenderer, MailError> {
        let (required, configure) = (self.required, self.configure);
        Ok(MailRenderer { loaded: self.sources.live(move |files| Loaded::new(files, &required, &configure))?, globals: Arc::new(self.globals) })
    }
}

struct Loaded {
    env: Environment<'static>,
    images: Vec<MailImage>,
}

/// The name under which the subject of a mail lives in the environment.
fn subject_of(name: &str) -> String {
    format!("{name}.txt#subject")
}

impl Loaded {
    fn new(files: Files, required: &[&'static str], configure: &[Configure]) -> Result<Self, MailError> {
        let mut env = Environment::new();
        env.set_undefined_behavior(UndefinedBehavior::Strict);
        env.set_auto_escape_callback(|name| if name.ends_with(".html") { AutoEscape::Html } else { AutoEscape::None });
        for f in configure {
            f(&mut env);
        }
        let mut images = Vec::new();
        for (name, bytes) in files {
            let mime = match name.rsplit('.').next().unwrap_or_default().to_ascii_lowercase().as_str() {
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "gif" => "image/gif",
                "txt" | "html" | "css" => "",
                _ => continue,
            };
            if !mime.is_empty() {
                images.push(MailImage { cid: name, mime, bytes: bytes.into() });
                continue;
            }
            let text = String::from_utf8(bytes).map_err(|_| MailError::Template(format!("{name} is not valid UTF-8")))?.replace("\r\n", "\n");
            // The subject separately: that way a value with a newline can never end up in the text or the headers.
            if let Some((mail, rest)) = name.strip_suffix(".txt").zip(text.strip_prefix(SUBJECT)) {
                let (subject, body) = rest.split_once('\n').unwrap_or((rest, ""));
                env.add_template_owned(subject_of(mail), subject.to_owned())?;
                // Line numbers in an error stay correct.
                env.add_template_owned(name.clone(), format!("{{# #}}\n{body}"))?;
            } else {
                env.add_template_owned(name, text)?;
            }
        }
        let loaded = Self { env, images };
        for name in required {
            loaded.subject(name)?;
        }
        Ok(loaded)
    }

    fn subject(&self, name: &str) -> Result<minijinja::Template<'_, '_>, MailError> {
        self.env.get_template(&subject_of(name)).map_err(|_| match self.env.get_template(&format!("{name}.txt")) {
            Ok(_) => MailError::NoSubject(name.to_owned()),
            Err(_) => MailError::NotFound(name.to_owned()),
        })
    }
}

/// Cheap to clone; put it in your app state.
#[derive(Clone)]
pub struct MailRenderer {
    loaded: Live<Loaded>,
    globals: Arc<Map<String, Value>>,
}

impl MailRenderer {
    pub fn builder() -> MailBuilder {
        MailBuilder::default()
    }

    pub fn render<T: MailTemplate>(&self, data: &T) -> Result<Mail, MailError> {
        self.render_named(T::NAME, data)
    }

    /// For mails whose name is only known at runtime.
    pub fn render_named(&self, name: &str, data: &impl Serialize) -> Result<Mail, MailError> {
        let loaded = self.loaded.get();
        let mut value = serde_json::to_value(data)?;
        if value.is_null() {
            value = Value::Object(Map::new());
        }
        if let Some(obj) = value.as_object_mut() {
            obj.insert("globals".into(), Value::Object((*self.globals).clone()));
        }

        let value = minijinja::Value::from(minijinja::value::Serde(&value));

        let subject = loaded.subject(name)?.render(&value)?;
        let subject = subject.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
        let text = loaded.env.get_template(&format!("{name}.txt"))?.render(&value)?;
        let html = match loaded.env.get_template(&format!("{name}.html")) {
            Ok(t) => Some(inline(&t.render(&value)?)?),
            Err(e) if e.kind() == minijinja::ErrorKind::TemplateNotFound => None,
            Err(e) => return Err(e.into()),
        };
        let images = html.as_deref().map_or(Vec::new(), |h| loaded.images.iter().filter(|i| h.contains(&format!("cid:{}\"", i.cid))).cloned().collect());
        Ok(Mail { subject, text: format!("{}\n", text.trim()), html, images })
    }
}

fn inline(html: &str) -> Result<String, css_inline::InlineError> {
    CssInliner::options()
        .style_tags(TagHandling::Inline)
        // Nothing is ever fetched, from disk or the internet.
        .link_tags(TagHandling::Remove)
        .keep_uninlined_css(KeepUninlinedCss::AtRules)
        .build()
        .inline(html)
}
