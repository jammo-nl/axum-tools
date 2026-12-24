use std::{fs, path::PathBuf, sync::Arc};

use serde::Serialize;
use serde_json::{Map, Value};
use crate::templates::{Live, Sources};
use tokio::sync::Semaphore;
use typst::{
    foundations::Bytes,
    text::{Font, FontInfo},
};
use typst_kit::fonts::FontStore;

use crate::pdf::{world::Templates, PdfError};

/// Ties a data struct to a template.
///
/// ```ignore
/// impl PdfTemplate for Invoice { const NAME: &'static str = "invoice"; }   // invoice.typ
/// ```
pub trait PdfTemplate: Serialize {
    const NAME: &'static str;
}

#[derive(Default)]
pub struct PdfBuilder {
    sources: Sources,
    required: Vec<&'static str>,
    globals: Map<String, Value>,
    fonts: Vec<Vec<u8>>,
    font_files: Vec<PathBuf>,
    #[cfg(feature = "pdf-system-fonts")]
    system_fonts: bool,
    max_concurrency: Option<usize>,
}

impl PdfBuilder {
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

    /// Template from code: `name` without `.typ`.
    pub fn template(mut self, name: impl AsRef<str>, source: impl Into<String>) -> Self {
        self.sources.file(format!("{}.typ", name.as_ref()), source.into());
        self
    }

    /// Another file from code, such as a logo (`include_bytes!`) for `#image("logo.svg")`.
    pub fn file(mut self, name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        self.sources.file(name, bytes);
        self
    }

    /// Makes `build` (and every reload) fail if the template of `T` is missing.
    pub fn require<T: PdfTemplate>(mut self) -> Self {
        self.required.push(T::NAME);
        self
    }

    /// Value every template gets, as `data.globals.<key>`.
    pub fn global(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.globals.insert(key.into(), value.into());
        self
    }

    /// Font (TTF, OTF or TTC). In the template you choose it by name: `#set text(font: "Fira Sans")`.
    pub fn font_bytes(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.fonts.push(bytes.into());
        self
    }

    pub fn font_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.font_files.push(path.into());
        self
    }

    /// Also use the fonts of the server. Off by default, so a PDF looks the same on every server.
    #[cfg(feature = "pdf-system-fonts")]
    pub fn system_fonts(mut self, enabled: bool) -> Self {
        self.system_fonts = enabled;
        self
    }

    /// Maximum number of simultaneous renders (default: the number of cores).
    pub fn max_concurrency(mut self, n: usize) -> Self {
        self.max_concurrency = Some(n.max(1));
        self
    }

    /// Reload when the template directory changes. A broken change keeps the previous version.
    #[cfg(feature = "watch")]
    pub fn watch(mut self, enabled: bool) -> Self {
        self.sources.watch(enabled);
        self
    }

    pub fn build(mut self) -> Result<PdfRenderer, PdfError> {
        for path in &self.font_files {
            self.fonts.push(fs::read(path)?);
        }
        let mut fonts = FontStore::new();
        for (n, bytes) in self.fonts.into_iter().enumerate() {
            let found: Vec<(Font, FontInfo)> = Font::iter(Bytes::new(bytes)).map(|f| (f.clone(), f.info().clone())).collect();
            // Report broken fonts now, not at the first render.
            if found.is_empty() {
                return Err(PdfError::Font(format!("font {} cannot be read", n + 1)));
            }
            fonts.extend(found);
        }
        #[cfg(feature = "pdf-default-fonts")]
        fonts.extend(typst_kit::fonts::embedded());
        #[cfg(feature = "pdf-system-fonts")]
        if self.system_fonts {
            fonts.extend(typst_kit::fonts::system());
        }
        if fonts.font(0).is_none() {
            return Err(PdfError::Font("there is none: add one with font_bytes or font_file".into()));
        }

        let required = self.required;
        let slots = self.max_concurrency.unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get()));
        Ok(PdfRenderer {
            templates: self.sources.live(move |files| Templates::new(files, &required))?,
            globals: Arc::new(self.globals),
            fonts: Arc::new(fonts),
            slots: Arc::new(Semaphore::new(slots)),
        })
    }
}

/// Cheap to clone; put it in your app state.
#[derive(Clone)]
pub struct PdfRenderer {
    templates: Live<Templates>,
    globals: Arc<Map<String, Value>>,
    fonts: Arc<FontStore>,
    slots: Arc<Semaphore>,
}

impl PdfRenderer {
    pub fn builder() -> PdfBuilder {
        PdfBuilder::default()
    }

    /// Renders a typed template. Runs on a blocking thread.
    pub async fn render<T: PdfTemplate>(&self, data: &T) -> Result<Vec<u8>, PdfError> {
        self.render_named(T::NAME, data).await
    }

    /// For templates whose name is only known at runtime.
    pub async fn render_named(&self, name: &str, data: &impl Serialize) -> Result<Vec<u8>, PdfError> {
        let mut value = serde_json::to_value(data)?;
        if let Some(obj) = value.as_object_mut() {
            obj.insert("globals".into(), Value::Object((*self.globals).clone()));
        }
        let data = serde_json::to_vec(&value)?;

        let permit = self.slots.clone().acquire_owned().await.map_err(|e| PdfError::Pdf(e.to_string()))?;
        let (templates, fonts, name) = (self.templates.get(), self.fonts.clone(), name.to_owned());
        // The permit moves into the thread: the limit stays correct even if the client goes away.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            templates.render(&name, data, &fonts)
        })
        .await
        .map_err(|e| PdfError::Pdf(format!("render task failed: {e}")))?
    }
}
