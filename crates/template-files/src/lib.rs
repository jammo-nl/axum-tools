//! Template files in layers: from code, from the binary (feature `embed`) and from disk. A later layer wins, per
//! file. With feature `watch` the directory on disk is reloaded when something changes.
//!
//! This is the shared part of `pdf-templates` and `mail-kit`; it knows nothing about templates themselves.
#![forbid(unsafe_code)]

use arc_swap::ArcSwap;
use std::{
    collections::BTreeMap,
    fmt::Display,
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Name (with `/` between directories) and content.
pub type Files = BTreeMap<String, Vec<u8>>;

#[cfg(feature = "embed")]
#[doc(hidden)]
pub mod __private {
    pub use include_dir;
}

#[cfg(feature = "embed")]
pub use include_dir::Dir;

/// Embeds a template directory in the binary, for `embedded(..)` (feature `embed`).
///
/// ```ignore
/// PdfRenderer::builder().embedded(embed_templates!("$CARGO_MANIFEST_DIR/templates"))
/// ```
#[cfg(feature = "embed")]
#[macro_export]
macro_rules! embed_templates {
    ($path:tt) => {{
        // `include_dir!` refers to the crate by name; this way the user does not need to depend on it.
        use $crate::__private::include_dir::{self, include_dir};
        static DIR: include_dir::Dir<'static> = include_dir!($path);
        &DIR
    }};
}

/// Where the files come from.
#[derive(Default)]
pub struct Sources {
    inline: Files,
    #[cfg(feature = "embed")]
    embedded: Option<&'static include_dir::Dir<'static>>,
    dir: Option<PathBuf>,
    #[cfg(feature = "watch")]
    watch: bool,
}

impl Sources {
    pub fn file(&mut self, name: impl Into<String>, bytes: impl Into<Vec<u8>>) {
        self.inline.insert(name.into(), bytes.into());
    }

    #[cfg(feature = "embed")]
    pub fn embedded(&mut self, dir: &'static include_dir::Dir<'static>) {
        self.embedded = Some(dir);
    }

    /// Must exist when loading.
    pub fn dir(&mut self, dir: impl Into<PathBuf>) {
        self.dir = Some(dir.into());
    }

    #[cfg(feature = "watch")]
    pub fn watch(&mut self, on: bool) {
        self.watch = on;
    }

    /// All layers together. Hidden files (`.git`) and symlinks to directories are skipped.
    pub fn load(&self) -> io::Result<Files> {
        #[allow(unused_mut)]
        let mut files = self.inline.clone();
        #[cfg(feature = "embed")]
        if let Some(dir) = self.embedded {
            add_embedded(dir, &mut files);
        }
        if let Some(dir) = &self.dir {
            add_dir(dir, "", &mut files)?;
        }
        Ok(files)
    }

    /// Loads everything and turns it into something usable with `parse`. On a reload, an error keeps the previous version.
    pub fn live<T, E>(self, parse: impl Fn(Files) -> Result<T, E> + Send + Sync + 'static) -> Result<Live<T>, E>
    where
        T: Send + Sync + 'static,
        E: From<io::Error> + Display,
    {
        let current = Arc::new(ArcSwap::from_pointee(parse(self.load()?)?));
        #[cfg(feature = "watch")]
        let watcher = if self.watch && self.dir.is_some() { Some(Arc::new(watch(self, parse, current.clone())?)) } else { None };
        Ok(Live {
            current,
            #[cfg(feature = "watch")]
            _watcher: watcher,
        })
    }
}

fn name(prefix: &str, file: &str) -> String {
    if prefix.is_empty() { file.to_owned() } else { format!("{prefix}/{file}") }
}

fn add_dir(dir: &Path, prefix: &str, files: &mut Files) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file = entry.file_name();
        let Some(file) = file.to_str().filter(|f| !f.starts_with('.')) else { continue };
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            add_dir(&path, &name(prefix, file), files)?;
        } else if path.is_file() {
            files.insert(name(prefix, file), fs::read(&path)?);
        }
    }
    Ok(())
}

#[cfg(feature = "embed")]
fn add_embedded(dir: &include_dir::Dir<'static>, files: &mut Files) {
    let hidden = |p: &Path| p.components().any(|c| c.as_os_str().to_str().is_none_or(|c| c.starts_with('.')));
    for f in dir.files().filter(|f| !hidden(f.path())) {
        // (with `\` on Windows)
        let parts: Vec<&str> = f.path().components().filter_map(|c| c.as_os_str().to_str()).collect();
        files.insert(parts.join("/"), f.contents().to_vec());
    }
    for d in dir.dirs().filter(|d| !hidden(d.path())) {
        add_embedded(d, files);
    }
}

#[cfg(feature = "watch")]
fn watch<T, E>(
    sources: Sources,
    parse: impl Fn(Files) -> Result<T, E> + Send + Sync + 'static,
    current: Arc<ArcSwap<T>>,
) -> io::Result<notify::RecommendedWatcher>
where
    T: Send + Sync + 'static,
    E: From<io::Error> + Display,
{
    use notify::{Event, EventKind, RecursiveMode, Watcher};
    use std::{sync::mpsc, time::Duration};

    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| match res {
        // Remove and rename too: many editors save that way. Ignore plain reads (access).
        Ok(e) if !matches!(e.kind, EventKind::Access(_)) => {
            let _ = tx.send(());
        }
        Ok(_) => {}
        Err(e) => tracing::error!("template watch error: {e}"),
    })
    .map_err(io::Error::other)?;
    if let Some(dir) = &sources.dir {
        watcher.watch(dir, RecursiveMode::Recursive).map_err(io::Error::other)?;
    }

    // Stops by itself when the watcher (and with it `tx`) is dropped.
    std::thread::spawn(move || {
        while rx.recv().is_ok() {
            while rx.recv_timeout(Duration::from_millis(250)).is_ok() {}
            match sources.load().map_err(E::from).and_then(&parse) {
                Ok(new) => {
                    current.store(Arc::new(new));
                    tracing::info!("templates reloaded");
                }
                Err(e) => tracing::error!("reload failed, keeping previous templates: {e}"),
            }
        }
    });
    Ok(watcher)
}

/// The templates as they are now. Cheap to clone.
pub struct Live<T> {
    current: Arc<ArcSwap<T>>,
    #[cfg(feature = "watch")]
    _watcher: Option<Arc<notify::RecommendedWatcher>>,
}

impl<T> Live<T> {
    pub fn get(&self) -> Arc<T> {
        self.current.load_full()
    }
}

impl<T> Clone for Live<T> {
    fn clone(&self) -> Self {
        Self {
            current: self.current.clone(),
            #[cfg(feature = "watch")]
            _watcher: self._watcher.clone(),
        }
    }
}
