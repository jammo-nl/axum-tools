//! What Typst gets to see: the templates in memory, the data and the fonts. Nothing else.

use std::{collections::HashMap, path::PathBuf, sync::LazyLock};

use crate::templates::Files;
use time::OffsetDateTime;
use typst::{
    diag::{FileError, FileResult, SourceDiagnostic, SourceResult, Warned},
    foundations::{Bytes, Datetime, Duration},
    syntax::{DiagSpan, FileId, RootedPath, Source, VirtualPath, VirtualRoot},
    text::{Font, FontBook},
    utils::LazyHash,
    Library, LibraryExt, World, WorldExt,
};
use typst_kit::fonts::FontStore;
use typst_layout::PagedDocument;
use typst_pdf::PdfOptions;

use crate::pdf::PdfError;

pub const DATA: &str = "data.json";

static LIBRARY: LazyLock<LazyHash<Library>> = LazyLock::new(|| LazyHash::new(Library::default()));

fn id(name: &str) -> Result<FileId, PdfError> {
    let path = VirtualPath::new(name).map_err(|e| PdfError::Template(format!("{name}: {e}")))?;
    Ok(RootedPath::new(VirtualRoot::Project, path).intern())
}

/// The files, ready to use.
pub struct Templates {
    sources: HashMap<FileId, Source>,
    files: HashMap<FileId, Bytes>,
    names: HashMap<String, FileId>,
    data: FileId,
}

impl Templates {
    /// Reads everything; a syntax error in a template is already an error here.
    pub fn new(files: Files, required: &[&'static str]) -> Result<Self, PdfError> {
        let mut t = Self { sources: HashMap::new(), files: HashMap::new(), names: HashMap::new(), data: id(DATA)? };
        let mut wrong = Vec::new();
        for (name, bytes) in files {
            let id = id(&name)?;
            if let Some(stem) = name.strip_suffix(".typ") {
                let text = String::from_utf8(bytes).map_err(|_| PdfError::Template(format!("{name} is not valid UTF-8")))?;
                let source = Source::new(id, text);
                for e in source.root().errors_and_warnings().0 {
                    wrong.push(t.with(&source).say(&e.into()));
                }
                t.names.insert(stem.to_owned(), id);
                t.sources.insert(id, source);
            } else {
                t.files.insert(id, Bytes::new(bytes));
            }
        }
        if !wrong.is_empty() {
            return Err(PdfError::Template(wrong.join("; ")));
        }
        match required.iter().find(|n| !t.names.contains_key(**n)) {
            Some(missing) => Err(PdfError::NotFound((*missing).to_owned())),
            None => Ok(t),
        }
    }

    /// For reporting a syntax error in a file that is not in the list yet.
    fn with<'a>(&'a self, source: &'a Source) -> At<'a> {
        At(source)
    }

    pub fn render(&self, name: &str, data: Vec<u8>, fonts: &FontStore) -> Result<Vec<u8>, PdfError> {
        let main = *self.names.get(name).ok_or_else(|| PdfError::NotFound(name.to_owned()))?;
        let job = Job { templates: self, main, data: Bytes::new(data), fonts, now: OffsetDateTime::now_utc() };
        let Warned { output, warnings } = typst::compile::<PagedDocument>(&job);
        // Such as a font that does not exist: the PDF is made, but not as intended.
        for w in &warnings {
            tracing::warn!(template = name, "{}", job.say(w));
        }
        let pdf = output.and_then(|doc| typst_pdf::pdf(&doc, &PdfOptions::default()));
        // Typst remembers intermediate results for the next time; what has not been used for long may go.
        typst::comemo::evict(20);
        job.check(pdf)
    }
}

struct At<'a>(&'a Source);

impl At<'_> {
    fn say(&self, d: &SourceDiagnostic) -> String {
        let line = range_in(self.0, d).and_then(|at| self.0.lines().byte_to_line(at));
        place(self.0.id(), line, d)
    }
}

/// Where it is in `source`, without a `World`.
fn range_in(source: &Source, d: &SourceDiagnostic) -> Option<usize> {
    match DiagSpan::from(d.span).get() {
        typst::syntax::DiagSpanKind::Number { num, sub_range, .. } => source.range(num, sub_range).map(|r| r.start),
        typst::syntax::DiagSpanKind::Range { range, .. } => Some(range.start),
        _ => None,
    }
}

fn place(file: FileId, line: Option<usize>, d: &SourceDiagnostic) -> String {
    let mut text = format!("{}{}: {}", file.vpath().get_without_slash(), line.map_or(String::new(), |l| format!(":{}", l + 1)), d.message);
    for hint in &d.hints {
        text.push_str(&format!(" ({})", hint.v));
    }
    text
}

/// One PDF.
struct Job<'a> {
    templates: &'a Templates,
    main: FileId,
    data: Bytes,
    fonts: &'a FontStore,
    now: OffsetDateTime,
}

impl Job<'_> {
    fn say(&self, d: &SourceDiagnostic) -> String {
        let Some(file) = d.span.id() else { return d.message.to_string() };
        let line = self.range(d.span).and_then(|r| self.templates.sources.get(&file)?.lines().byte_to_line(r.start));
        place(file, line, d)
    }

    fn check<T>(&self, r: SourceResult<T>) -> Result<T, PdfError> {
        r.map_err(|all| PdfError::Template(all.iter().map(|d| self.say(d)).collect::<Vec<_>>().join("; ")))
    }
}

impl World for Job<'_> {
    fn library(&self) -> &LazyHash<Library> {
        &LIBRARY
    }

    fn book(&self) -> &LazyHash<FontBook> {
        self.fonts.book()
    }

    fn main(&self) -> FileId {
        self.main
    }

    fn source(&self, id: FileId) -> FileResult<Source> {
        match self.templates.sources.get(&id) {
            Some(s) => Ok(s.clone()),
            None => self.file(id).and(Err(FileError::NotSource)),
        }
    }

    fn file(&self, id: FileId) -> FileResult<Bytes> {
        if id == self.templates.data {
            return Ok(self.data.clone());
        }
        if let Some(b) = self.templates.files.get(&id) {
            return Ok(b.clone());
        }
        match self.templates.sources.get(&id) {
            Some(s) => Ok(Bytes::from_string(s.clone())),
            None if matches!(id.root(), VirtualRoot::Package(_)) => Err(FileError::Other(Some("packages are not available here".into()))),
            None => Err(FileError::NotFound(PathBuf::from(id.vpath().get_without_slash()))),
        }
    }

    fn font(&self, index: usize) -> Option<Font> {
        self.fonts.font(index)
    }

    /// In UTC, unless the template asks for an offset.
    fn today(&self, offset: Option<Duration>) -> Option<Datetime> {
        let at = self.now.checked_add(time::Duration::seconds_f64(offset.map_or(0.0, |o| o.seconds())))?;
        Datetime::from_ymd(at.year(), at.month().into(), at.day())
    }
}
