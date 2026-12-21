//! PDFs from [Typst](https://typst.app/docs) templates.
//!
//! A template directory contains `<name>.typ`, along with whatever those templates use: other `.typ` files
//! (`#import "style.typ": *`), images (`#image("logo.svg")`: PNG, JPEG, GIF, WebP and SVG) and subdirectories.
//!
//! The fields of your struct are in `data.json`, with the globals from [`PdfBuilder::global`] under `globals`:
//!
//! ```typ
//! #let data = json("data.json")
//! Invoice #data.number for #data.client, from #data.globals.company
//! ```
//!
//! The renderer creates that file itself. If you put one with sample data next to the template while designing, it also works in
//! Typst's own editor (`typst watch invoice.typ`).
//!
//! - Values are data and never markup: what a user fills in cannot change the document. So never use `eval` on data in a
//!   template.
//! - A missing field is an error.
//! - Templates can only reach the files of the templates: not the rest of the disk or the internet, and so not Typst
//!   packages (`@preview/..`) either.
//! - Paper size, margins and title are set in the template (`#set page(..)`, `#set document(title: ..)`).
#![forbid(unsafe_code)]

mod error;
#[cfg(feature = "axum")]
mod response;
mod service;
mod world;

pub use error::PdfError;
#[cfg(feature = "axum")]
pub use response::Pdf;
pub use service::{PdfBuilder, PdfRenderer, PdfTemplate};
#[cfg(feature = "embed")]
pub use template_files::{embed_templates, Dir};
