use axum::{
    http::header,
    response::{IntoResponse, Response},
};

/// PDF as an HTTP response.
pub struct Pdf {
    bytes: Vec<u8>,
    filename: String,
    attachment: bool,
}

impl Pdf {
    /// Show in the browser.
    pub fn inline(bytes: Vec<u8>, filename: impl AsRef<str>) -> Self {
        Self { bytes, filename: sanitize(filename.as_ref()), attachment: false }
    }

    /// Download.
    pub fn attachment(bytes: Vec<u8>, filename: impl AsRef<str>) -> Self {
        Self { attachment: true, ..Self::inline(bytes, filename) }
    }
}

fn sanitize(name: &str) -> String {
    name.chars()
        .take(120)
        .map(|c| if c.is_ascii_alphanumeric() || "-_. ".contains(c) { c } else { '_' })
        .collect()
}

impl IntoResponse for Pdf {
    fn into_response(self) -> Response {
        let kind = if self.attachment { "attachment" } else { "inline" };
        (
            [
                (header::CONTENT_TYPE, "application/pdf".to_owned()),
                (header::CONTENT_DISPOSITION, format!("{kind}; filename=\"{}\"", self.filename)),
                (header::CACHE_CONTROL, "private, no-store".to_owned()),
            ],
            self.bytes,
        )
            .into_response()
    }
}
