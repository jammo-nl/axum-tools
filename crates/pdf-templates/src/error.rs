#[derive(Debug, thiserror::Error)]
pub enum PdfError {
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
    /// Errors in a template, each with file and line.
    #[error("template: {0}")]
    Template(String),
    #[error("template not found: {0}")]
    NotFound(String),
    #[error("font: {0}")]
    Font(String),
    #[error("template data: {0}")]
    Data(#[from] serde_json::Error),
    #[error("pdf generation: {0}")]
    Pdf(String),
}

#[cfg(feature = "axum")]
impl axum::response::IntoResponse for PdfError {
    fn into_response(self) -> axum::response::Response {
        // Details (paths, template content) only in the log.
        tracing::error!(error = %self, "pdf generation failed");
        axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
    }
}
