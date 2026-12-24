//! `cargo run --example tools --all-features` and open http://localhost:3001
use std::net::SocketAddr;

use axum::{
    extract::{FromRef, State},
    http::StatusCode,
    response::Html,
    routing::{get, post},
    Router,
};
use axum_tools::{
    forms::{self, FormGuard, Guarded, GuardedForm},
    mail::{MailRenderer, MailTemplate},
    pdf::{embed_templates, Pdf, PdfError, PdfRenderer, PdfTemplate},
};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
struct AppState {
    guard: FormGuard,
    pdf: PdfRenderer,
    mail: MailRenderer,
}

impl FromRef<AppState> for FormGuard {
    fn from_ref(s: &AppState) -> Self {
        s.guard.clone()
    }
}

#[derive(Serialize, Deserialize)]
struct Contact {
    name: String,
    email: String,
    message: String,
}

impl GuardedForm for Contact {
    const ID: &'static str = "contact";
}

/// The mail we receive: `examples/tools/templates/mail/contact.txt` and `.html`.
impl MailTemplate for Contact {
    const NAME: &'static str = "contact";
}

#[derive(Serialize)]
struct Line {
    description: &'static str,
    amount: String,
}

#[derive(Serialize)]
struct Invoice {
    invoice_number: String,
    client_name: String,
    lines: Vec<Line>,
    total: String,
}

impl PdfTemplate for Invoice {
    const NAME: &'static str = "invoice";
}

async fn contact(State(s): State<AppState>, Guarded(c): Guarded<Contact>) -> StatusCode {
    match s.mail.render(&c) {
        // Here: send it with `axum_tools::mail::smtp::Mailer` (feature `mail-smtp`).
        Ok(m) => {
            println!("subject: {}\n\n{}", m.subject, m.text);
            StatusCode::NO_CONTENT
        }
        Err(e) => {
            eprintln!("mail: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

/// What the mail looks like, with sample data.
async fn mail_page(State(s): State<AppState>) -> Result<Html<String>, StatusCode> {
    let c = Contact { name: "Anna <b>".into(), email: "anna@example.com".into(), message: "Hello,\ncould I get a quote?".into() };
    let m = s.mail.render(&c).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Html(m.html.unwrap_or(m.text)))
}

async fn invoice(State(s): State<AppState>) -> Result<Pdf, PdfError> {
    let data = Invoice {
        invoice_number: "2026-001".into(),
        client_name: "Smith & Co.".into(),
        lines: vec![
            Line { description: "Design", amount: "€ 450.00".into() },
            Line { description: "Hosting (12 months)", amount: "€ 120.00".into() },
        ],
        total: "€ 570.00".into(),
    };
    Ok(Pdf::inline(s.pdf.render(&data).await?, "invoice-2026-001.pdf"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Production: a fixed, secret value of at least 32 bytes (env / secret file).
    let secret = std::env::var("FORM_SECRET").unwrap_or_else(|_| "only-for-the-demo-do-not-use-this!!!".into());
    // Always in the binary; `TEMPLATE_DIR=...` overrides files from disk.
    let mut pdf = PdfRenderer::builder()
        .embedded(embed_templates!("$CARGO_MANIFEST_DIR/examples/tools/templates/pdf"))
        .require::<Invoice>()
        .global("company", "My Company Ltd.");
    let mut mail = MailRenderer::builder()
        .embedded(embed_templates!("$CARGO_MANIFEST_DIR/examples/tools/templates/mail"))
        .require::<Contact>()
        .global("company", "My Company Ltd.");
    if let Some(dir) = std::env::var_os("TEMPLATE_DIR") {
        let dir = std::path::PathBuf::from(dir);
        pdf = pdf.template_dir(dir.join("pdf")).watch(true);
        mail = mail.template_dir(dir.join("mail")).watch(true);
    }
    let state = AppState { guard: FormGuard::builder(secret).build()?, pdf: pdf.build()?, mail: mail.build()? };

    let app = Router::new()
        .route("/", get(|| async { Html(include_str!("index.html")) }))
        .route("/contact", post(contact))
        .route("/invoice.pdf", get(invoice))
        .route("/mail", get(mail_page))
        .nest("/forms", forms::web::router())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3001").await?;
    println!("http://localhost:3001");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
