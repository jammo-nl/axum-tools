#![cfg(feature = "pdf-default-fonts")]
use axum_tools::pdf::{PdfBuilder, PdfError, PdfRenderer, PdfTemplate};
use serde::Serialize;

#[derive(Serialize)]
struct Hello {
    name: String,
}

impl PdfTemplate for Hello {
    const NAME: &'static str = "hello";
}

#[derive(Serialize)]
struct Empty {}

impl PdfTemplate for Empty {
    const NAME: &'static str = "hello";
}

const HELLO: &str = "#let data = json(\"data.json\")\n= Hello #data.name\n";

fn builder() -> PdfBuilder {
    PdfRenderer::builder().template("hello", HELLO)
}

fn why(r: Result<Vec<u8>, PdfError>) -> String {
    match r {
        Err(PdfError::Template(t)) => t,
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("a pdf"),
    }
}

#[tokio::test]
async fn renders_a_pdf() {
    let r = builder().require::<Hello>().build().unwrap();
    assert!(r.render(&Hello { name: "Anna".into() }).await.unwrap().starts_with(b"%PDF-"));
}

#[tokio::test]
async fn what_somebody_types_is_text() {
    // If this were markup, it would be an error (or a second page).
    let r = PdfRenderer::builder()
        .template("hello", "#let data = json(\"data.json\")\n#data.name\n#context assert(here().page() == 1)\n#assert(type(data.name) == str)")
        .build()
        .unwrap();
    for name in ["#panic(\"x\")", "#pagebreak()", "*_$ <a> @b #", "#image(\"/etc/passwd\")"] {
        r.render(&Hello { name: name.into() }).await.unwrap();
    }
}

#[tokio::test]
async fn a_missing_field_says_where() {
    let text = why(builder().build().unwrap().render(&Empty {}).await);
    assert!(text.starts_with("hello.typ:2: ") && text.contains("name"), "{text}");
}

#[test]
fn mistakes_show_at_startup() {
    assert!(matches!(PdfRenderer::builder().require::<Hello>().build(), Err(PdfError::NotFound(_))));
    let Err(PdfError::Template(text)) = PdfRenderer::builder().template("x", "fine\n#let = (").build() else { panic!() };
    assert!(text.starts_with("x.typ:2: "), "{text}");
    assert!(matches!(builder().font_bytes(b"not a font".to_vec()).build(), Err(PdfError::Font(_))));
}

#[tokio::test]
async fn templates_stay_in_their_folder() {
    for (source, says) in [
        ("#read(\"../../../etc/passwd\")", "x.typ:1"),
        ("#read(\"/etc/passwd\")", "not found"),
        ("#import \"@preview/cetz:0.3.0\"", "packages"),
    ] {
        let text = why(PdfRenderer::builder().template("x", source).build().unwrap().render_named("x", &()).await);
        assert!(text.contains(says), "{source}: {text}");
    }
}

#[tokio::test]
async fn globals_files_and_folders() {
    let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 9 9\"><rect width=\"9\" height=\"9\"/></svg>";
    let r = PdfRenderer::builder()
        .global("company", "Us")
        .file("parts/logo.svg", svg)
        .template("parts/style", "#let heading(t) = [= #t #image(\"logo.svg\", width: 1cm)]")
        .template("x", "#import \"parts/style.typ\": heading\n#let data = json(\"data.json\")\n#heading(data.globals.company)\n#assert(data.globals.company == \"Us\")")
        .build()
        .unwrap();
    r.render(&Named {}).await.unwrap();
}

#[derive(Serialize)]
struct Named {}
impl PdfTemplate for Named {
    const NAME: &'static str = "x";
}

#[cfg(feature = "embed")]
#[tokio::test]
async fn disk_overrides_embedded_per_file() {
    let dir = std::env::temp_dir().join(format!("pdf-templates-override-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let build = || PdfRenderer::builder().embedded(axum_tools::pdf::embed_templates!("$CARGO_MANIFEST_DIR/examples/tools/templates/pdf")).template_dir(&dir).build().unwrap();

    // Empty directory: everything comes from the binary, so the fields of the invoice are needed.
    why(build().render_named("invoice", &Empty {}).await);

    // Override only the template; the embedded logo stays available.
    std::fs::write(dir.join("invoice.typ"), "#image(\"logo.png\")").unwrap();
    let pdf = build().render_named("invoice", &Empty {}).await.unwrap();
    assert!(pdf.windows(6).any(|w| w == b"/Image"));
    std::fs::remove_dir_all(dir).unwrap();
}
