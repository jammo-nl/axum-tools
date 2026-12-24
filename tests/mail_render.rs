use axum_tools::mail::{MailBuilder, MailError, MailRenderer, MailTemplate};
use serde::Serialize;

#[derive(Serialize)]
struct Welcome {
    name: String,
    link: String,
}

impl MailTemplate for Welcome {
    const NAME: &'static str = "welcome";
}

fn welcome(name: &str) -> Welcome {
    Welcome { name: name.into(), link: "https://x.test/a?b=1&c=2".into() }
}

fn builder() -> MailBuilder {
    MailRenderer::builder()
        .global("site", "Example")
        .file("layout.html", "<html><head><style>p { color: #111 } @media (max-width: 600px) { p { color: red } }</style></head><body><img src=\"cid:logo.png\">{% block body %}{% endblock %}</body></html>")
        .file("logo.png", b"png".to_vec())
        .file("other.png", b"png".to_vec())
        .file("welcome.txt", "Subject: Welcome {{ name }} to {{ globals.site }}\n\nDear {{ name }},\n\n{{ link }}\n")
        .file("welcome.html", "{% extends \"layout.html\" %}{% block body %}<p>Dear {{ name }}</p><a href=\"{{ link }}\">Open</a>{% endblock %}")
}

#[test]
fn subject_text_and_html() {
    let m = builder().require::<Welcome>().build().unwrap().render(&welcome("Smith & Co.")).unwrap();
    assert_eq!(m.subject, "Welcome Smith & Co. to Example");
    assert_eq!(m.text, "Dear Smith & Co.,\n\nhttps://x.test/a?b=1&c=2\n");
    let html = m.html.unwrap();
    assert!(html.contains("Smith &amp; Co.") && html.contains("href=\"https://x.test/a?b=1&amp;c=2\""), "{html}");
    assert!(html.contains("<p style=\"color: #111"), "{html}");
    assert!(html.contains("@media") && !html.contains("p { color: #111 }"), "{html}");
    assert_eq!(m.images.iter().map(|i| (i.cid.as_str(), i.mime)).collect::<Vec<_>>(), [("logo.png", "image/png")], "only what is used");
}

#[test]
fn what_somebody_types_stays_text() {
    let m = builder().build().unwrap().render(&welcome("<script>x</script>\r\nBcc: everyone@x.test")).unwrap();
    assert_eq!(m.subject, "Welcome <script>x</script> Bcc: everyone@x.test to Example", "one line");
    assert!(!m.html.unwrap().contains("<script"));
    let m = builder().build().unwrap().render(&welcome("{{ globals.site }}")).unwrap();
    assert!(m.text.contains("{{ globals.site }}"));
}

#[test]
fn a_mail_can_be_only_text() {
    let m = MailRenderer::builder().file("x.txt", "Subject: Hi\r\n\r\nBye.\r\n").build().unwrap().render_named("x", &()).unwrap();
    assert_eq!((m.subject.as_str(), m.text.as_str(), m.html, m.images.len()), ("Hi", "Bye.\n", None, 0));
}

#[test]
fn mistakes_are_errors() {
    #[derive(Serialize)]
    struct Less {
        name: &'static str,
    }
    let e = builder().build().unwrap().render_named("welcome", &Less { name: "x" }).unwrap_err().to_string();
    assert!(e.contains("welcome.txt:5"), "a missing field, on its own line: {e}");
    assert!(matches!(builder().build().unwrap().render_named("missing", &()), Err(MailError::NotFound(_))));
    assert!(matches!(MailRenderer::builder().require::<Welcome>().build(), Err(MailError::NotFound(_))));
    assert!(matches!(MailRenderer::builder().file("welcome.txt", "Hello").require::<Welcome>().build(), Err(MailError::NoSubject(_))));
    assert!(matches!(builder().file("kapot.html", "{% if %}").build(), Err(MailError::Template(_))));
}
