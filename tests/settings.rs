use axum_tools::settings::{read, Field, Kind};

axum_tools::settings! {
    #[derive(Debug)]
    pub struct Settings {
        /// The mail server.
        /// Empty: no mail
        smtp_url: Option<String>, secret;
        /// The first administrator
        admin_email: String;
        image_jobs: usize = 2;
        lang: String = "nl";
        /// Show "examples"
        demo: bool = false;
    }
}

fn from(vars: &[(&str, &str)]) -> Result<Settings, String> {
    Settings::from(|name| vars.iter().find(|(k, _)| *k == name).map(|(_, v)| v.to_string())).map_err(|e| e.to_string())
}

#[test]
fn defaults_and_values() {
    let s = from(&[("ADMIN_EMAIL", "a@b.nl"), ("SMTP_URL", "  ")]).unwrap();
    assert_eq!((s.smtp_url, s.admin_email.as_str(), s.image_jobs, s.lang.as_str(), s.demo), (None, "a@b.nl", 2, "nl", false));
    let s = from(&[("ADMIN_EMAIL", "a@b.nl"), ("SMTP_URL", "smtps://x"), ("IMAGE_JOBS", "4"), ("DEMO", "true")]).unwrap();
    assert_eq!((s.smtp_url.as_deref(), s.image_jobs, s.demo), (Some("smtps://x"), 4, true));
}

#[test]
fn everything_that_is_wrong_at_once() {
    let e = from(&[("IMAGE_JOBS", "veel")]).unwrap_err();
    assert!(e.contains("ADMIN_EMAIL is missing") && e.contains("IMAGE_JOBS") && !e.contains("veel"), "{e}");
}

/// The point of it all: the declaration is in the compiled program (this test).
#[test]
fn a_tool_finds_them_in_the_program() {
    let fields = read(&std::fs::read(std::env::current_exe().unwrap()).unwrap()).expect("found");
    let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["SMTP_URL", "ADMIN_EMAIL", "IMAGE_JOBS", "LANG", "DEMO"]);
    let expected = Field { name: "SMTP_URL".into(), kind: Kind::Text, required: false, default: None, secret: true, about: "The mail server. Empty: no mail".into() };
    assert_eq!(fields[0], expected);
    assert!(fields[1].required && !fields[1].secret);
    assert_eq!((fields[2].kind, fields[2].default.as_deref(), fields[2].required), (Kind::Number, Some("2"), false));
    assert_eq!(fields[3].default.as_deref(), Some("nl"));
    assert_eq!((fields[4].kind, fields[4].about.as_str()), (Kind::Bool, "Show \"examples\""));
    assert!(fields[2].accepts("3") && !fields[2].accepts("x") && !fields[4].accepts("1"));
}

#[test]
fn other_programs_have_none() {
    assert_eq!(read(b""), None);
    assert_eq!(read(b"\x7fELF\x01axum-tools"), None);
    assert_eq!(read(b"\x01axum-tools settings 1\x01\x1ebroken\x1fx\x04"), Some(vec![]));
    assert_eq!(read(b"\x01axum-tools settings 1\x01 no end"), None);
}
