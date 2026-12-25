#![cfg(feature = "mail-smtp")]
//! Against a mail server inside this test: nothing leaves the machine.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum_tools::mail::{
    smtp::{Attachment, Letter, Mailer, Prepared, SendError, SmtpConfig, Tls},
    Mail, MailImage,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<(Vec<String>, String)>>>);

/// Answers `RCPT TO` with `rcpt`.
async fn server(rcpt: &'static str) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (port, seen) = (l.local_addr().unwrap().port(), Seen::default());
    let all = seen.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let all = all.clone();
            tokio::spawn(async move {
                let (r, mut w) = c.into_split();
                let mut lines = BufReader::new(r).lines();
                w.write_all(b"220 test\r\n").await.unwrap();
                let mut commands = Vec::new();
                while let Ok(Some(line)) = lines.next_line().await {
                    commands.push(line.clone());
                    let answer = match line.split([' ', ':']).next().unwrap_or_default() {
                        "EHLO" => "250-test\r\n250 AUTH PLAIN",
                        "AUTH" => "235 ok",
                        "RCPT" => rcpt,
                        "DATA" => {
                            w.write_all(b"354 go\r\n").await.unwrap();
                            let mut text = String::new();
                            while let Ok(Some(l)) = lines.next_line().await {
                                if l == "." {
                                    break;
                                }
                                text.push_str(&l);
                                text.push('\n');
                            }
                            all.0.lock().unwrap().push((std::mem::take(&mut commands), text));
                            "250 stored"
                        }
                        _ => "250 ok",
                    };
                    if w.write_all(format!("{answer}\r\n").as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, seen)
}

fn mail() -> Mail {
    Mail { subject: "Invoice for the café".into(), text: "Dear Anna,\n.\nGoodbye\n".into(), html: None, images: Vec::new() }
}

fn config(port: u16) -> SmtpConfig {
    SmtpConfig::new("127.0.0.1", "Example <info@example.com>").tls(Tls::None).port(port).timeout(Duration::from_secs(5))
}

#[tokio::test]
async fn sends_everything() {
    let (port, seen) = server("250 ok").await;
    let m = Mailer::new(config(port).login("user", "secret").reply_to("help@example.com")).unwrap();
    m.check().await.unwrap();
    let image = MailImage { cid: "logo.png".into(), mime: "image/png", bytes: Arc::from(&b"png"[..]) };
    let mail = Mail { html: Some("<img src=\"cid:logo.png\">".into()), images: vec![image], ..mail() };
    m.send(&Letter::new(mail).to("Anna <anna@example.com>").bcc("archive@example.com").attach(Attachment::pdf("invoice é.pdf", *b"%PDF"))).await.unwrap();

    let seen = seen.0.lock().unwrap();
    let (commands, text) = &seen[0];
    assert!(commands.iter().any(|c| c.starts_with("AUTH PLAIN")));
    assert!(commands.iter().any(|c| c.starts_with("MAIL FROM:<info@example.com>")));
    assert_eq!(commands.iter().filter(|c| c.starts_with("RCPT")).collect::<Vec<_>>(), ["RCPT TO:<anna@example.com>", "RCPT TO:<archive@example.com>"]);
    for part in ["multipart/mixed", "multipart/alternative", "multipart/related", "Content-ID: <logo.png>", "application/pdf", "Reply-To: help@example.com", "Message-ID: <", "@example.com>", "Date: "] {
        assert!(text.contains(part), "{part}:\n{text}");
    }
    assert!(!text.contains("archive"), "a bcc stays hidden");
    assert!(text.is_ascii());
}

/// A message from a queue is the same every time, and a dot on its own line does not cut it short.
#[tokio::test]
async fn the_same_message_again() {
    let (port, seen) = server("250 ok").await;
    let m = Mailer::new(config(port)).unwrap();
    let p = m.prepare(&Letter::new(mail()).to("anna@example.com")).unwrap();
    let stored: Prepared = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
    assert_eq!(stored, p);
    m.deliver(&stored).await.unwrap();
    m.deliver(&stored).await.unwrap();
    let seen = seen.0.lock().unwrap();
    assert_eq!(seen[0].1, seen[1].1);
    assert!(seen[0].1.contains("Goodbye"));
}

#[tokio::test]
async fn now_or_never() {
    let send = |port| async move { Mailer::new(config(port)).unwrap().send(&Letter::new(mail()).to("anna@example.com")).await.unwrap_err() };
    let full = send(server("452 mailbox full").await.0).await;
    assert!(full.is_temporary() && full.to_string().contains("mailbox full"), "{full}");
    let unknown = send(server("550 no such user").await.0).await;
    assert!(!unknown.is_temporary() && unknown.to_string().contains("no such user"), "{unknown}");
    // nobody is listening: maybe later
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    assert!(send(port).await.is_temporary());
}

#[tokio::test]
async fn never_without_encryption_by_accident() {
    // the server does not offer STARTTLS: no mail and no password is sent
    let (port, seen) = server("250 ok").await;
    let m = Mailer::new(config(port).tls(Tls::StartTls).login("user", "secret")).unwrap();
    let e = m.send(&Letter::new(mail()).to("anna@example.com")).await.unwrap_err();
    assert!(!e.is_temporary(), "{e}");
    assert!(seen.0.lock().unwrap().is_empty());
    // and a password is never sent to another machine unencrypted
    let e = Mailer::new(SmtpConfig::new("smtp.example.com", "info@example.com").tls(Tls::None).login("u", "p"));
    assert!(matches!(e, Err(SendError::Config(_))));
    assert!(!format!("{:?}", config(1).login("u", "secret")).contains("secret"));
}

#[tokio::test]
async fn no_extra_headers() {
    let m = Mailer::new(config(1)).unwrap();
    for bad in ["", "anna", "anna@example.com\r\nBcc: x@example.com", "A\nBcc: x@example.com <anna@example.com>"] {
        assert!(matches!(m.prepare(&Letter::new(mail()).to(bad)), Err(SendError::Address(_))), "{bad:?}");
    }
    assert!(matches!(m.prepare(&Letter::new(mail())), Err(SendError::NoRecipient)));
    let p = m.prepare(&Letter::new(Mail { subject: "Hi\r\nBcc: x@example.com".into(), ..mail() }).to("anna@example.com")).unwrap();
    assert!(!p.message.contains("\nBcc:"), "{}", p.message);
    let names: Vec<Tls> = ["starttls", "TLS", "none"].iter().map(|s| s.parse().unwrap()).collect();
    assert_eq!(names, [Tls::StartTls, Tls::Tls, Tls::None]);
    assert!("ssl3".parse::<Tls>().is_err());
}

#[test]
fn outside_a_runtime_is_an_error() {
    assert!(matches!(Mailer::new(config(1)), Err(SendError::Config(_))));
}

#[tokio::test]
async fn reads_the_address_of_the_mail_server() {
    let make = |url: &str| SmtpConfig::from_url(url, "Site <site@example.com>").and_then(Mailer::new);
    for ok in [
        "smtps://me%40example.com:p%23w@mail.test:465",
        "smtps://me:secret@mail.test",
        "smtp://me:secret@mail.test:587?tls=required",
        "smtp://localhost:25",
        "smtp://me:secret@127.0.0.1",
        "smtp://me:secret@[::1]",
    ] {
        assert!(make(ok).is_ok(), "{ok}");
    }
    for bad in [
        "secret",
        "https://me:secret@mail.test",
        "smtps://me:secret#1@mail.test",
        "smtp://me:secret@mail.test?tls=no",
        // would send the password without encryption
        "smtp://me:secret@mail.test",
    ] {
        let e = make(bad).unwrap_err().to_string();
        assert!(!e.contains("secret"), "{bad}: {e}");
    }
    let config = SmtpConfig::from_url("smtps://me%40example.com:x@mail.test", "a@example.com").unwrap();
    assert_eq!(config.server(), "mail.test:465");
    let config = format!("{config:?}");
    assert!(config.contains("mail.test") && config.contains("me@example.com") && config.contains("Tls"), "{config}");
}
