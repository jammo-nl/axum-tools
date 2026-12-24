#![cfg(feature = "mail-queue")]
//! The queue, against a mail server inside this test.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum_tools::stores::memory::MemoryQueueStore;
use axum_tools::mail::{
    queue::{Filter, MailQueue, NewMail, Status},
    smtp::{Letter, Mailer, SmtpConfig, Tls},
    Mail,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

/// Answers every mail with `answer`, and counts what arrived.
async fn server() -> (Mailer, Arc<Mutex<(&'static str, usize)>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(("250 ok", 0)));
    let s = state.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let s = s.clone();
            tokio::spawn(async move {
                let (r, mut w) = c.into_split();
                let mut lines = BufReader::new(r).lines();
                let _ = w.write_all(b"220 test\r\n").await;
                let mut data = false;
                while let Ok(Some(line)) = lines.next_line().await {
                    let answer = if data {
                        if line != "." {
                            continue;
                        }
                        data = false;
                        s.lock().unwrap().1 += 1;
                        "250 ok"
                    } else if line.starts_with("RCPT") {
                        s.lock().unwrap().0
                    } else if line == "DATA" {
                        data = true;
                        "354 go"
                    } else {
                        "250 ok"
                    };
                    let _ = w.write_all(format!("{answer}\r\n").as_bytes()).await;
                }
            });
        }
    });
    (Mailer::new(SmtpConfig::new("127.0.0.1", "info@example.com").tls(Tls::None).port(port)).unwrap(), state)
}

fn mail(m: &Mailer, kind: &str) -> NewMail {
    let letter = Letter::new(Mail { subject: "Hi".into(), text: "Dag".into(), html: None, images: Vec::new() }).to("anna@example.com");
    NewMail::new(kind, m, &letter).unwrap()
}

fn troubled() -> Filter {
    Filter { troubled: true, ..Default::default() }
}

#[tokio::test]
async fn a_mail_waits_and_is_tried_again() {
    let (m, state) = server().await;
    let q = MailQueue::new(MemoryQueueStore::default()).waits([Duration::ZERO, Duration::from_secs(3600)]);
    q.add(mail(&m, "a").scope("tenant:1").about("invoice:7")).await.unwrap();
    state.lock().unwrap().0 = "451 later";
    // the second attempt may go at once, the third only after an hour
    assert_eq!(q.send_due(&m).await.unwrap(), 0);
    let list = q.list(&troubled(), 10).await.unwrap();
    assert_eq!((list[0].status, list[0].tries, list[0].recipient.as_str(), list[0].subject.as_str()), (Status::Queued, 2, "anna@example.com", "Hi"));
    assert!(list[0].error.contains("later"));
    assert_eq!(q.send_due(&m).await.unwrap(), 0);
    assert_eq!(q.list(&troubled(), 10).await.unwrap()[0].tries, 2);

    // refused: not again by itself
    state.lock().unwrap().0 = "550 no";
    assert_eq!(q.again(None).await.unwrap(), 1);
    q.send_due(&m).await.unwrap();
    assert_eq!(q.count(Status::Failed).await.unwrap(), 1);
    state.lock().unwrap().0 = "250 ok";
    assert_eq!(q.send_due(&m).await.unwrap(), 0);
    let id = q.list(&troubled(), 10).await.unwrap()[0].id;
    assert_eq!((q.again(Some(id + 1)).await.unwrap(), q.again(Some(id)).await.unwrap()), (0, 1));
    assert_eq!(q.send_due(&m).await.unwrap(), 1);
    assert_eq!(state.lock().unwrap().1, 1);
    let sent = q.list(&Filter { about: Some("invoice:7".into()), ..Default::default() }, 10).await.unwrap();
    assert!(sent[0].status == Status::Sent && sent[0].sent_at.is_some() && sent[0].error.is_empty());
    assert!(!q.delete(id).await.unwrap(), "gone is gone");
}

#[tokio::test]
async fn what_is_not_wanted_any_more_is_not_sent() {
    let (m, state) = server().await;
    let q = MailQueue::new(MemoryQueueStore::default()).wanted(|m| async move { Ok(m.kind != "reminder") });
    q.add(mail(&m, "reminder").scope("tenant:1")).await.unwrap();
    q.add(mail(&m, "invoice").scope("tenant:2")).await.unwrap();
    assert_eq!(q.send_due(&m).await.unwrap(), 1);
    assert_eq!((q.list(&Filter::default(), 10).await.unwrap().len(), state.lock().unwrap().1), (1, 1));
    assert_eq!((q.forget("tenant:1").await.unwrap(), q.forget("tenant:2").await.unwrap()), (0, 1));
}

#[tokio::test]
async fn run_sends_at_once() {
    let (m, state) = server().await;
    let q = MailQueue::new(MemoryQueueStore::default());
    let task = tokio::spawn({
        let (q, m) = (q.clone(), m.clone());
        async move { q.run(&m).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    q.add(mail(&m, "a")).await.unwrap();
    for _ in 0..200 {
        if state.lock().unwrap().1 == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(state.lock().unwrap().1, 1);
    task.abort();
}

#[tokio::test]
async fn a_direct_mail_has_patience() {
    let (m, state) = server().await;
    state.lock().unwrap().0 = "451 later";
    let p = m.prepare(&Letter::new(Mail { subject: "Hi".into(), text: "Dag".into(), html: None, images: Vec::new() }).to("anna@example.com")).unwrap();
    assert!(m.deliver_patiently(&p, &[Duration::ZERO]).await.unwrap_err().is_temporary());
    let later = tokio::spawn({
        let s = state.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            s.lock().unwrap().0 = "250 ok";
        }
    });
    m.deliver_patiently(&p, &[Duration::from_millis(400)]).await.unwrap();
    later.await.unwrap();
}
