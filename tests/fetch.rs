//! Against a server inside this test.

use axum_tools::fetch::{Error, Fetcher};
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

async fn server() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (base, seen) = (format!("http://{}", l.local_addr().unwrap()), Arc::<Mutex<Vec<String>>>::default());
    let all = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let mut buf = vec![0; 8192];
            let n = c.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_lowercase();
            let path = req.split(' ').nth(1).unwrap().to_string();
            all.lock().unwrap().push(req);
            let answer = match path.as_str() {
                "/hop" => "HTTP/1.1 302 x\r\nlocation: /ok\r\ncontent-length: 0\r\n".to_string() + "connection: close\r\n\r\n",
                "/loop" => "HTTP/1.1 302 x\r\nlocation: /loop\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into(),
                "/file" => "HTTP/1.1 302 x\r\nlocation: file:///etc/passwd\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into(),
                "/lost" => "HTTP/1.1 302 x\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into(),
                _ => "HTTP/1.1 200 ok\r\ncontent-type: text/plain\r\ncontent-length: 10\r\nconnection: close\r\n\r\n0123456789".into(),
            };
            let _ = c.write_all(answer.as_bytes()).await;
        }
    });
    (base, seen)
}

#[tokio::test]
async fn follows_redirects_without_the_headers() {
    let (base, seen) = server().await;
    let f = Fetcher::new().allow_internal(true).header("X-Key", "secret");
    let a = f.get(&format!("{base}/hop")).await.unwrap();
    assert_eq!((a.status, a.body.as_slice(), a.content_type.as_deref()), (200, &b"0123456789"[..], Some("text/plain")));
    let seen = seen.lock().unwrap().clone();
    assert!(seen[0].contains("x-key: secret") && !seen[1].contains("secret"));

    assert!(matches!(f.get(&format!("{base}/loop")).await, Err(Error::TooManyRedirects)));
    assert!(matches!(f.get(&format!("{base}/file")).await, Err(Error::Scheme)));
    assert!(matches!(f.get(&format!("{base}/lost")).await, Err(Error::BadRedirect)));
    assert!(f.clone().redirects(0).get(&format!("{base}/hop")).await.unwrap().is_redirect());
    assert!(matches!(f.header("a b", "c").get(&base).await, Err(Error::Header(_))));
}

#[tokio::test]
async fn an_answer_has_a_largest_size() {
    let (base, _) = server().await;
    let f = Fetcher::new().allow_internal(true);
    assert!(f.clone().max_bytes(10).get(&base).await.is_ok());
    assert!(matches!(f.max_bytes(9).get(&base).await, Err(Error::TooLarge { max: 9 })));
}
