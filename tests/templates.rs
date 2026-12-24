use std::{fs, io};
use axum_tools::templates::Sources;

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("template-files-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("parts")).unwrap();
    d
}

#[test]
fn disk_wins_per_file_and_folders_count() {
    let d = dir("lagen");
    fs::write(d.join("a.txt"), "disk").unwrap();
    fs::write(d.join("parts/b.txt"), "b").unwrap();
    fs::write(d.join(".verborgen"), "x").unwrap();
    let mut s = Sources::default();
    s.file("a.txt", "code");
    s.file("c.txt", "code");
    s.dir(&d);
    let f = s.load().unwrap();
    assert_eq!(f.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect::<Vec<_>>(), [("a.txt", b"disk".as_slice()), ("c.txt", b"code"), ("parts/b.txt", b"b")]);
    fs::remove_dir_all(d).unwrap();

    let mut s = Sources::default();
    s.dir("/does/not/exist");
    assert_eq!(s.load().unwrap_err().kind(), io::ErrorKind::NotFound);
}

#[cfg(feature = "watch")]
#[test]
fn reloads_and_keeps_the_last_good_version() {
    use std::time::{Duration, Instant};
    let d = dir("watch");
    let file = d.join("parts/a.txt");
    fs::write(&file, "1").unwrap();
    let mut s = Sources::default();
    s.dir(&d);
    s.watch(true);
    let live = s
        .live(|f| match f["parts/a.txt"].as_slice() {
            b"kapot" => Err(io::Error::other("kapot")),
            b => Ok(b.to_vec()),
        })
        .unwrap();
    assert_eq!(*live.get(), b"1");
    let until = |want: &[u8]| {
        let start = Instant::now();
        while *live.get() != want && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(*live.get(), want);
    };
    fs::write(&file, "2").unwrap();
    until(b"2");
    fs::write(&file, "kapot").unwrap();
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(*live.get(), b"2");
    fs::write(&file, "3").unwrap();
    until(b"3");
    fs::remove_dir_all(d).unwrap();
}
