//! A small HTTP share stopping bodies after 32 KiB until the proof releases them.
//! Only userspace loopback sockets; no product timing knobs or large transfers.
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct Share {
    pub address: SocketAddr,
    pub bytes: Vec<u8>,
    pub sha: String,
    release: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    mode: Arc<AtomicU8>,
    files: Option<Vec<String>>,
    // The Swift orphan journey does not need the CLI concurrency staging barrier.
    #[allow(dead_code)]
    pub listings: std::sync::mpsc::Receiver<()>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Share {
    pub fn new(folder: bool) -> Self {
        let bytes: Vec<u8> = (0..128 * 1024).map(|i| ((i * 97) >> 3) as u8).collect();
        Self::with_files(folder.then(|| vec!["file.bin".into()]), bytes)
    }

    pub fn with_files(files: Option<Vec<String>>, bytes: Vec<u8>) -> Self {
        use sha2::Digest as _;
        let sha = format!("{:x}", sha2::Sha256::digest(&bytes));
        let listing = files.as_ref().map(|files| {
            serde_json::json!(files
                .iter()
                .map(|path| (path, bytes.len(), &sha))
                .collect::<Vec<_>>())
            .to_string()
        });
        let (listed, listings) = std::sync::mpsc::channel();
        let listener = TcpListener::bind("127.0.0.1:0").expect("APPARATUS: share listener");
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let release = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let mode = Arc::new(AtomicU8::new(0));
        let (r, s, m, body) = (
            release.clone(),
            stop.clone(),
            mode.clone(),
            Arc::new(bytes.clone()),
        );
        let worker = std::thread::spawn(move || {
            let mut receivers = Vec::new();
            while !s.load(Ordering::SeqCst) {
                let (mut sock, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("APPARATUS: accept share: {e}"),
                };
                // macOS inherits the listener's nonblocking mode; timeout-based
                // request reads and response writes require a blocking stream.
                sock.set_nonblocking(false).unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                sock.set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") && request.len() < 16384 {
                    if sock.read(&mut byte).ok() != Some(1) {
                        break;
                    }
                    request.push(byte[0]);
                }
                // Service reachability probes may connect and close without HTTP.
                // They are not file requests and must receive no unsolicited body.
                if !request.ends_with(b"\r\n\r\n") {
                    continue;
                }
                if let Some(list) = listing
                    .as_ref()
                    .filter(|_| request.starts_with(b"GET / HTTP/"))
                {
                    if write!(sock, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{list}").is_ok() {
                        let _ = listed.send(());
                    }
                    continue;
                }
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
                if !r.load(Ordering::SeqCst) {
                    let (body, r, s) = (body.clone(), r.clone(), s.clone());
                    receivers.push(std::thread::spawn(move || {
                        let _ = sock.write_all(&body[..32768]);
                        while !r.load(Ordering::SeqCst) && !s.load(Ordering::SeqCst) {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        let _ = sock.write_all(&body[32768..]);
                    }));
                } else {
                    match m.load(Ordering::SeqCst) {
                        1 => {
                            let _ = sock.write_all(&[body[0] ^ 1]);
                            let _ = sock.write_all(&body[1..]);
                        }
                        2 => {
                            let _ = sock.write_all(&body[..body.len() - 1]);
                        }
                        _ => {
                            let _ = sock.write_all(&body);
                        }
                    }
                }
            }
            for receiver in receivers {
                receiver.join().expect("APPARATUS: staged receiver");
            }
        });
        Self {
            address,
            bytes,
            sha,
            release,
            stop,
            mode,
            files,
            listings,
            worker: Some(worker),
        }
    }

    pub fn release(&self) {
        self.release.store(true, Ordering::SeqCst);
    }
    pub fn corrupt(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }

    pub fn announcement(&self, name: &str, to: &str) -> String {
        let mut data = serde_json::json!({"name": name, "size": self.bytes.len(), "sha256": self.sha, "tag": "interrupted", "http": true});
        if let Some(files) = &self.files {
            let list: Vec<_> = files
                .iter()
                .map(|path| vox_core::node::folder::Listed {
                    path: path.clone(),
                    size: self.bytes.len() as u64,
                    sha256: self.sha.clone(),
                })
                .collect();
            data["sha256"] = vox_core::node::folder::list_sha256(&list).into();
            data["files"] = files.len().into();
            data["size"] = (self.bytes.len() * files.len()).into();
        }
        serde_json::json!({"v":1,"type":"file","body":name,"to":[to],"data":data}).to_string()
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.release();
        self.worker
            .take()
            .unwrap()
            .join()
            .expect("APPARATUS: share worker");
    }
}

/// The shipped no-change refusal permits repeating this exact service offer after
/// the preceding room change. No other error is retried or hidden.
pub fn service_ready(mut offer: impl FnMut() -> (bool, String)) {
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let (ok, said) = offer();
        if ok {
            return;
        }
        assert!(
            said.contains("a previous change to this room is still being applied")
                && said.contains("this request made no change"),
            "PRODUCT (staging): offering the controlled service failed: {said}"
        );
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE (staging): the previous room change still prevents offering \
             the controlled service: {said}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn parts(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    scan_parts(dir, &mut found);
    let staging = dir
        .parent()
        .and_then(Path::parent)
        .expect("APPARATUS: room files have a node directory")
        .join("pulls/parts");
    if staging
        .try_exists()
        .expect("APPARATUS: inspect the scratch transfer directory")
    {
        scan_parts(&staging, &mut found);
    }
    found
}

fn scan_parts(dir: &Path, found: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).expect("APPARATUS: read the scratch transfer directory");
    for entry in entries {
        let entry = entry.expect("APPARATUS: read files entry");
        let p = entry.path();
        if entry
            .file_type()
            .expect("APPARATUS: read files entry type")
            .is_dir()
        {
            scan_parts(&p, found);
        } else if p.extension().is_some_and(|e| e == "part") {
            found.push(p);
        }
    }
}

pub fn interrupted_part(dir: &Path) -> PathBuf {
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(part) = parts(dir)
            .into_iter()
            .find(|p| std::fs::metadata(p).is_ok_and(|m| m.len() == 32768))
        {
            return part;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE (staging): no 32-KiB partial transfer in {}",
            dir.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
