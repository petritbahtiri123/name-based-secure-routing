use quinn::recv_errors::Session;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
pub struct Output {
    session: Arc<Session>,
    file: Mutex<File>,
    written: AtomicBool,
}
impl Output {
    pub fn create(path: &Path, session: Arc<Session>) -> Result<Self, &'static str> {
        if !path.is_absolute() {
            return Err("receive-error path must be absolute");
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|_| "receive-error output must be fresh")?;
        Ok(Self {
            session,
            file: Mutex::new(file),
            written: AtomicBool::new(false),
        })
    }
    pub fn finish(&self, origin: u64, identity: (u32, u64)) -> Result<(), &'static str> {
        if identity != self.session.identity() {
            return Err("receive-error process identity changed");
        }
        if self.written.swap(true, Ordering::AcqRel) {
            return Err("receive-error output already finalized");
        }
        let snap = self.session.snapshot()?;
        let json = snap.to_json(origin);
        if json.len() > 65536 {
            return Err("receive-error output cap");
        }
        let mut file = self.file.lock().map_err(|_| "receive-error output lock")?;
        file.write_all(json.as_bytes())
            .and_then(|_| file.flush())
            .map_err(|_| "receive-error output failed")?;
        if !snap.complete {
            return Err("receive-error coverage incomplete");
        }
        Ok(())
    }
}
pub fn process_identity() -> Result<(u32, u64), &'static str> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/proc/self/stat")
            .map_err(|_| "process identity unavailable")?;
        let (_, tail) = raw.rsplit_once(')').ok_or("process identity malformed")?;
        let start = tail
            .split_whitespace()
            .nth(19)
            .ok_or("process start missing")?
            .parse::<u64>()
            .map_err(|_| "process start invalid")?;
        if start == 0 {
            return Err("zero process start");
        }
        Ok((std::process::id(), start))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("receive-error identity requires Linux")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn session() -> Arc<Session> {
        Session::new(
            "0123456789abcdef0123456789abcdef",
            7,
            9,
            "fixture-monotonic",
            Arc::new(|| Some(10)),
        )
        .unwrap()
    }
    fn path(label: &str) -> std::path::PathBuf {
        let p = std::env::var_os("RECV_ERROR_TEST_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        p.join(format!("recv-error-{}-{label}.json", std::process::id()))
    }
    #[test]
    fn fresh_output_is_created_and_preserves_real_error() {
        let s = session();
        let p = path("valid");
        let out = Output::create(&p, s.clone()).expect("fresh output should be created");
        let h = s.register(3, 42, "127.0.0.1:2".into()).unwrap();
        h.observe(&std::io::Error::from_raw_os_error(104));
        drop(h);
        out.finish(10, (7, 9)).unwrap();
        let v = std::fs::read_to_string(&p).unwrap();
        assert!(v.contains("\"errno\":104"));
        assert!(out.finish(10, (7, 9)).is_err());
        assert!(Output::create(&p, s).is_err());
    }
    #[test]
    fn path_and_process_mismatch_do_not_write_false_zero() {
        assert!(Output::create(Path::new("relative.json"), session()).is_err());
        let p = path("identity");
        let out = Output::create(&p, session()).unwrap();
        assert!(out.finish(10, (8, 9)).is_err());
        assert_eq!(std::fs::metadata(p).unwrap().len(), 0);
    }
    #[test]
    fn incomplete_lifetime_is_retained_but_rejected() {
        let s = session();
        let p = path("incomplete");
        let out = Output::create(&p, s.clone()).unwrap();
        let _h = s.register(3, 42, "127.0.0.1:2".into()).unwrap();
        assert!(out.finish(10, (7, 9)).is_err());
        assert!(
            std::fs::read_to_string(p)
                .unwrap()
                .contains("\"complete\":false")
        );
    }
}
