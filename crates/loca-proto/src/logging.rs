use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::Serialize;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::EnvFilter;

pub const DEFAULT_MAX_LOG_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB per file
pub const DEFAULT_MAX_LOG_FILES: usize = 5; // active + up to 4 backups (.1..=.4)

struct RotatingFileInner {
    dir: PathBuf,
    stem: String,
    ext: String,
    max_bytes: u64,
    max_files: usize,
    file: Option<File>,
    current_size: u64,
}

impl RotatingFileInner {
    fn active_path(&self) -> PathBuf {
        self.dir.join(format!("{}.{}", self.stem, self.ext))
    }

    fn backup_path(&self, idx: usize) -> PathBuf {
        self.dir.join(format!("{}.{}.{}", self.stem, idx, self.ext))
    }

    fn ensure_open(&mut self) -> io::Result<&mut File> {
        if self.file.is_none() {
            fs::create_dir_all(&self.dir)?;
            let path = self.active_path();
            let f = OpenOptions::new().create(true).append(true).open(&path)?;
            self.current_size = f.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(f);
        }
        Ok(self.file.as_mut().unwrap())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file = None;
        let max_backups = self.max_files.saturating_sub(1);
        if max_backups == 0 {
            let active = self.active_path();
            let _ = fs::remove_file(&active);
            self.current_size = 0;
            return Ok(());
        }

        // Remove oldest backup if present
        let oldest = self.backup_path(max_backups);
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }
        // Shift backups up: .(n-1) -> .n
        for idx in (1..max_backups).rev() {
            let src = self.backup_path(idx);
            let dst = self.backup_path(idx + 1);
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
        // Move active -> .1
        let active = self.active_path();
        if active.exists() {
            let _ = fs::rename(&active, self.backup_path(1));
        }
        self.current_size = 0;
        Ok(())
    }

    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize> {
        let need = buf.len() as u64;
        if self.max_bytes > 0 && self.current_size > 0 && self.current_size.saturating_add(need) > self.max_bytes {
            let _ = self.rotate();
        }
        let f = self.ensure_open()?;
        f.write_all(buf)?;
        self.current_size = self.current_size.saturating_add(need);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(f) = self.file.as_mut() {
            f.flush()?;
        }
        Ok(())
    }
}

/// Thread-safe size-rotating file writer suitable for both `tracing_subscriber` and JSONL telemetry.
#[derive(Clone)]
pub struct RotatingFileWriter {
    inner: Arc<Mutex<RotatingFileInner>>,
}

impl RotatingFileWriter {
    pub fn new(
        dir: impl Into<PathBuf>,
        stem: impl Into<String>,
        ext: impl Into<String>,
        max_bytes: u64,
        max_files: usize,
    ) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        let mut inner = RotatingFileInner {
            dir,
            stem: stem.into(),
            ext: ext.into(),
            max_bytes,
            max_files: max_files.max(1),
            file: None,
            current_size: 0,
        };
        let _ = inner.ensure_open()?;
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
        })
    }

    pub fn active_path(&self) -> PathBuf {
        self.inner.lock().active_path()
    }
}

pub struct RotatingFileGuard {
    inner: Arc<Mutex<RotatingFileInner>>,
}

impl Write for RotatingFileGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.lock().write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.lock().flush()
    }
}

impl Write for RotatingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.lock().write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.lock().flush()
    }
}

impl<'a> MakeWriter<'a> for RotatingFileWriter {
    type Writer = RotatingFileGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RotatingFileGuard {
            inner: self.inner.clone(),
        }
    }
}

/// Writes simultaneously to stdout (best-effort) and the rotating log file.
#[derive(Clone)]
pub struct TeeWriter {
    file: RotatingFileWriter,
}

pub struct TeeGuard {
    file: RotatingFileGuard,
}

impl Write for TeeGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = io::stdout().write_all(buf);
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = io::stdout().flush();
        self.file.flush()
    }
}

impl<'a> MakeWriter<'a> for TeeWriter {
    type Writer = TeeGuard;

    fn make_writer(&'a self) -> Self::Writer {
        TeeGuard {
            file: self.file.make_writer(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoggingHandle {
    pub log_dir: PathBuf,
    pub main_log_path: PathBuf,
    pub telemetry_path: PathBuf,
}

/// Initialize global `tracing_subscriber` writing plain (ANSI-free) logs to both stdout and
/// `<log_dir>/<file_prefix>.log` with 10 MiB x 5 rotation.
pub fn init_logging(
    log_dir: &Path,
    file_prefix: &str,
    default_filter: &str,
) -> anyhow::Result<LoggingHandle> {
    let writer = RotatingFileWriter::new(
        log_dir,
        file_prefix,
        "log",
        DEFAULT_MAX_LOG_BYTES,
        DEFAULT_MAX_LOG_FILES,
    )?;
    let main_log_path = writer.active_path();
    let telemetry_path = log_dir.join("telemetry.jsonl");
    let tee = TeeWriter { file: writer };
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_filter));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_ansi(false)
        .with_target(true)
        .with_writer(tee)
        .try_init();

    Ok(LoggingHandle {
        log_dir: log_dir.to_path_buf(),
        main_log_path,
        telemetry_path,
    })
}

/// Rotating single-line JSONL recorder (`<log_dir>/<stem>.jsonl`, 10 MiB x 5).
#[derive(Clone)]
pub struct JsonlRecorder {
    writer: RotatingFileWriter,
}

impl JsonlRecorder {
    pub fn open(log_dir: &Path, stem: &str) -> io::Result<Self> {
        let writer = RotatingFileWriter::new(
            log_dir,
            stem,
            "jsonl",
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_LOG_FILES,
        )?;
        Ok(Self { writer })
    }

    pub fn path(&self) -> PathBuf {
        self.writer.active_path()
    }

    pub fn record<T: Serialize>(&self, event: &T) {
        if let Ok(mut line) = serde_json::to_vec(event) {
            line.push(b'\n');
            let mut w = self.writer.make_writer();
            let _ = w.write_all(&line);
            let _ = w.flush();
        }
    }
}

/// Read up to the last `max_lines` lines from the tail (capped at last 256 KiB) of a log file.
pub fn tail_lines(path: &Path, max_lines: usize) -> io::Result<String> {
    if !path.exists() {
        return Ok(String::new());
    }
    const MAX_READ_BYTES: u64 = 256 * 1024;
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(MAX_READ_BYTES);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let lines: Vec<&str> = text.lines().collect();
    // Skip potential truncated first line when we sought into the middle of the file
    let slice = if start > 0 && lines.len() > 1 {
        &lines[1..]
    } else {
        &lines[..]
    };
    let take_from = slice.len().saturating_sub(max_lines);
    Ok(slice[take_from..].join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_and_prunes_backups_and_tails_lines() {
        let dir = std::env::temp_dir().join(format!(
            "cyl_log_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut w = RotatingFileWriter::new(&dir, "unit", "log", 80, 3).unwrap();

        for i in 0..15 {
            writeln!(w, "line-{i:02}-payload-0123456789abcdef").unwrap();
        }
        w.flush().unwrap();

        assert!(dir.join("unit.log").exists());
        assert!(dir.join("unit.1.log").exists());
        assert!(dir.join("unit.2.log").exists());
        // max_files = 3 -> active + .1 + .2 only (no .3)
        assert!(!dir.join("unit.3.log").exists());

        let rec = JsonlRecorder::open(&dir, "telemetry").unwrap();
        rec.record(&serde_json::json!({ "seq": 1, "ok": true }));
        rec.record(&serde_json::json!({ "seq": 2, "ok": false }));
        let t = tail_lines(&rec.path(), 1).unwrap();
        assert!(t.contains("\"seq\":2"));
        assert!(!t.contains("\"seq\":1"));

        let _ = fs::remove_dir_all(&dir);
    }
}
