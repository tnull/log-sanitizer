use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use log::{Log, Metadata, Record};
use tokio::sync::mpsc;

use crate::Sanitizer;

/// Behaviour when the bounded sanitizer queue is full.
///
/// Heavy sanitizers (such as ML inference) will occasionally not keep up with log
/// volume. The caller picks how [`AsyncSanitizingLogger`] should react rather than
/// having it silently stall the whole process.
pub enum OverflowPolicy {
    /// Drop the record and increment an internal counter. Cheapest option; guarantees
    /// `log::Log::log` returns immediately.
    Drop,
    /// Synchronously wait for queue capacity. Back-pressures the caller.
    ///
    /// **Do not use `Block` from inside an async (tokio) context** — it relies on
    /// `blocking_send`, which panics when called from within a tokio runtime. Intended
    /// for non-tokio threads whose blocking is acceptable.
    Block,
    /// Run a synchronous fallback sanitizer on the calling thread and forward the
    /// result directly to the inner logger, bypassing the queue. Intended to pair an
    /// expensive primary sanitizer (e.g. ONNX) with a cheap, always-fast secondary one
    /// (e.g. a [`RegexSanitizer`](crate::RegexSanitizer)) for graceful degradation.
    Fallback(Arc<dyn Sanitizer>),
}

/// An owned snapshot of a log record, safe to send across tasks.
struct LogEntry {
    message: String,
    level: log::Level,
    target: String,
    module_path: Option<String>,
    file: Option<String>,
    line: Option<u32>,
}

impl LogEntry {
    fn capture(record: &Record) -> Self {
        Self {
            message: format!("{}", record.args()),
            level: record.level(),
            target: record.target().to_string(),
            module_path: record.module_path().map(String::from),
            file: record.file().map(String::from),
            line: record.line(),
        }
    }
}

/// Forward a sanitized `LogEntry` to an inner `log::Log` implementation.
fn forward_sanitized(inner: &dyn Log, entry: &LogEntry, sanitized: &str) {
    inner.log(
        &Record::builder()
            .level(entry.level)
            .target(&entry.target)
            .module_path(entry.module_path.as_deref())
            .file(entry.file.as_deref())
            .line(entry.line)
            .args(format_args!("{}", sanitized))
            .build(),
    );
}

/// An async pipeline that offloads sanitization to a background task.
///
/// The logger captures each record into an owned `LogEntry`, hands it to a bounded mpsc
/// channel, and returns immediately. A separate tokio task drains the channel, runs the
/// (potentially expensive) sanitizer, and forwards the sanitized record to an inner
/// `log::Log`. Record-level metadata (level, target, module path, file, line) is
/// preserved; structured kv pairs are dropped because `fmt::Arguments` cannot be sent
/// across tasks.
///
/// Construction must happen while a tokio runtime is active, since it spawns the
/// background worker via `tokio::spawn`.
pub struct AsyncSanitizingLogger {
    sender: mpsc::Sender<LogEntry>,
    inner: Arc<dyn Log>,
    overflow: OverflowPolicy,
    dropped: Arc<AtomicUsize>,
    min_level: log::LevelFilter,
}

impl AsyncSanitizingLogger {
    /// Spawn the background worker and return a logger that queues records to it.
    ///
    /// `capacity` is the bounded queue size. Records that arrive while the queue is
    /// full are handled per `overflow`.
    pub fn new<S, L>(inner: L, sanitizer: S, capacity: usize, overflow: OverflowPolicy) -> Self
    where
        S: Sanitizer + 'static,
        L: Log + 'static,
    {
        let (sender, receiver) = mpsc::channel(capacity.max(1));
        let inner_arc: Arc<dyn Log> = Arc::new(inner);
        let worker_inner = Arc::clone(&inner_arc);
        tokio::spawn(run_worker(receiver, sanitizer, worker_inner));
        Self {
            sender,
            inner: inner_arc,
            overflow,
            dropped: Arc::new(AtomicUsize::new(0)),
            min_level: log::LevelFilter::Trace,
        }
    }

    /// Only sanitize records at or above the given level. Records below this threshold
    /// (i.e. more verbose than `lvl`) are forwarded directly to the inner logger without
    /// queueing — matching [`SanitizingLogger::with_min_level`](crate::SanitizingLogger::with_min_level).
    pub fn with_min_level(mut self, lvl: log::LevelFilter) -> Self {
        self.min_level = lvl;
        self
    }

    /// Number of records dropped due to the `Drop` overflow policy (or after the worker
    /// shut down).
    pub fn dropped_count(&self) -> usize {
        self.dropped.load(Ordering::Relaxed)
    }
}

async fn run_worker<S: Sanitizer>(
    mut rx: mpsc::Receiver<LogEntry>,
    sanitizer: S,
    inner: Arc<dyn Log>,
) {
    while let Some(entry) = rx.recv().await {
        let sanitized = sanitizer.sanitize(&entry.message);
        forward_sanitized(inner.as_ref(), &entry, &sanitized);
    }
}

impl Log for AsyncSanitizingLogger {
    fn enabled(&self, m: &Metadata) -> bool {
        self.inner.enabled(m)
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if record.level() > self.min_level {
            self.inner.log(record);
            return;
        }

        let entry = LogEntry::capture(record);
        match self.sender.try_send(entry) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(entry)) => match &self.overflow {
                OverflowPolicy::Drop => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                }
                OverflowPolicy::Block => {
                    if self.sender.blocking_send(entry).is_err() {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                OverflowPolicy::Fallback(fallback) => {
                    let sanitized = fallback.sanitize(&entry.message);
                    forward_sanitized(self.inner.as_ref(), &entry, &sanitized);
                }
            },
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn flush(&self) {
        self.inner.flush();
    }
}
