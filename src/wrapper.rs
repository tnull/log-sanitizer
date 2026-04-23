use log::{Log, Metadata, Record};

use crate::Sanitizer;

/// A synchronous [`log::Log`] wrapper that runs every record's message through a
/// [`Sanitizer`] before forwarding to an inner logger.
///
/// The wrapper preserves all record metadata (target, module path, file, line, level);
/// only the formatted message is replaced. Records above `min_level` bypass the
/// sanitizer entirely — this is an escape hatch for very noisy `Trace`/`Debug` streams
/// that would otherwise dominate sanitizer runtime.
///
/// Because `log::Log::log` is synchronous, the sanitizer runs inline on whatever thread
/// called `log!`. Sanitizers whose cost would back-pressure the whole process should
/// arrange for their work to happen off the caller's thread.
pub struct SanitizingLogger<L, S> {
    inner: L,
    sanitizer: S,
    min_level: log::LevelFilter,
}

impl<L, S> SanitizingLogger<L, S> {
    /// Create a new wrapper. By default, every enabled record is sanitized.
    pub fn new(inner: L, sanitizer: S) -> Self {
        Self {
            inner,
            sanitizer,
            min_level: log::LevelFilter::Trace,
        }
    }

    /// Only sanitize records at or above the given level. Records below this threshold
    /// (i.e. more verbose than `lvl`) pass through untouched.
    pub fn with_min_level(mut self, lvl: log::LevelFilter) -> Self {
        self.min_level = lvl;
        self
    }

    /// Consume the wrapper and return the inner logger.
    pub fn into_inner(self) -> L {
        self.inner
    }
}

impl<L: Log, S: Sanitizer> Log for SanitizingLogger<L, S> {
    fn enabled(&self, metadata: &Metadata) -> bool {
        self.inner.enabled(metadata)
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }

        // Skip sanitization for records more verbose than `min_level`. The `LevelFilter`
        // ordering is `Off < Error < Warn < Info < Debug < Trace`, so "at or above
        // min_level" (less verbose or equal) means `record.level() <= min_level`.
        if record.level() > self.min_level {
            self.inner.log(record);
            return;
        }

        let rendered = format!("{}", record.args());
        let sanitized = self.sanitizer.sanitize(&rendered);

        // Rebuild the record with the sanitized message while preserving metadata.
        // `format_args!` produces a temporary whose lifetime only extends to the end of
        // the enclosing statement, so chain everything into the `log()` call itself.
        self.inner.log(
            &record
                .to_builder()
                .args(format_args!("{}", &*sanitized))
                .build(),
        );
    }

    fn flush(&self) {
        self.inner.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A test logger that captures rendered records for later inspection.
    #[derive(Default)]
    struct Capture {
        records: Mutex<Vec<CapturedRecord>>,
    }

    #[derive(Debug, Clone)]
    struct CapturedRecord {
        level: log::Level,
        target: String,
        module_path: Option<String>,
        file: Option<String>,
        line: Option<u32>,
        message: String,
    }

    impl Log for Capture {
        fn enabled(&self, _: &Metadata) -> bool {
            true
        }
        fn log(&self, record: &Record) {
            self.records.lock().unwrap().push(CapturedRecord {
                level: record.level(),
                target: record.target().to_string(),
                module_path: record.module_path().map(String::from),
                file: record.file().map(String::from),
                line: record.line(),
                message: format!("{}", record.args()),
            });
        }
        fn flush(&self) {}
    }

    struct UpperCase;
    impl Sanitizer for UpperCase {
        fn sanitize<'a>(&self, input: &'a str) -> std::borrow::Cow<'a, str> {
            std::borrow::Cow::Owned(input.to_uppercase())
        }
    }

    /// Build a Record inside an expression where `format_args!`'s temporary is still live,
    /// then call `logger.log(&rec)` before the temporary drops.
    fn emit(logger: &dyn Log, level: log::Level, target: &str, file: &str, line: u32, msg: &str) {
        logger.log(
            &Record::builder()
                .level(level)
                .target(target)
                .module_path(Some(target))
                .file(Some(file))
                .line(Some(line))
                .args(format_args!("{}", msg))
                .build(),
        );
    }

    #[test]
    fn sanitizes_message_body() {
        let capture = Capture::default();
        let logger = SanitizingLogger::new(capture, UpperCase);
        emit(&logger, log::Level::Info, "t", "f.rs", 42, "hello world");
        let captured = logger.into_inner().records.into_inner().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].message, "HELLO WORLD");
    }

    #[test]
    fn preserves_record_metadata() {
        let capture = Capture::default();
        let logger = SanitizingLogger::new(capture, UpperCase);
        emit(
            &logger,
            log::Level::Warn,
            "my::module",
            "src/lib.rs",
            123,
            "oops",
        );
        let captured = logger.into_inner().records.into_inner().unwrap();
        let r = &captured[0];
        assert_eq!(r.level, log::Level::Warn);
        assert_eq!(r.target, "my::module");
        assert_eq!(r.module_path.as_deref(), Some("my::module"));
        assert_eq!(r.file.as_deref(), Some("src/lib.rs"));
        assert_eq!(r.line, Some(123));
    }

    #[test]
    fn min_level_skips_sanitization() {
        let capture = Capture::default();
        let logger =
            SanitizingLogger::new(capture, UpperCase).with_min_level(log::LevelFilter::Info);

        emit(&logger, log::Level::Info, "t", "f.rs", 1, "info line");
        emit(&logger, log::Level::Debug, "t", "f.rs", 2, "debug line");
        emit(&logger, log::Level::Trace, "t", "f.rs", 3, "trace line");

        let captured = logger.into_inner().records.into_inner().unwrap();
        assert_eq!(captured[0].message, "INFO LINE");
        assert_eq!(captured[1].message, "debug line");
        assert_eq!(captured[2].message, "trace line");
    }

    #[test]
    fn inner_disabled_short_circuits() {
        struct AlwaysDisabled;
        impl Log for AlwaysDisabled {
            fn enabled(&self, _: &Metadata) -> bool {
                false
            }
            fn log(&self, _: &Record) {
                panic!("inner logger should not be called");
            }
            fn flush(&self) {}
        }

        let logger = SanitizingLogger::new(AlwaysDisabled, UpperCase);
        emit(&logger, log::Level::Error, "t", "f.rs", 1, "should drop");
    }

    #[test]
    fn noop_sanitizer_passes_through() {
        let capture = Capture::default();
        let logger = SanitizingLogger::new(capture, crate::NoopSanitizer);
        emit(&logger, log::Level::Info, "t", "f.rs", 1, "unchanged text");
        let captured = logger.into_inner().records.into_inner().unwrap();
        assert_eq!(captured[0].message, "unchanged text");
    }
}
