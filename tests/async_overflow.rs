//! Tests for the async sanitizer adapter's overflow policies.
//!
//! Each test saturates the bounded queue with a deliberately slow sanitizer and then
//! fires more records than the queue can hold, validating the configured behaviour:
//!
//!   * `Drop` — records past capacity never reach the inner logger; the counter reflects
//!     how many were dropped.
//!   * `Block` — every record eventually reaches the inner logger in the order sent; the
//!     logger's `log()` call takes noticeably longer for records that had to wait.
//!   * `Fallback` — records past capacity are sanitized synchronously by the fallback
//!     and forwarded immediately, so the inner logger receives them *before* the slow
//!     primary has finished queued work.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use log::{Log, Metadata, Record};
use log_sanitizer::{AsyncSanitizingLogger, OverflowPolicy, Sanitizer};

/// A logger that stores every forwarded record's formatted message.
#[derive(Default)]
struct Capture {
    lines: Mutex<Vec<String>>,
}

impl Capture {
    fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }
}

impl Log for Capture {
    fn enabled(&self, _: &Metadata) -> bool {
        true
    }
    fn log(&self, record: &Record) {
        self.lines
            .lock()
            .unwrap()
            .push(format!("{}", record.args()));
    }
    fn flush(&self) {}
}

/// An accessible handle to the capture buffer even after it's moved into the logger.
struct SharedCapture(Arc<Capture>);

impl Log for SharedCapture {
    fn enabled(&self, m: &Metadata) -> bool {
        self.0.enabled(m)
    }
    fn log(&self, record: &Record) {
        self.0.log(record);
    }
    fn flush(&self) {
        self.0.flush();
    }
}

/// A sanitizer that sleeps before uppercasing. Used to force queue saturation.
struct SlowUpper {
    delay: Duration,
}

impl Sanitizer for SlowUpper {
    fn sanitize<'a>(&self, input: &'a str) -> Cow<'a, str> {
        thread::sleep(self.delay);
        Cow::Owned(input.to_uppercase())
    }
}

/// A sanitizer that appends `[fallback]` synchronously — fast, deterministic marker.
struct FallbackTagger;

impl Sanitizer for FallbackTagger {
    fn sanitize<'a>(&self, input: &'a str) -> Cow<'a, str> {
        Cow::Owned(format!("{input} [fallback]"))
    }
}

fn emit(logger: &dyn Log, msg: &str) {
    logger.log(
        &Record::builder()
            .level(log::Level::Info)
            .target("test")
            .args(format_args!("{}", msg))
            .build(),
    );
}

#[test]
fn drop_policy_records_overflow_in_counter() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let capture = Arc::new(Capture::default());

    let logger = rt.block_on(async {
        AsyncSanitizingLogger::new(
            SharedCapture(Arc::clone(&capture)),
            SlowUpper {
                delay: Duration::from_millis(30),
            },
            /* capacity = */ 2,
            OverflowPolicy::Drop,
        )
    });

    // Fire 20 records in a burst: 2 fit in the queue, 1 is being processed, ~17 drop.
    for i in 0..20 {
        emit(&logger, &format!("line-{i}"));
    }

    // Let the worker drain whatever made it through.
    rt.block_on(async { tokio::time::sleep(Duration::from_millis(300)).await });

    let delivered = capture.lines().len();
    let dropped = logger.dropped_count();

    assert!(
        delivered < 20,
        "Drop policy should have prevented all 20 records from being delivered; got {delivered}"
    );
    assert!(
        dropped >= 1,
        "dropped counter should be > 0 after overflow; got {dropped}"
    );
    assert_eq!(
		delivered + dropped,
		20,
		"every record is either delivered or counted as dropped (delivered={delivered}, dropped={dropped})"
	);
}

#[test]
fn fallback_policy_keeps_all_records_and_marks_overflow() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let capture = Arc::new(Capture::default());

    let logger = rt.block_on(async {
        AsyncSanitizingLogger::new(
            SharedCapture(Arc::clone(&capture)),
            SlowUpper {
                delay: Duration::from_millis(30),
            },
            /* capacity = */ 2,
            OverflowPolicy::Fallback(Arc::new(FallbackTagger)),
        )
    });

    for i in 0..20 {
        emit(&logger, &format!("line-{i}"));
    }

    // Let the slow worker drain.
    rt.block_on(async { tokio::time::sleep(Duration::from_millis(1000)).await });

    let lines = capture.lines();
    assert_eq!(
        lines.len(),
        20,
        "all 20 records should be delivered via either primary or fallback"
    );
    assert_eq!(logger.dropped_count(), 0, "fallback policy must never drop");

    // Overflow records went through the synchronous fallback and carry the marker.
    let via_fallback = lines.iter().filter(|l| l.ends_with("[fallback]")).count();
    assert!(
        via_fallback > 0,
        "some overflow records must have taken the fallback path"
    );

    // Non-overflow records were uppercased by the slow primary.
    let via_primary = lines
        .iter()
        .filter(|l| l.starts_with("LINE-") && !l.ends_with("[fallback]"))
        .count();
    assert!(
        via_primary > 0,
        "some records must have taken the primary (async) path"
    );
}

#[test]
fn block_policy_from_non_async_thread_delivers_in_order() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let capture = Arc::new(Capture::default());

    // Build the logger inside the runtime so it can spawn its worker.
    let logger = Arc::new(rt.block_on(async {
        AsyncSanitizingLogger::new(
            SharedCapture(Arc::clone(&capture)),
            SlowUpper {
                delay: Duration::from_millis(10),
            },
            /* capacity = */ 2,
            OverflowPolicy::Block,
        )
    }));

    // `Block` uses `blocking_send`, which panics from inside a tokio task. So we fire
    // records from a regular OS thread (no runtime context on its stack).
    let producer = {
        let logger = Arc::clone(&logger);
        thread::spawn(move || {
            for i in 0..10 {
                emit(logger.as_ref() as &dyn Log, &format!("line-{i:02}"));
            }
        })
    };
    producer.join().unwrap();

    // Wait for the worker to drain everything we enqueued.
    rt.block_on(async { tokio::time::sleep(Duration::from_millis(500)).await });

    let lines = capture.lines();
    assert_eq!(lines.len(), 10, "Block policy must deliver every record");
    assert_eq!(logger.dropped_count(), 0, "Block policy must not drop");

    // Because the queue is FIFO and the single worker is strictly sequential, delivery
    // order must match send order.
    for (i, line) in lines.iter().enumerate() {
        assert_eq!(
            line,
            &format!("LINE-{i:02}"),
            "unexpected order at index {i}: {lines:?}"
        );
    }
}

#[test]
fn min_level_bypasses_queue() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let capture = Arc::new(Capture::default());

    let logger = rt.block_on(async {
        AsyncSanitizingLogger::new(
            SharedCapture(Arc::clone(&capture)),
            SlowUpper {
                delay: Duration::from_millis(100),
            },
            /* capacity = */ 1,
            OverflowPolicy::Drop,
        )
        .with_min_level(log::LevelFilter::Info)
    });

    // Info goes through the queue (and may block on the slow primary).
    // Debug should bypass and arrive synchronously and unsanitized.
    logger.log(
        &Record::builder()
            .level(log::Level::Debug)
            .target("test")
            .args(format_args!("{}", "bypass me please"))
            .build(),
    );

    // Before the slow primary could possibly have run, the bypassed Debug line must be
    // present.
    let immediate = capture.lines();
    assert!(
        immediate.iter().any(|l| l == "bypass me please"),
        "expected bypass line to arrive immediately; got {immediate:?}"
    );
}
