use std::borrow::Cow;

/// A pluggable transformation applied to a single formatted log line.
///
/// Implementations should be pure (same input → same output), thread-safe, and cheap
/// enough to run synchronously inside [`log::Log::log`] when used with the synchronous
/// [`SanitizingLogger`](crate::SanitizingLogger) wrapper.
///
/// Returning `Cow::Borrowed(input)` when no changes are needed avoids an allocation on
/// benign log lines.
pub trait Sanitizer: Send + Sync + 'static {
    /// Produce a sanitized view of `input`.
    fn sanitize<'a>(&self, input: &'a str) -> Cow<'a, str>;
}

impl<S: Sanitizer + ?Sized> Sanitizer for Box<S> {
    fn sanitize<'a>(&self, input: &'a str) -> Cow<'a, str> {
        (**self).sanitize(input)
    }
}

impl<S: Sanitizer + ?Sized> Sanitizer for std::sync::Arc<S> {
    fn sanitize<'a>(&self, input: &'a str) -> Cow<'a, str> {
        (**self).sanitize(input)
    }
}

/// A no-op sanitizer that returns its input unchanged.
///
/// Useful as a placeholder in tests or when a downstream wants to disable sanitization
/// without removing the wrapper from the pipeline.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSanitizer;

impl Sanitizer for NoopSanitizer {
    fn sanitize<'a>(&self, input: &'a str) -> Cow<'a, str> {
        Cow::Borrowed(input)
    }
}
