//! The preamble and exit conventions every synchronicity binary shares.
//!
//! `synch`, `synch-s3` and `synch-monitor` each open the same way — install
//! the process TLS provider, then a `SYNCH_LOG`-driven stderr subscriber —
//! and close the same way: a reader that hung up early is the reader saying
//! "enough", not a failure. Two of the three had hand-copied the opening and
//! the third had only half of it, which left `SYNCH_LOG` dead there and a
//! broken pipe reported as an incomplete run against its documented exit
//! codes.

/// Installs the process TLS provider and the `SYNCH_LOG` tracing subscriber.
///
/// The provider first, before anything builds a TLS client: reqwest, built
/// without a baked-in provider, refuses to construct a `Client` until one is
/// installed. The subscriber writes to stderr and falls back to
/// `default_filter` when `SYNCH_LOG` is unset or unparsable.
pub fn init(default_filter: &str) {
    init_subscriber(default_filter, std::io::stderr);
}

fn init_subscriber<W>(default_filter: &str, writer: W)
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    crate::tls::install_crypto_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("SYNCH_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter)),
        )
        .with_writer(writer)
        .init();
}

/// Like [`init`], but invokes `on_write(bytes)` after each tracing event
/// finishes writing to stderr while the stderr lock is still held.
///
/// Used by background `synch daemon start` children to cap `daemon.log` with
/// copy-truncate rotation while keeping inherited stdout/stderr handles intact.
pub fn init_with_stderr_hook<F>(default_filter: &str, on_write: F)
where
    F: Fn(u64) + Send + Sync + 'static,
{
    struct HookedStderr<F>(F);

    struct Guard<'a, F: Fn(u64)> {
        stderr: std::io::StderrLock<'static>,
        written: u64,
        on_write: &'a F,
    }

    impl<F: Fn(u64)> std::io::Write for Guard<'_, F> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = self.stderr.write(buf)?;
            self.written = self.written.saturating_add(n as u64);
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.stderr.flush()
        }
    }

    impl<F: Fn(u64)> Drop for Guard<'_, F> {
        fn drop(&mut self) {
            if self.written > 0 {
                let _ = std::io::Write::flush(&mut self.stderr);
                (self.on_write)(self.written);
            }
        }
    }

    impl<'a, F: Fn(u64) + 'static> tracing_subscriber::fmt::MakeWriter<'a> for HookedStderr<F> {
        type Writer = Guard<'a, F>;

        fn make_writer(&'a self) -> Self::Writer {
            Guard {
                stderr: std::io::stderr().lock(),
                written: 0,
                on_write: &self.0,
            }
        }
    }

    init_subscriber(default_filter, HookedStderr(on_write));
}

/// Whether an error chain bottoms out in the reader hanging up.
///
/// Rust starts processes with SIGPIPE ignored, so a reader that quit early
/// (`synch ls | head`) surfaces as a broken-pipe write error. That is the
/// reader saying "enough", not a failure to report: the process should exit 0
/// without printing anything.
pub fn reader_hung_up(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(e) = cause {
        if e.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
        {
            return true;
        }
        cause = e.source();
    }
    false
}
