//! Zero-network, zero-tokio WASI Preview 2 CLI + Clocks + Random + IO host implementation
//! built solely on `wasmtime` (runtime-only) and `wasmtime-wasi-io`.
//!
//! Guarantees that `core`, `vfs`, `crypto`, `ml-onnx`, and `ui` executables contain ZERO
//! `tokio`, ZERO `mio`, ZERO `socket2`, ZERO `wasmtime-wasi`, and ZERO OS socket imports.

use crate::engine::RuntimeWorkerState;
use bytes::Bytes;
use std::future::Future;
use std::io::{Read, Write};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wasmtime::component::{HasSelf, Linker, Resource};
use wasmtime_wasi_io::poll::{DynPollable, Pollable};
use wasmtime_wasi_io::streams::{
    DynInputStream, DynOutputStream, InputStream, OutputStream, StreamError, StreamResult,
};

pub mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "cli-core",
        imports: {
            default: async,
            "wasi:cli/exit.exit": async | trappable,
            "wasi:cli/exit.exit-with-code": async | trappable,
        },
        exports: {
            default: async,
        },
        with: {
            "wasi:io": wasmtime_wasi_io::bindings::wasi::io,
            "wasi:cli/terminal-input.terminal-input": crate::wasi_cli::TerminalInput,
            "wasi:cli/terminal-output.terminal-output": crate::wasi_cli::TerminalOutput,
        },
    });
}

/// Process exit code trap returned by `wasi:cli/exit`.
#[derive(Debug, Clone, Copy)]
pub struct I32Exit(pub i32);

impl std::fmt::Display for I32Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Exited with i32 exit status {}", self.0)
    }
}

impl std::error::Error for I32Exit {}

pub struct TerminalInput;
pub struct TerminalOutput;

static MONOTONIC_EPOCH: OnceLock<Instant> = OnceLock::new();

fn monotonic_origin() -> Instant {
    *MONOTONIC_EPOCH.get_or_init(Instant::now)
}

struct CoreStdinStream;

#[async_trait::async_trait]
impl Pollable for CoreStdinStream {
    async fn ready(&mut self) {}
}

impl InputStream for CoreStdinStream {
    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        let cap = size.min(64 * 1024);
        let mut buf = vec![0u8; cap];
        match std::io::stdin().read(&mut buf) {
            Ok(0) => Err(StreamError::Closed),
            Ok(n) => {
                buf.truncate(n);
                Ok(Bytes::from(buf))
            }
            Err(e) => Err(StreamError::LastOperationFailed(wasmtime::Error::msg(
                e.to_string(),
            ))),
        }
    }
}

struct CoreStdoutStream;

#[async_trait::async_trait]
impl Pollable for CoreStdoutStream {
    async fn ready(&mut self) {}
}

impl OutputStream for CoreStdoutStream {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        let mut out = std::io::stdout().lock();
        out.write_all(&bytes)
            .map_err(|e| StreamError::LastOperationFailed(wasmtime::Error::msg(e.to_string())))
    }

    fn flush(&mut self) -> StreamResult<()> {
        let mut out = std::io::stdout().lock();
        out.flush()
            .map_err(|e| StreamError::LastOperationFailed(wasmtime::Error::msg(e.to_string())))
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(1024 * 1024)
    }
}

struct CoreStderrStream;

#[async_trait::async_trait]
impl Pollable for CoreStderrStream {
    async fn ready(&mut self) {}
}

impl OutputStream for CoreStderrStream {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        let mut err = std::io::stderr().lock();
        err.write_all(&bytes)
            .map_err(|e| StreamError::LastOperationFailed(wasmtime::Error::msg(e.to_string())))
    }

    fn flush(&mut self) -> StreamResult<()> {
        let mut err = std::io::stderr().lock();
        err.flush()
            .map_err(|e| StreamError::LastOperationFailed(wasmtime::Error::msg(e.to_string())))
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(1024 * 1024)
    }
}

struct DeadlinePollable(Instant);

#[async_trait::async_trait]
impl Pollable for DeadlinePollable {
    async fn ready(&mut self) {
        let now = Instant::now();
        if self.0 > now {
            std::thread::sleep(self.0 - now);
        }
    }
}

impl bindings::wasi::clocks::wall_clock::Host for RuntimeWorkerState {
    async fn now(&mut self) -> bindings::wasi::clocks::wall_clock::Datetime {
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        bindings::wasi::clocks::wall_clock::Datetime {
            seconds: d.as_secs(),
            nanoseconds: d.subsec_nanos(),
        }
    }

    async fn resolution(&mut self) -> bindings::wasi::clocks::wall_clock::Datetime {
        bindings::wasi::clocks::wall_clock::Datetime {
            seconds: 0,
            nanoseconds: 1,
        }
    }
}

impl bindings::wasi::clocks::monotonic_clock::Host for RuntimeWorkerState {
    async fn now(&mut self) -> bindings::wasi::clocks::monotonic_clock::Instant {
        monotonic_origin().elapsed().as_nanos() as u64
    }

    async fn resolution(&mut self) -> bindings::wasi::clocks::monotonic_clock::Duration {
        1
    }

    async fn subscribe_instant(
        &mut self,
        when: bindings::wasi::clocks::monotonic_clock::Instant,
    ) -> Resource<DynPollable> {
        let deadline = monotonic_origin()
            .checked_add(Duration::from_nanos(when))
            .unwrap_or_else(Instant::now);
        let res = self
            .table
            .push(DeadlinePollable(deadline))
            .expect("resource table push for monotonic-clock deadline");
        wasmtime_wasi_io::poll::subscribe(&mut self.table, res)
            .expect("resource table subscribe for monotonic-clock pollable")
    }

    async fn subscribe_duration(
        &mut self,
        when: bindings::wasi::clocks::monotonic_clock::Duration,
    ) -> Resource<DynPollable> {
        let deadline = Instant::now()
            .checked_add(Duration::from_nanos(when))
            .unwrap_or_else(Instant::now);
        let res = self
            .table
            .push(DeadlinePollable(deadline))
            .expect("resource table push for monotonic-clock deadline");
        wasmtime_wasi_io::poll::subscribe(&mut self.table, res)
            .expect("resource table subscribe for monotonic-clock pollable")
    }
}

fn fill_random_bytes(len: u64) -> Vec<u8> {
    let n = (len as usize).min(16 * 1024 * 1024);
    let mut out = vec![0u8; n];
    let _ = getrandom::getrandom(&mut out);
    out
}

impl bindings::wasi::random::random::Host for RuntimeWorkerState {
    async fn get_random_bytes(&mut self, len: u64) -> Vec<u8> {
        fill_random_bytes(len)
    }

    async fn get_random_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        let _ = getrandom::getrandom(&mut b);
        u64::from_le_bytes(b)
    }
}

impl bindings::wasi::random::insecure::Host for RuntimeWorkerState {
    async fn get_insecure_random_bytes(&mut self, len: u64) -> Vec<u8> {
        fill_random_bytes(len)
    }

    async fn get_insecure_random_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        let _ = getrandom::getrandom(&mut b);
        u64::from_le_bytes(b)
    }
}

impl bindings::wasi::random::insecure_seed::Host for RuntimeWorkerState {
    async fn insecure_seed(&mut self) -> (u64, u64) {
        let mut b = [0u8; 16];
        let _ = getrandom::getrandom(&mut b);
        (
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
        )
    }
}

impl bindings::wasi::cli::environment::Host for RuntimeWorkerState {
    async fn get_environment(&mut self) -> Vec<(String, String)> {
        self.env_vars.clone()
    }

    async fn get_arguments(&mut self) -> Vec<String> {
        self.args.clone()
    }

    async fn initial_cwd(&mut self) -> Option<String> {
        None
    }
}

impl bindings::wasi::cli::exit::Host for RuntimeWorkerState {
    async fn exit(&mut self, status: Result<(), ()>) -> wasmtime::Result<()> {
        let code = if status.is_ok() { 0 } else { 1 };
        self.exit_code = Some(code);
        Err(wasmtime::Error::new(I32Exit(code)))
    }

    async fn exit_with_code(&mut self, status_code: u8) -> wasmtime::Result<()> {
        let code = status_code as i32;
        self.exit_code = Some(code);
        Err(wasmtime::Error::new(I32Exit(code)))
    }
}

impl bindings::wasi::cli::stdin::Host for RuntimeWorkerState {
    async fn get_stdin(&mut self) -> Resource<DynInputStream> {
        let s: DynInputStream = Box::new(CoreStdinStream);
        self.table.push(s).expect("resource table push stdin")
    }
}

impl bindings::wasi::cli::stdout::Host for RuntimeWorkerState {
    async fn get_stdout(&mut self) -> Resource<DynOutputStream> {
        let s: DynOutputStream = Box::new(CoreStdoutStream);
        self.table.push(s).expect("resource table push stdout")
    }
}

impl bindings::wasi::cli::stderr::Host for RuntimeWorkerState {
    async fn get_stderr(&mut self) -> Resource<DynOutputStream> {
        let s: DynOutputStream = Box::new(CoreStderrStream);
        self.table.push(s).expect("resource table push stderr")
    }
}

impl bindings::wasi::cli::terminal_input::Host for RuntimeWorkerState {}
impl bindings::wasi::cli::terminal_input::HostTerminalInput for RuntimeWorkerState {
    async fn drop(&mut self, rep: Resource<TerminalInput>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep);
        Ok(())
    }
}

impl bindings::wasi::cli::terminal_output::Host for RuntimeWorkerState {}
impl bindings::wasi::cli::terminal_output::HostTerminalOutput for RuntimeWorkerState {
    async fn drop(&mut self, rep: Resource<TerminalOutput>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep);
        Ok(())
    }
}

impl bindings::wasi::cli::terminal_stdin::Host for RuntimeWorkerState {
    async fn get_terminal_stdin(&mut self) -> Option<Resource<TerminalInput>> {
        None
    }
}

impl bindings::wasi::cli::terminal_stdout::Host for RuntimeWorkerState {
    async fn get_terminal_stdout(&mut self) -> Option<Resource<TerminalOutput>> {
        None
    }
}

impl bindings::wasi::cli::terminal_stderr::Host for RuntimeWorkerState {
    async fn get_terminal_stderr(&mut self) -> Option<Resource<TerminalOutput>> {
        None
    }
}

/// Registers ZERO-network, ZERO-filesystem, ZERO-tokio WASI Preview 2 CLI/clocks/random/io
/// interfaces on `linker`.
pub fn add_core_wasi_to_linker(linker: &mut Linker<RuntimeWorkerState>) -> anyhow::Result<()> {
    wasmtime_wasi_io::add_to_linker_async(linker).map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::clocks::wall_clock::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::clocks::monotonic_clock::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::random::random::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::random::insecure::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::random::insecure_seed::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::cli::environment::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::cli::exit::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::cli::stdin::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::cli::stdout::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::cli::stderr::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::cli::terminal_input::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::cli::terminal_output::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::cli::terminal_stdin::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::cli::terminal_stdout::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    bindings::wasi::cli::terminal_stderr::add_to_linker::<_, HasSelf<_>>(linker, |s| s)
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    Ok(())
}

/// Minimal zero-dependency single-threaded async executor for non-network CLI executables.
/// Uses ONLY `std::thread::park` / `unpark` — zero Tokio, zero epoll/kqueue, zero sockets!
pub fn block_on_core<F: Future>(fut: F) -> F::Output {
    struct ThreadWaker(std::thread::Thread);
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(fut);
    loop {
        match Pin::as_mut(&mut fut).poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => std::thread::park(),
        }
    }
}
