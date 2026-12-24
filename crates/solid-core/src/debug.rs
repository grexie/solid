//! Built-in core runtime debugger & telemetry hub (`solid-debug`).
//!
//! Provides local and token-authenticated remote debugging + real-time metrics
//! so developers and AI coding agents can inspect, stream events from, and control
//! live Solid workers and packaged executables over HTTP/JSON + SSE.

use crate::metering::{ExecutionReport, WorkerOutcome};
use crate::supervisor::{WorkerControl, WorkerStateKind};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, Semaphore};
use wasmtime_wasi_http::io::TokioIo;

const MAX_RETAINED_WORKERS: usize = 256;
const MAX_RETAINED_EVENTS: usize = 1024;
const MAX_LOG_TAIL_BYTES: usize = 16 * 1024;
const MAX_DEBUG_POST_BODY_BYTES: usize = 4 * 1024;
const MAX_DEBUG_CONNS: usize = 64;
const DEBUG_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Minimal `hyper::rt::Timer` backed by `tokio::time::Sleep` for HTTP header read timeouts.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TokioTimer;

struct TokioSleep(std::pin::Pin<Box<tokio::time::Sleep>>);

impl std::future::Future for TokioSleep {
    type Output = ();
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        self.0.as_mut().poll(cx)
    }
}

impl hyper::rt::Sleep for TokioSleep {}

impl hyper::rt::Timer for TokioTimer {
    fn sleep(&self, duration: Duration) -> std::pin::Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(TokioSleep(Box::pin(tokio::time::sleep(duration))))
    }

    fn sleep_until(&self, deadline: Instant) -> std::pin::Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(TokioSleep(Box::pin(tokio::time::sleep_until(
            tokio::time::Instant::from_std(deadline),
        ))))
    }
}

/// Structured debug event emitted by the core runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebugEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub worker_id: u64,
    pub kind: String,
    pub detail: serde_json::Value,
}

/// Live or completed worker debug snapshot exposed to local and remote debuggers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerDebugSnapshot {
    pub id: u64,
    pub args: Vec<String>,
    pub fs_policy: String,
    pub net_policy: String,
    pub state: String,
    pub fuel_budget: Option<u64>,
    pub fuel_consumed: Option<u64>,
    pub elapsed_ms: f64,
    pub network_egress_bytes: u64,
    pub error: Option<String>,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

/// Aggregate runtime telemetry metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeMetrics {
    pub uptime_ms: u64,
    pub total_workers_spawned: u64,
    pub active_workers: u64,
    pub completed_workers: u64,
    pub out_of_fuel_workers: u64,
    pub timed_out_workers: u64,
    pub cancelled_workers: u64,
    pub trapped_workers: u64,
    pub total_fuel_consumed: u64,
    pub total_network_egress_bytes: u64,
}

struct TrackedWorker {
    snapshot: WorkerDebugSnapshot,
    control: Arc<WorkerControl>,
    started_at: Instant,
}

/// Central thread-safe debug & telemetry hub owned by a `SolidEngine` / `Supervisor`.
#[derive(Clone)]
pub struct DebugHub {
    inner: Arc<DebugHubInner>,
}

struct DebugHubInner {
    started_at: Instant,
    next_seq: AtomicU64,
    total_spawned: AtomicU64,
    active_workers: AtomicU64,
    completed: AtomicU64,
    out_of_fuel: AtomicU64,
    timed_out: AtomicU64,
    cancelled: AtomicU64,
    trapped: AtomicU64,
    total_fuel: AtomicU64,
    total_egress: AtomicU64,
    workers: Mutex<HashMap<u64, TrackedWorker>>,
    worker_order: Mutex<VecDeque<u64>>,
    events: Mutex<VecDeque<DebugEvent>>,
    events_tx: broadcast::Sender<DebugEvent>,
}

impl Default for DebugHub {
    fn default() -> Self {
        Self::new()
    }
}

impl DebugHub {
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(512);
        Self {
            inner: Arc::new(DebugHubInner {
                started_at: Instant::now(),
                next_seq: AtomicU64::new(1),
                total_spawned: AtomicU64::new(0),
                active_workers: AtomicU64::new(0),
                completed: AtomicU64::new(0),
                out_of_fuel: AtomicU64::new(0),
                timed_out: AtomicU64::new(0),
                cancelled: AtomicU64::new(0),
                trapped: AtomicU64::new(0),
                total_fuel: AtomicU64::new(0),
                total_egress: AtomicU64::new(0),
                workers: Mutex::new(HashMap::new()),
                worker_order: Mutex::new(VecDeque::new()),
                events: Mutex::new(VecDeque::new()),
                events_tx,
            }),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DebugEvent> {
        self.inner.events_tx.subscribe()
    }

    pub fn emit(&self, worker_id: u64, kind: &str, detail: serde_json::Value) {
        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed);
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let ev = DebugEvent {
            seq,
            timestamp_ms,
            worker_id,
            kind: kind.to_string(),
            detail,
        };
        {
            let mut buf = self.inner.events.lock().unwrap_or_else(|e| e.into_inner());
            if buf.len() >= MAX_RETAINED_EVENTS {
                buf.pop_front();
            }
            buf.push_back(ev.clone());
        }
        let _ = self.inner.events_tx.send(ev);
    }

    pub(crate) fn record_spawn(
        &self,
        id: u64,
        args: Vec<String>,
        fs_policy: String,
        net_policy: String,
        fuel_budget: Option<u64>,
        control: Arc<WorkerControl>,
    ) {
        self.inner.total_spawned.fetch_add(1, Ordering::Relaxed);
        self.inner.active_workers.fetch_add(1, Ordering::Relaxed);

        let snap = WorkerDebugSnapshot {
            id,
            args: args.clone(),
            fs_policy: fs_policy.clone(),
            net_policy: net_policy.clone(),
            state: "Running".to_string(),
            fuel_budget,
            fuel_consumed: None,
            elapsed_ms: 0.0,
            network_egress_bytes: 0,
            error: None,
            stdout_tail: String::new(),
            stderr_tail: String::new(),
        };

        {
            let mut map = self.inner.workers.lock().unwrap_or_else(|e| e.into_inner());
            let mut order = self
                .inner
                .worker_order
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(
                id,
                TrackedWorker {
                    snapshot: snap,
                    control,
                    started_at: Instant::now(),
                },
            );
            order.push_back(id);
            while order.len() > MAX_RETAINED_WORKERS {
                // Evict completed/terminated workers FIRST so active running workers stay tracked.
                if let Some(pos) = order.iter().position(|wid| {
                    map.get(wid)
                        .map(|w| w.control.current_state() != WorkerStateKind::Running)
                        .unwrap_or(true)
                }) {
                    if let Some(evicted) = order.remove(pos) {
                        map.remove(&evicted);
                    }
                } else if let Some(oldest) = order.pop_front() {
                    map.remove(&oldest);
                }
            }
        }

        self.emit(
            id,
            "worker.spawned",
            serde_json::json!({
                "args": args,
                "fs_policy": fs_policy,
                "net_policy": net_policy,
                "fuel_budget": fuel_budget,
            }),
        );
    }

    pub(crate) fn record_finish(&self, id: u64, report: &ExecutionReport) {
        self.inner.active_workers.fetch_sub(1, Ordering::Relaxed);
        if let Some(f) = report.fuel_consumed {
            self.inner.total_fuel.fetch_add(f, Ordering::Relaxed);
        }
        self.inner
            .total_egress
            .fetch_add(report.network_egress_bytes, Ordering::Relaxed);

        let (state_str, err_opt) = match &report.outcome {
            WorkerOutcome::Completed => {
                self.inner.completed.fetch_add(1, Ordering::Relaxed);
                ("Completed".to_string(), None)
            }
            WorkerOutcome::OutOfFuel => {
                self.inner.out_of_fuel.fetch_add(1, Ordering::Relaxed);
                ("OutOfFuel".to_string(), Some("fuel exhausted".to_string()))
            }
            WorkerOutcome::TimedOut => {
                self.inner.timed_out.fetch_add(1, Ordering::Relaxed);
                ("TimedOut".to_string(), Some("epoch deadline exceeded".to_string()))
            }
            WorkerOutcome::Cancelled => {
                self.inner.cancelled.fetch_add(1, Ordering::Relaxed);
                ("Cancelled".to_string(), None)
            }
            WorkerOutcome::Trapped(msg) => {
                self.inner.trapped.fetch_add(1, Ordering::Relaxed);
                ("Trapped".to_string(), Some(msg.clone()))
            }
        };

        let stdout_tail = tail_utf8(&report.stdout, MAX_LOG_TAIL_BYTES);
        let stderr_tail = tail_utf8(&report.stderr, MAX_LOG_TAIL_BYTES);

        if let Some(entry) = self
            .inner
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&id)
        {
            entry.snapshot.state = state_str.clone();
            entry.snapshot.fuel_consumed = report.fuel_consumed;
            entry.snapshot.elapsed_ms = report.elapsed.as_secs_f64() * 1000.0;
            entry.snapshot.network_egress_bytes = report.network_egress_bytes;
            entry.snapshot.error = err_opt.clone();
            entry.snapshot.stdout_tail = stdout_tail;
            entry.snapshot.stderr_tail = stderr_tail;
        }

        self.emit(
            id,
            "worker.finished",
            serde_json::json!({
                "outcome": state_str,
                "fuel_consumed": report.fuel_consumed,
                "elapsed_ms": report.elapsed.as_secs_f64() * 1000.0,
                "network_egress_bytes": report.network_egress_bytes,
                "error": err_opt,
            }),
        );
    }

    pub fn metrics(&self) -> RuntimeMetrics {
        RuntimeMetrics {
            uptime_ms: self.inner.started_at.elapsed().as_millis() as u64,
            total_workers_spawned: self.inner.total_spawned.load(Ordering::Relaxed),
            active_workers: self.inner.active_workers.load(Ordering::Relaxed),
            completed_workers: self.inner.completed.load(Ordering::Relaxed),
            out_of_fuel_workers: self.inner.out_of_fuel.load(Ordering::Relaxed),
            timed_out_workers: self.inner.timed_out.load(Ordering::Relaxed),
            cancelled_workers: self.inner.cancelled.load(Ordering::Relaxed),
            trapped_workers: self.inner.trapped.load(Ordering::Relaxed),
            total_fuel_consumed: self.inner.total_fuel.load(Ordering::Relaxed),
            total_network_egress_bytes: self.inner.total_egress.load(Ordering::Relaxed),
        }
    }

    pub fn prometheus_metrics(&self) -> String {
        let m = self.metrics();
        format!(
            "# HELP solid_workers_spawned_total Total Solid workers spawned\n\
# TYPE solid_workers_spawned_total counter\n\
solid_workers_spawned_total {}\n\
# HELP solid_workers_active Currently running Solid workers\n\
# TYPE solid_workers_active gauge\n\
solid_workers_active {}\n\
# HELP solid_workers_completed_total Completed workers\n\
# TYPE solid_workers_completed_total counter\n\
solid_workers_completed_total {}\n\
# HELP solid_workers_out_of_fuel_total Workers terminated by fuel exhaustion\n\
# TYPE solid_workers_out_of_fuel_total counter\n\
solid_workers_out_of_fuel_total {}\n\
# HELP solid_workers_timed_out_total Workers terminated by epoch deadline\n\
# TYPE solid_workers_timed_out_total counter\n\
solid_workers_timed_out_total {}\n\
# HELP solid_workers_trapped_total Workers terminated by trap\n\
# TYPE solid_workers_trapped_total counter\n\
solid_workers_trapped_total {}\n\
# HELP solid_fuel_consumed_total Total Wasm fuel consumed\n\
# TYPE solid_fuel_consumed_total counter\n\
solid_fuel_consumed_total {}\n\
# HELP solid_network_egress_bytes_total Total metered network egress bytes\n\
# TYPE solid_network_egress_bytes_total counter\n\
solid_network_egress_bytes_total {}\n",
            m.total_workers_spawned,
            m.active_workers,
            m.completed_workers,
            m.out_of_fuel_workers,
            m.timed_out_workers,
            m.trapped_workers,
            m.total_fuel_consumed,
            m.total_network_egress_bytes
        )
    }

    pub fn list_workers(&self) -> Vec<WorkerDebugSnapshot> {
        let map = self.inner.workers.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<WorkerDebugSnapshot> = map
            .values()
            .map(|w| {
                let mut snap = w.snapshot.clone();
                if w.control.current_state() == WorkerStateKind::Running {
                    snap.elapsed_ms = w.started_at.elapsed().as_secs_f64() * 1000.0;
                }
                snap
            })
            .collect();
        out.sort_by_key(|w| w.id);
        out
    }

    pub fn get_worker(&self, id: u64) -> Option<WorkerDebugSnapshot> {
        let map = self.inner.workers.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&id).map(|w| {
            let mut snap = w.snapshot.clone();
            if w.control.current_state() == WorkerStateKind::Running {
                snap.elapsed_ms = w.started_at.elapsed().as_secs_f64() * 1000.0;
            }
            snap
        })
    }

    pub fn cancel_worker(&self, id: u64) -> Result<(), String> {
        let ctrl = self
            .inner
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .map(|w| w.control.clone())
            .ok_or_else(|| format!("worker {id} not found"))?;
        ctrl.request_cancel();
        self.emit(id, "debug.cancel", serde_json::json!({}));
        Ok(())
    }

    pub fn add_fuel(&self, id: u64, delta: u64) -> Result<(), String> {
        let ctrl = self
            .inner
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .map(|w| w.control.clone())
            .ok_or_else(|| format!("worker {id} not found"))?;
        ctrl.request_add_fuel(delta);
        self.emit(id, "debug.add_fuel", serde_json::json!({ "delta": delta }));
        Ok(())
    }

    pub fn recent_events(&self, since_seq: u64, limit: usize) -> Vec<DebugEvent> {
        let buf = self.inner.events.lock().unwrap_or_else(|e| e.into_inner());
        buf.iter()
            .filter(|e| e.seq > since_seq)
            .rev()
            .take(limit.min(MAX_RETAINED_EVENTS))
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }
}

/// Handle to a running token-authenticated remote debug HTTP server (`solid-debug`).
pub struct DebugServerHandle {
    pub local_addr: SocketAddr,
    pub auth_token: String,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl DebugServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
    }
}

/// Starts a token-authenticated remote debug & metrics HTTP server bound to `bind_addr`.
///
/// Agents and developers authenticate with `Authorization: Bearer <auth_token>`.
pub async fn start_debug_server(
    hub: DebugHub,
    bind_addr: SocketAddr,
    auth_token: String,
) -> anyhow::Result<DebugServerHandle> {
    anyhow::ensure!(
        !auth_token.trim().is_empty(),
        "debug server auth_token must be non-empty"
    );
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let expected_auth = Arc::new(format!("Bearer {auth_token}"));

    let conn_sem = Arc::new(Semaphore::new(MAX_DEBUG_CONNS));

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let (stream, _) = match res {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let hub_c = hub.clone();
                    let auth_c = expected_auth.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let io = TokioIo::new(stream);
                        let svc = hyper::service::service_fn(move |req| {
                            let hub_c = hub_c.clone();
                            let auth_c = auth_c.clone();
                            async move {
                                Ok::<_, std::convert::Infallible>(
                                    handle_debug_req(req, hub_c, &auth_c).await,
                                )
                            }
                        });
                        let _ = tokio::time::timeout(
                            Duration::from_secs(30),
                            hyper::server::conn::http1::Builder::new()
                                .timer(TokioTimer)
                                .header_read_timeout(DEBUG_HEADER_READ_TIMEOUT)
                                .keep_alive(false)
                                .serve_connection(io, svc),
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok(DebugServerHandle {
        local_addr,
        auth_token,
        shutdown: Some(shutdown_tx),
        join: Some(join),
    })
}

async fn handle_debug_req(
    req: hyper::Request<hyper::body::Incoming>,
    hub: DebugHub,
    expected_auth: &str,
) -> hyper::Response<Full<Bytes>> {
    // Constant-time bearer token verification on every remote debug endpoint.
    let provided = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let auth_ok = !expected_auth.is_empty()
        && bool::from(provided.as_bytes().ct_eq(expected_auth.as_bytes()));
    if !auth_ok {
        return json_resp(401, &serde_json::json!({"error": "unauthorized"}).to_string());
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    if method == hyper::Method::GET && path == "/debug/v1/health" {
        return json_resp(
            200,
            &serde_json::json!({
                "status": "ok",
                "debugger": "solid-debug/0.1",
                "uptime_ms": hub.metrics().uptime_ms
            })
            .to_string(),
        );
    }

    if method == hyper::Method::GET && path == "/debug/v1/metrics" {
        if query.contains("format=prometheus") {
            return hyper::Response::builder()
                .status(200)
                .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                .body(Full::new(Bytes::from(hub.prometheus_metrics())))
                .unwrap();
        }
        return json_resp(200, &serde_json::to_string(&hub.metrics()).unwrap());
    }

    if method == hyper::Method::GET && path == "/debug/v1/workers" {
        return json_resp(200, &serde_json::to_string(&hub.list_workers()).unwrap());
    }

    if method == hyper::Method::GET && path == "/debug/v1/events" {
        let since = parse_query_u64(&query, "since").unwrap_or(0);
        let limit = parse_query_u64(&query, "limit").unwrap_or(100) as usize;
        let evs = hub.recent_events(since, limit);
        return json_resp(200, &serde_json::to_string(&evs).unwrap());
    }

    if let Some(rest) = path.strip_prefix("/debug/v1/workers/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if let Ok(id) = parts[0].parse::<u64>() {
            if parts.len() == 1 && method == hyper::Method::GET {
                return match hub.get_worker(id) {
                    Some(w) => json_resp(200, &serde_json::to_string(&w).unwrap()),
                    None => json_resp(404, &serde_json::json!({"error": "worker not found"}).to_string()),
                };
            }
            if parts.len() == 2 && parts[1] == "cancel" && method == hyper::Method::POST {
                return match hub.cancel_worker(id) {
                    Ok(()) => json_resp(200, &serde_json::json!({"cancelled": id}).to_string()),
                    Err(e) => json_resp(404, &serde_json::json!({"error": e}).to_string()),
                };
            }
            if parts.len() == 2 && parts[1] == "add-fuel" && method == hyper::Method::POST {
                let mut incoming = req.into_body();
                let mut body = BytesMut::new();
                let read_res = tokio::time::timeout(Duration::from_secs(10), async {
                    while let Some(frame_res) = incoming.frame().await {
                        let frame = match frame_res {
                            Ok(f) => f,
                            Err(e) => return Err((400u16, e.to_string())),
                        };
                        if let Ok(data) = frame.into_data() {
                            if body.len().saturating_add(data.len()) > MAX_DEBUG_POST_BODY_BYTES {
                                return Err((413u16, "request body exceeds 4 KiB limit".to_string()));
                            }
                            body.extend_from_slice(&data);
                        }
                    }
                    Ok(())
                })
                .await;
                match read_res {
                    Ok(Ok(())) => {}
                    Ok(Err((code, msg))) => {
                        return json_resp(code, &serde_json::json!({"error": msg}).to_string());
                    }
                    Err(_) => {
                        return json_resp(
                            408,
                            &serde_json::json!({"error": "request body read timed out"}).to_string(),
                        );
                    }
                }
                #[derive(Deserialize)]
                struct FuelReq {
                    delta: u64,
                }
                let parsed: Result<FuelReq, _> = serde_json::from_slice(&body);
                return match parsed {
                    Ok(f) => match hub.add_fuel(id, f.delta) {
                        Ok(()) => json_resp(
                            200,
                            &serde_json::json!({"worker_id": id, "fuel_added": f.delta}).to_string(),
                        ),
                        Err(e) => json_resp(404, &serde_json::json!({"error": e}).to_string()),
                    },
                    Err(e) => json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string()),
                };
            }
        }
    }

    json_resp(404, &serde_json::json!({"error": "not found"}).to_string())
}

fn parse_query_u64(query: &str, key: &str) -> Option<u64> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            v.parse::<u64>().ok()
        } else {
            None
        }
    })
}

fn json_resp(status: u16, body: &str) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
        .unwrap()
}

fn tail_utf8(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.len() <= max_bytes {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        String::from_utf8_lossy(&bytes[bytes.len() - max_bytes..]).into_owned()
    }
}

/// Generates a cryptographically secure random 32-char hex token for securing remote debug sessions.
///
/// Fails hard (panics) rather than silently falling back to zero bytes or wall-clock time if the
/// OS CSPRNG is unavailable.
pub fn generate_debug_token() -> String {
    let mut seed = [0u8; 16];
    getrandom::getrandom(&mut seed)
        .expect("OS CSPRNG unavailable while generating debug auth token");
    let mut s = String::with_capacity(32);
    for b in seed {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_token_is_32_hex_chars_and_unique() {
        let t1 = generate_debug_token();
        let t2 = generate_debug_token();
        assert_eq!(t1.len(), 32);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(t1, t2);
    }
}
