mod config;
pub mod decoy;
mod flood;
pub use crate::model::ja4h;
pub mod listen;
mod pages;
pub mod persona;
pub mod proxy_proto;
pub mod raw_head;
pub mod skiplog;
pub mod tarpit;
pub mod tls_hello;
mod upload;
pub mod webshell;

pub use config::TrapConfig;

use crate::classify::{BotTells, Classifier, RequestView};
use crate::config::Config;
use crate::intel::geo::GeoIp;
use crate::intel::tor::TorExitList;
use crate::lock::{MutexExt, RwLockExt};
use crate::store::{Store, requests::NewRequest};
use anyhow::Result;
use axum::{
    Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode, Version, header},
    response::{Html, IntoResponse, Response},
    routing::{any, get, post},
};
use futures::StreamExt;
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tracing::{debug, warn};

const COLLECTOR_JS: &str = include_str!("../fingerprint/collector.js");

/// Largest request body the trap stores. Real exploit payloads are tiny;
/// a cap keeps a flood of multi-megabyte POSTs from exhausting memory (every
/// body is held whole and replicated to every cluster node). A longer body
/// is cut, not refused: the request is still recorded and answered.
const MAX_BODY: usize = 64 * 1024;
/// Past `MAX_BODY` the rest of a body is read and counted, not kept, up to
/// this many bytes in all; then reading stops.
const MAX_BODY_DRAIN: u64 = 1024 * 1024;
/// How long the trap waits for a body.
const BODY_TIMEOUT: Duration = Duration::from_secs(20);

/// Fixed-window per-IP limit for the unauthenticated helper endpoints.
const HELPER_LIMIT: u32 = 30;
const HELPER_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
/// `/panel`'s own limit, in the same window: one page view polls it up to
/// eight times, so it has room for several a minute and never uses up the
/// budget `/collect` needs.
const PANEL_LIMIT: u32 = 60;

pub struct TrapState {
    pub store: Store,
    /// Writes; replicated in a cluster.
    pub recorder: crate::store::recorder::Recorder,
    pub cfg: Config,
    /// The rules built into the binary ([`Classifier::builtin`]).
    pub classifier: &'static Classifier,
    pub geo: Arc<RwLock<Option<GeoIp>>>,
    pub tor: Arc<RwLock<TorExitList>>,
    pub notifier: crate::events::Notifier,
    /// Per-IP rate limiter for `/collect` and `/claim`.
    pub helper_rate: RateLimiter,
    /// Per-IP rate limiter for `/panel`.
    pub panel_rate: RateLimiter,
    /// Runtime scan settings; the trap reads the rescan cooldown from it.
    pub pace: crate::scan::pace::SharedPace,
    /// The upload store's bounds as set now ([`crate::settings::Settings`]
    /// keeps them current), so telling an upload apart reads no database.
    pub uploads: Arc<RwLock<crate::store::uploads::Limits>>,
    /// The paths this node's uploads were answered at, for the requests
    /// that come to them after.
    pub webshells: Arc<webshell::PathMap>,
    /// Flood protection for the recording path.
    pub guards: Guards,
    /// The slow answer for severity-4 sources; shared with the admin's
    /// Status page, and kept across listener restarts.
    pub tarpit: Arc<tarpit::Tarpit>,
    /// Legacy MCP SSE streams on this node.
    pub sse: Arc<decoy::sse::SseHub>,
}

/// In-memory state that keeps floods off the database.
#[derive(Default)]
pub struct Guards {
    /// Which requests are recorded in full (`[trap]` record_rate).
    flood: flood::FloodGate,
    /// Intel results recorded moments ago.
    intel: flood::IntelCache,
    /// Light rows of the requests the flood gate skips.
    pub skips: skiplog::SkipLog,
    /// Trap requests being handled or recorded right now.
    in_flight: std::sync::Arc<Counter>,
    /// Bounds the recordings running apart from their answers.
    recording: RecordSlots,
    /// Bounds the bodies held from reading to recording.
    bodies: BodyBudget,
    /// Which uploads may bring content (`uploads.per_source`).
    uploads: flood::UploadGate,
}

/// Bytes of request bodies held at once, across the trap's listeners, from
/// the first byte read until the request is recorded. Bodies are read
/// before a recording slot is free, so without it every connection's
/// HTTP/2 streams could each hold [`MAX_BODY`]. A body that does not fit is
/// not kept, and its request leaves a light row only, as in a flood.
const BODY_BUDGET: usize = 64 * 1024 * 1024;

struct BodyBudget(Arc<Budget>);

struct Budget {
    cap: usize,
    used: std::sync::atomic::AtomicUsize,
}

impl Default for BodyBudget {
    fn default() -> Self {
        Self::new(BODY_BUDGET)
    }
}

impl BodyBudget {
    fn new(cap: usize) -> Self {
        Self(Arc::new(Budget {
            cap,
            used: Default::default(),
        }))
    }

    fn hold(&self) -> BodyHold {
        BodyHold {
            budget: self.0.clone(),
            n: 0,
        }
    }
}

/// Body bytes held against the [`BodyBudget`] until dropped.
struct BodyHold {
    budget: Arc<Budget>,
    n: usize,
}

impl BodyHold {
    /// Hold `by` more bytes; false, holding nothing more, if they do not fit.
    fn grow(&mut self, by: usize) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        let b = &self.budget;
        let mut used = b.used.load(SeqCst);
        let fits = loop {
            let Some(next) = used.checked_add(by).filter(|t| *t <= b.cap) else {
                break false;
            };
            match b.used.compare_exchange_weak(used, next, SeqCst, SeqCst) {
                Ok(_) => break true,
                Err(now) => used = now,
            }
        };
        if fits {
            self.n += by;
        }
        fits
    }
}

impl Drop for BodyHold {
    fn drop(&mut self) {
        self.budget
            .used
            .fetch_sub(self.n, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Recordings that may run at once. A request waits for a slot before it
/// is answered, so a flood against a slow database is held up as when the
/// handler recorded inline, instead of piling up tasks and bodies.
const MAX_RECORDING: usize = 1024;

struct RecordSlots(std::sync::Arc<tokio::sync::Semaphore>);

impl Default for RecordSlots {
    fn default() -> Self {
        Self(std::sync::Arc::new(tokio::sync::Semaphore::new(
            MAX_RECORDING,
        )))
    }
}

impl Guards {
    /// Guards with room for `bytes` of bodies (see [`BODY_BUDGET`]).
    pub fn with_body_budget(bytes: usize) -> Self {
        Self {
            bodies: BodyBudget::new(bytes),
            ..Default::default()
        }
    }

    /// Count a request as in flight until the returned guard is dropped.
    pub fn enter(&self) -> InFlight {
        self.in_flight
            .n
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        InFlight(self.in_flight.clone())
    }

    /// A recording slot, waited for while [`MAX_RECORDING`] are running.
    #[expect(
        clippy::expect_used,
        reason = "the recording semaphore is never closed"
    )]
    async fn slot(&self) -> tokio::sync::OwnedSemaphorePermit {
        self.recording
            .0
            .clone()
            .acquire_owned()
            .await
            .expect("the semaphore is never closed")
    }

    fn in_flight(&self) -> usize {
        self.in_flight.n.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Wait until no request is in flight: every request answered so far
    /// is recorded (requests are recorded after they are answered).
    pub async fn settled(&self) {
        loop {
            // Registered before the check, so a last guard dropped in
            // between still wakes us.
            let idle = self.in_flight.idle.notified();
            if self.in_flight() == 0 {
                return;
            }
            idle.await;
        }
    }
}

/// Requests in flight, and a wake-up for whoever waits for none.
#[derive(Default)]
struct Counter {
    n: std::sync::atomic::AtomicUsize,
    idle: tokio::sync::Notify,
}

/// A trap request in progress (see [`Guards::enter`]).
pub struct InFlight(std::sync::Arc<Counter>);

impl Drop for InFlight {
    fn drop(&mut self) {
        if self.0.n.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// Write a batch of light rows; a failure is logged, the requests were
/// answered either way.
async fn write_skips(state: &TrapState, b: skiplog::Batch) {
    let ip = b.ip.to_string();
    if let Err(e) = state
        .recorder
        .insert_skip_batch(&ip, b.dropped, b.rows)
        .await
    {
        warn!(%ip, error = %e, "trap: recording skipped requests failed");
    }
}

/// Longest a stopping trap waits for requests in progress to finish: less
/// than the daemon's own shutdown grace, which aborts the trap after it, so
/// the final write still happens.
const STOP_GRACE: Duration = crate::SHUTDOWN_GRACE.saturating_sub(Duration::from_secs(2));

/// Write the light rows that have waited long enough, every few seconds,
/// until `shutdown`.
pub async fn flush_skips(state: Arc<TrapState>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            _ = shutdown.changed() => {
                // Nothing buffered is lost on a clean stop: requests still
                // being handled may note light rows, so wait for them (at
                // most as long as a connection may last), writing as they
                // come, then write the rest.
                let until = Instant::now() + STOP_GRACE;
                loop {
                    for b in state.guards.skips.take_older(Duration::ZERO, Instant::now()) {
                        write_skips(&state, b).await;
                    }
                    if state.guards.in_flight() == 0 || Instant::now() >= until {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                for b in state.guards.skips.take_older(Duration::ZERO, Instant::now()) {
                    write_skips(&state, b).await;
                }
                return;
            }
        }
        for b in state
            .guards
            .skips
            .take_older(Duration::from_secs(10), Instant::now())
        {
            write_skips(&state, b).await;
        }
    }
}

/// Minimal fixed-window rate limiter, per source (IPv6 by /64, see
/// [`crate::net::source_key`]). Bounded in size so an attacker rotating
/// sources cannot grow it without limit: windows are forgotten oldest first,
/// once over or once more than [`RateLimiter::MAX_TRACKED`] are open, each
/// at most once, so no request pays for more than its share.
#[derive(Default)]
pub struct RateLimiter {
    windows: Mutex<Windows>,
}

#[derive(Default)]
struct Windows {
    /// Per source: when its window opened, and the hits in it.
    open: HashMap<IpAddr, (Instant, u32)>,
    /// Windows in the order they opened; one whose source has opened
    /// another since is stale and skipped.
    order: std::collections::VecDeque<(IpAddr, Instant)>,
}

impl RateLimiter {
    const MAX_TRACKED: usize = 100_000;

    /// Returns true if this hit is allowed (under the limit for its window).
    fn allow(&self, ip: IpAddr, limit: u32, window: std::time::Duration) -> bool {
        self.allow_at(ip, limit, window, Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, limit: u32, window: Duration, now: Instant) -> bool {
        let key = crate::net::source_key(ip);
        let mut w = self.windows.lock_or_recover();
        let Windows { open, order } = &mut *w;
        while let Some(&(k, start)) = order.front() {
            if now.saturating_duration_since(start) < window && open.len() < Self::MAX_TRACKED {
                break;
            }
            order.pop_front();
            if open.get(&k).is_some_and(|e| e.0 == start) {
                open.remove(&k);
            }
        }
        let e = open.entry(key).or_insert((now, 0));
        if e.1 == 0 || now.saturating_duration_since(e.0) >= window {
            *e = (now, 0);
            order.push_back((key, now));
        }
        e.1 += 1;
        e.1 <= limit
    }
}

impl TrapState {
    /// How a counter-scan is queued: the rescan cooldown and the `[scan]`
    /// evidence cap and queue budgets (`scan::guard`).
    fn enqueue_policy(&self) -> crate::scan::guard::EnqueuePolicy {
        crate::scan::guard::EnqueuePolicy::new(&self.cfg.scan.safety, self.pace.cooldown_hours())
    }

    pub fn for_test(store: Store, cfg: Config) -> Self {
        let classifier = Classifier::builtin();
        let pace =
            crate::scan::pace::SharedPace::new(crate::scan::pace::Pace::from_config(&cfg.scan));
        Self {
            pace,
            recorder: store.local(),
            store,
            classifier,
            geo: Arc::new(RwLock::new(None)),
            tor: Arc::new(RwLock::new(TorExitList::default())),
            notifier: Default::default(),
            helper_rate: RateLimiter::default(),
            panel_rate: RateLimiter::default(),
            uploads: Default::default(),
            webshells: Default::default(),
            guards: Guards::default(),
            // Off: a test's severity-4 request would hold the next one for
            // the whole hold. Tests of the tarpit set their own.
            tarpit: Arc::new(tarpit::Tarpit::off()),
            sse: Arc::new(decoy::sse::SseHub::new(&cfg.trap)),
            cfg,
        }
    }
}

/// The trap's routes. The helper endpoints the trap page uses sit under
/// `trap.helper_prefix`; everything else is the trap. The helpers take no
/// extractor that can fail: a request they cannot take goes to [`trap`].
pub fn router(state: Arc<TrapState>) -> Router {
    let p = state.cfg.trap.helper_prefix.clone();
    Router::new()
        .route(&format!("{p}/claim"), post(claim_handler))
        .route(&format!("{p}/collect"), post(collect_handler))
        .route(&format!("{p}/panel"), get(panel_handler))
        .route(&format!("{p}/collect.js"), get(collector_js))
        .fallback(any(trap_handler))
        // A wrong method on a helper path is the trap too: axum's own 405
        // would go unrecorded and give the helpers away.
        .method_not_allowed_fallback(trap_handler)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            persona_banner,
        ))
        .with_state(state)
}

/// Every trap response carries the banner of the persona the request is
/// recorded under: the same node key and host
/// ([`crate::canary::site::served_host`] over the same header values), so
/// the same persona.
async fn persona_banner(
    State(state): State<Arc<TrapState>>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()))
        .filter(|h| h.len() <= crate::canary::site::HOST_MAX);
    let node_id = state.recorder.node_id();
    let p = persona::resolve(node_id.as_ref().map(|n| &n.0[..]), host.as_deref());
    let mut resp = next.run(req).await;
    p.stamp(resp.headers_mut());
    resp
}

/// One `X-Forwarded-For` entry: an address, optionally with a port
/// (`203.0.113.9:4711`, `[2001:db8::1]:4711`, `[2001:db8::1]`).
fn parse_xff_entry(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| {
            s.strip_prefix('[')
                .and_then(|r| r.strip_suffix(']'))
                .and_then(|r| r.parse::<IpAddr>().ok())
        })
}

/// Source IP from `X-Forwarded-For`, trusting only hops we control.
///
/// `X-Forwarded-For` is `client, proxy1, proxy2, …` with each proxy appending
/// the address it received the connection from. Only entries written by a
/// trusted proxy can be believed, so we start at the direct peer and walk the
/// header right-to-left, stepping over each hop that is itself trusted; the
/// first address that is not a trusted proxy is the real client. Taking the
/// first (leftmost) entry, or a single fixed position, lets a client forge its
/// address — a proxy that appends rather than replaces keeps a
/// client-supplied entry. Addresses are canonicalised so an
/// IPv4-mapped IPv6 hop matches IPv4 trust CIDRs. All `x-forwarded-for` header
/// lines are considered, newest last, and values are parsed from raw bytes so
/// a non-ASCII byte cannot blank the header and pin everything on the proxy.
///
/// Entries may carry a port (`ip:port`, `[v6]:port`). An entry that is not
/// an address at all stops the walk at the last trusted hop (fail closed):
/// skipping it would let a forged entry further left stand in for the one a
/// trusted proxy wrote. Empty entries (`a,,b`) are skipped.
pub fn client_ip(headers: &HeaderMap, fallback: IpAddr, trusted: &[IpNet]) -> IpAddr {
    let fallback = crate::net::canonical(fallback);
    let is_trusted = |ip: &IpAddr| {
        trusted
            .iter()
            .any(|n| n.contains(&crate::net::canonical(*ip)))
    };
    if !is_trusted(&fallback) {
        // The direct peer is not a trusted proxy: believe only the peer.
        return fallback;
    }
    // Every XFF entry across all header lines, left to right.
    let entries: Vec<String> = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|v| {
            String::from_utf8_lossy(v.as_bytes())
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .collect();
    // Walk right to left, skipping trusted hops; the first untrusted one wins.
    let mut last_trusted = fallback;
    for e in entries.iter().rev() {
        let Some(ip) = parse_xff_entry(e) else {
            return last_trusted;
        };
        let ip = crate::net::canonical(ip);
        if !is_trusted(&ip) {
            return ip;
        }
        last_trusted = ip;
    }
    // Every entry (and the peer) is trusted, or there were none: use the peer.
    fallback
}

/// A request body as far as the trap keeps it.
struct ReadBody {
    /// At most `MAX_BODY` bytes.
    bytes: Vec<u8>,
    /// When that is not the whole body, the number of bytes received
    /// before reading stopped (cut at the cap, drained up to
    /// `MAX_BODY_DRAIN`, timed out or broken off).
    received: Option<u64>,
    /// The bytes held against the budget; None when the body did not fit
    /// it, and reading stopped with nothing kept.
    hold: Option<BodyHold>,
}

impl ReadBody {
    fn whole(&self) -> bool {
        self.hold.is_some() && self.received.is_none()
    }

    /// Keep at most `max` bytes, as if read with that cap. What is let go
    /// stays held against the budget until the request is recorded.
    fn cut(&mut self, max: usize) {
        if self.bytes.len() > max {
            self.received.get_or_insert(self.bytes.len() as u64);
            self.bytes.truncate(max);
            self.bytes.shrink_to_fit();
        }
    }
}

/// Read a body (see [`ReadBody`]), holding what is kept against `budget`.
async fn read_body(body: axum::body::Body, budget: &BodyBudget) -> ReadBody {
    read_body_with(body, budget, MAX_BODY, MAX_BODY_DRAIN).await
}

/// [`read_body`] keeping up to `keep` bytes, and reading up to `drain`.
async fn read_body_with(
    body: axum::body::Body,
    budget: &BodyBudget,
    keep: usize,
    drain: u64,
) -> ReadBody {
    let mut stream = body.into_data_stream();
    let mut hold = budget.hold();
    let mut kept: Vec<u8> = Vec::new();
    let mut seen: u64 = 0;
    let mut complete = false;
    let deadline = tokio::time::sleep(BODY_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            next = stream.next() => match next {
                Some(Ok(chunk)) => {
                    seen += chunk.len() as u64;
                    let take = keep.saturating_sub(kept.len()).min(chunk.len());
                    if !hold.grow(take) {
                        return ReadBody {
                            bytes: vec![],
                            received: Some(seen),
                            hold: None,
                        };
                    }
                    kept.extend_from_slice(&chunk[..take]);
                    if seen >= drain {
                        break;
                    }
                }
                Some(Err(_)) => break,
                None => {
                    complete = true;
                    break;
                }
            },
            _ = &mut deadline => break,
        }
    }
    let whole = complete && seen == kept.len() as u64;
    ReadBody {
        bytes: kept,
        received: (!whole).then_some(seen),
        hold: Some(hold),
    }
}

/// What the trap stores for one request besides the verdict.
struct Capture<'a> {
    ip: IpAddr,
    view: RequestView<'a>,
    /// Headers as stored (with the trap's `:`-pseudo-headers).
    raw_headers: &'a [(String, String)],
    /// The body as received (not decompressed).
    body: Option<Vec<u8>>,
    is_fp_claim: bool,
    page_token: String,
    /// The row's time, as the decoy was rendered with.
    ts: String,
    decoy_v: Option<i64>,
    decoy_site: Option<String>,
    /// What an MCP or LLM decoy (or the phpinfo one) was rendered from.
    decoy_in: Option<String>,
    /// How the request is answered: `not-found`, `landing`, `decoy:<name>`,
    /// `claim`, `tarpit`.
    answer: String,
    /// How long the tarpit held the client, in milliseconds.
    held_ms: Option<i64>,
    /// What the node presented as ([`persona::resolve`]).
    persona: &'static str,
    status: u16,
    /// Requests from this IP answered but not recorded since its last
    /// recorded one.
    unrecorded: u64,
    /// What the connection showed (None when served without the trap's
    /// listeners, as in some tests).
    conn: Option<ConnCapture>,
}

/// The connection-level part of a capture.
struct ConnCapture {
    transport: &'static str,
    via_proxy: bool,
    raw_head: Option<Vec<u8>>,
    client_hello: Option<Vec<u8>>,
    ja4: Option<String>,
}

impl ConnCapture {
    fn of(meta: &listen::ConnMeta, version: Version) -> Self {
        // HTTP/2 has no text head; for HTTP/1 the connection carries one
        // request, so its first bytes are this request's head.
        let raw_head = (version < Version::HTTP_2)
            .then(|| {
                let b = meta.head.lock_or_recover();
                raw_head::head_of(&b).map(<[u8]>::to_vec)
            })
            .flatten();
        Self {
            transport: meta.transport,
            via_proxy: meta.via_proxy,
            raw_head,
            client_hello: meta.client_hello.as_ref().map(|h| h.to_vec()),
            ja4: meta.ja4.clone(),
        }
    }
}

/// What the trap stored for one request.
struct Recorded {
    request_id: i64,
    ip_id: i64,
}

/// Record this node's intel result unless it was recorded moments ago.
/// Best effort: a failure is logged, and the request is recorded anyway.
async fn record_intel(
    state: &TrapState,
    ip: IpAddr,
    provider: &'static str,
    version: Option<&str>,
    data: serde_json::Value,
) {
    if state.guards.intel.is_current(ip, provider, &data) {
        return;
    }
    if let Err(e) = state
        .recorder
        .record_intel(&ip.to_string(), provider, version, data.clone())
        .await
    {
        warn!(%ip, provider, error = %e, "trap: recording intel failed");
        return;
    }
    state.guards.intel.put(ip, provider, data);
}

async fn record(state: &TrapState, c: Capture<'_>) -> Result<Recorded> {
    let ip = c.ip;
    let ip_s = ip.to_string();

    // Enrichment (every IP, every request — spec §4): what this node can
    // look up itself. Written only when it changes. IPs this node cannot
    // look up are filled in by a node that can (intel::enrich_once).
    let geo_hit = state
        .geo
        .read_or_recover()
        .as_ref()
        .map(|g| (g.lookup(&ip), g.build_date()));
    if let Some((g, version)) = geo_hit {
        record_intel(
            state,
            ip,
            crate::intel::MAXMIND,
            version.as_deref(),
            crate::store::recorder::Recorder::geo_data(
                g.country.as_deref(),
                g.asn,
                g.asn_org.as_deref(),
            ),
        )
        .await;
    }
    // With a Tor list loaded, every IP gets a result (false included); with
    // none, this node has nothing to say.
    let tor_hit = {
        let tor = state.tor.read_or_recover();
        (!tor.is_empty()).then(|| tor.contains(&ip))
    };
    let is_tor = tor_hit == Some(true);
    if let Some(exit) = tor_hit {
        record_intel(
            state,
            ip,
            crate::intel::TOR,
            None,
            serde_json::json!({ "exit": exit }),
        )
        .await;
    }

    // A false-positive claim is the visitor saying "I'm not a scanner"; it must
    // not be classified as hostile or trigger a counter-scan (otherwise the
    // POST alone scores form-interaction and escalates the claimant).
    let verdict = if c.is_fp_claim {
        crate::classify::Verdict {
            severity: 0,
            scan_level: 0,
            labels: vec!["fp-claim".into()],
            owasp: vec![],
        }
    } else {
        let history = state
            .store
            .ip_history(&ip_s, c.view.path)
            .await
            .unwrap_or_default();
        state
            .classifier
            .classify(&c.view, &history, &BotTells::default())
    };

    if verdict.severity >= 4 {
        state.tarpit.mark(ip);
    }

    // Creates the IP's row too: one write transaction.
    let (request_id, ip_id) = state
        .recorder
        .insert_request_from(
            &ip_s,
            &NewRequest {
                ip_id: 0,
                method: c.view.method.to_string(),
                path: c.view.path.to_string(),
                query: c.view.query.map(str::to_string),
                headers_json: serde_json::to_string(c.raw_headers)?,
                body: c.body,
                labels_json: serde_json::to_string(&verdict.labels)?,
                owasp_json: Some(serde_json::to_string(&verdict.owasp)?),
                severity: verdict.severity as i64,
                scan_level: verdict.scan_level as i64,
                is_fp_claim: c.is_fp_claim,
                page_token: Some(c.page_token),
                answer: Some(c.answer),
                status: Some(i64::from(c.status)),
                unrecorded: (c.unrecorded > 0).then_some(c.unrecorded as i64),
                transport: c.conn.as_ref().map(|k| k.transport.to_string()),
                via_proxy: c.conn.as_ref().map(|k| k.via_proxy),
                raw_head: c.conn.as_ref().and_then(|k| k.raw_head.clone()),
                tls_client_hello: c.conn.as_ref().and_then(|k| k.client_hello.clone()),
                ja4: c.conn.as_ref().and_then(|k| k.ja4.clone()),
                // Claims are not classified.
                rules: (!c.is_fp_claim).then(|| state.classifier.fingerprint().to_string()),
                ts: Some(c.ts),
                decoy_v: c.decoy_v,
                decoy_site: c.decoy_site,
                held_ms: c.held_ms,
                decoy_in: c.decoy_in,
                persona: Some(c.persona.to_string()),
            },
        )
        .await?;

    // Enqueue counter-scan unless tor / allowlisted / non-global / level 0
    // (spec §4-5).
    if verdict.scan_level > 0 && !is_tor && may_scan(state, ip) {
        enqueue(state, ip_id, verdict.scan_level).await?;
    }
    Ok(Recorded { request_id, ip_id })
}

/// Whether this trap may queue a counter-scan of `ip` (Tor is checked by the
/// caller). The non-global guard is absolute: a spoofed X-Forwarded-For or a
/// misconfigured never_scan must never aim nmap at loopback, the internal
/// network or a link-local metadata endpoint. never_scan is checked on the
/// canonical address so IPv4-mapped IPv6 cannot slip past IPv4 CIDRs.
fn may_scan(state: &TrapState, ip: IpAddr) -> bool {
    let canon = crate::net::canonical(ip);
    // never_scan is the business of this node's own scanner. Standalone
    // that is the only scanner, so the job is not queued at all; in a
    // cluster another scanner may take it.
    let allowlisted = state.recorder.node().is_none()
        && state.cfg.scan.never_scan.iter().any(|n| n.contains(&canon));
    !allowlisted && crate::net::is_scannable_target(ip)
}

async fn enqueue(state: &TrapState, ip_id: i64, level: u8) -> Result<()> {
    if let crate::store::scans::EnqueueOutcome::Queued(job_id) = state
        .recorder
        .enqueue_scan_with(ip_id, level, &state.enqueue_policy())
        .await?
        && let Ok(Some(job)) = state.store.queue_job(job_id).await
    {
        state.notifier.publish(job);
    }
    Ok(())
}

fn header_pairs(h: &HeaderMap) -> Vec<(String, String)> {
    // Lossy decode rather than dropping the value: a header carrying a byte
    // >=0x80 (a UTF-8 exploit payload, or a sloppy scanner User-Agent) is
    // evidence; blanking it would hide it from the classifier and the admin.
    h.iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

/// Every request no other route takes: recorded (unless this IP is over its
/// recording rate), classified, and answered with the trap page (or a decoy).
///
/// Besides the headers as sent, the stored header list carries what the
/// trap observed, as pseudo-headers (names starting with `:` cannot be sent
/// by a client): `:version` (HTTP version on this connection; behind a
/// proxy, the proxy's), `:authority` (the host of an absolute-form target
/// such as an open-proxy probe, or HTTP/2's authority), `:body-truncated`
/// (bytes received when the stored body is not the whole body; the declared
/// length is in `content-length`). Rows recorded before the `unrecorded`
/// column existed carry that count as `:unrecorded`.
///
/// A body that does not fit the trap's [`BODY_BUDGET`] is not kept, and the
/// request leaves a light row only, as one over the recording rate does.
async fn trap_handler(
    State(state): State<Arc<TrapState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let in_flight = state.guards.enter();
    let (parts, body) = req.into_parts();
    // An upload is told apart before its body is read: only uploads keep
    // more than `MAX_BODY`, and only while the sink is on.
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let kind = upload::detect(
        parts.method.as_str(),
        parts.uri.path(),
        parts.uri.query(),
        content_type,
    );
    let limits = kind
        .map(|_| *state.uploads.read_or_recover())
        .filter(|l| l.enabled);
    let (Some(kind), Some(limits)) = (kind, limits) else {
        let body = read_body(body, &state.guards.bodies).await;
        return trap(state, peer, in_flight, parts, body, None).await;
    };
    let mut body = read_body_with(body, &state.guards.bodies, upload::KEEP, upload::DRAIN).await;
    let upload = upload::take(
        kind,
        parts.uri.path(),
        content_type,
        &body.bytes,
        body.received,
        &uuid::Uuid::new_v4().to_string(),
        &chrono::Utc::now().format("%Y/%m").to_string(),
        limits.per_source,
    )
    .await;
    // The request's own row keeps what any other request's does.
    body.cut(MAX_BODY);
    trap(state, peer, in_flight, parts, body, upload).await
}

/// [`trap_handler`] once the body is read; also where a helper endpoint
/// sends a request it cannot take, so it is recorded and answered as any
/// other (a framework error page would give the helper away).
async fn trap(
    state: Arc<TrapState>,
    peer: SocketAddr,
    in_flight: InFlight,
    parts: axum::http::request::Parts,
    body: ReadBody,
    upload: Option<upload::Upload>,
) -> Response {
    let ip = client_ip(&parts.headers, peer.ip(), &state.cfg.trusted_proxies);
    let page_token = uuid::Uuid::new_v4().to_string();
    // One time for the row and the decoy, so the row renders it again.
    let now = chrono::Utc::now();
    let headers = header_pairs(&parts.headers);
    // The same order the row is rendered again with (`request_host` over
    // the stored headers, where `:authority` is the URI's authority).
    let host =
        crate::canary::site::served_host(&headers, parts.uri.authority().map(|a| a.as_str()));
    let method = parts.method.as_str();
    let path = parts.uri.path();
    let presented = presented(&state, &headers, method, path, &body.bytes).await;
    let node_id = state.recorder.node_id();
    let persona = persona::resolve(node_id.as_ref().map(|n| &n.0[..]), host.as_deref());
    let mut ai = if decoy::ai::candidate(path) {
        let decoded = crate::classify::decoded_body(&headers, &body.bytes);
        decoy::ai::choose(
            &decoy::ai::Ask {
                method,
                path,
                query: parts.uri.query(),
                headers: &headers,
                body: &decoded,
            },
            &crate::model::ai_id::derive(node_id.as_ref().map(|n| &n.0[..])),
            persona.name,
        )
    } else {
        None
    };
    // A canary presented is answered as always: its trace is worth
    // more. So is a file manager's landing page: it is the probe before
    // an upload, and its senders are mostly severity 4. So is an AI
    // decoy: `mcp-abuse` is severity 4, and the tarpit would cut the
    // session it marks short. So is an upload: the bots that drop files
    // are mostly severity 4 already, and their files are what the sink
    // is for (its per-source, daily and store gates still hold). The
    // hold is left for the source's next request.
    if presented == decoy::Presented::default()
        && ai.is_none()
        && upload.is_none()
        && !decoy::file_manager(method, path, parts.uri.query())
        && let Some(hold) = state.tarpit.take(ip)
    {
        return tarpit_answer(
            state, in_flight, ip, parts, body, hold, page_token, now, host,
        );
    }
    let word = crate::canary::site::word(node_id.as_ref().map(|n| &n.0[..]));
    if let Some(u) = upload {
        // A file dropped: told it landed, whatever else the request is.
        let d = u.reply(host.as_deref(), word);
        // The path answers as a webshell from the reply on, not only once
        // the upload is written; recording it names it or takes it back.
        let seq = state.webshells.reserve(&u.answered_path, u.path_is_prefix);
        let slot = state.guards.slot().await;
        tokio::spawn(record_trap(
            state.clone(),
            (in_flight, slot),
            ip,
            parts,
            body,
            Served {
                page_token,
                answer: d.name.clone(),
                status: d.status,
                now,
                host,
                decoy_v: None,
                word,
                decoy_in: None,
                held_ms: None,
                upload: Some((u, seq)),
            },
        ));
        return decoy_response(d);
    }
    // A request to where a file was told it landed: the webshell's answer,
    // from the command alone, never from what the upload carried. Only on a
    // path the trap has no answer of its own for: one `PUT /` or `PUT /.env`
    // must not blank the landing page or a decoy for everyone after it.
    // Checked here, not at the upload: stored uploads load back on start.
    if state.uploads.read_or_recover().enabled
        && ai.is_none()
        && !decoy::answers_itself(method, path, parts.uri.query(), presented, word)
        && let Some(uid) = state.webshells.lookup(path)
    {
        let form = (body.whole()
            && media_type(&parts.headers, |m| m == "application/x-www-form-urlencoded"))
        .then_some(&body.bytes[..]);
        let cmd = webshell::extract_command(parts.uri.query(), form).unwrap_or_default();
        let (status, reply) = webshell::reply(&cmd, word);
        debug!(%ip, upload = %uid, "trap: a request to a dropped file");
        let slot = state.guards.slot().await;
        tokio::spawn(record_trap(
            state.clone(),
            (in_flight, slot),
            ip,
            parts,
            body,
            Served {
                page_token,
                answer: "webshell".into(),
                status,
                now,
                host,
                decoy_v: None,
                word,
                decoy_in: None,
                held_ms: None,
                upload: None,
            },
        ));
        let mut resp = (
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            reply,
        )
            .into_response();
        let h = resp.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        h.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            axum::http::HeaderValue::from_static("nosniff"),
        );
        return resp;
    }
    let decoy_in = ai.as_ref().map(|(_, d)| d.to_json());
    let input = decoy::Input {
        v: crate::canary::DECOY_V,
        page_token: &page_token,
        host: host.as_deref(),
        word,
        ts: now.timestamp(),
        method,
        path,
        decoy_in: decoy_in.as_deref(),
    };
    if let Some((name, _)) = &ai
        && name == "mcp:sse"
        && let Some(d) = decoy::render(&input, name)
    {
        let session = decoy::mcp::session_id(&page_token);
        if let Some((stream, held)) = state.sse.open(ip, session, d.body) {
            return sse_answer(
                state, in_flight, ip, parts, body, stream, held, page_token, now, host, decoy_in,
                word,
            );
        }
        // Pool or share full: no stream, so no endpoint event either (and
        // nothing of it is recorded: `decoy_in` is dropped below).
        ai = None;
    }
    // AI decoys first: a Bearer key that is one of our canaries must get
    // the LLM answer, not the version-1 admin page.
    let decoy = match &ai {
        Some((name, d)) if d.via.as_deref() == Some("sse") => {
            let method_name = name.trim_start_matches("mcp:");
            // From the stored JSON, as render does, so the frame matches
            // what the row can be rendered from again.
            let stored = decoy::ai::DecoyIn::parse(input.decoy_in);
            let frame = decoy::mcp::message(&input, &stored, method_name)
                .map(|m| format!("event: message\ndata: {m}\n\n"));
            let sid = parts
                .uri
                .query()
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("sessionId=")));
            use decoy::sse::Delivery;
            let sent = sid.map_or(Delivery::NoSession, |s| state.sse.deliver(s, frame));
            decoy::render(
                &input,
                match sent {
                    Delivery::Sent => name,
                    Delivery::Full => "mcp:busy",
                    Delivery::NoSession => "mcp:no-session",
                },
            )
        }
        Some((name, _)) => decoy::render(&input, name),
        None => None,
    };
    // An AI decoy that renders nothing falls back to the version-1 pick
    // (and its row carries no `decoy_in`, but for one that depends on the
    // persona: [`decoy::persona_in`]).
    let (decoy, decoy_in) = match (decoy, ai) {
        (None, _) => match decoy::choose(method, path, parts.uri.query(), presented, word) {
            Some(name) => {
                let pin = decoy::persona_in(name, persona.name);
                let d = decoy::render(
                    &decoy::Input {
                        decoy_in: pin.as_deref(),
                        ..input
                    },
                    name,
                );
                (d, pin)
            }
            None => (None, None),
        },
        (d, Some(_)) => {
            let din = d.as_ref().and(decoy_in);
            (d, din)
        }
        (d, None) => (d, None),
    };
    // What else there is: the persona's page at `/`, the trap page.
    let landing = decoy.is_none() && matches!(method, "GET" | "HEAD") && path == "/";
    let (answer, status) = match &decoy {
        Some(d) => (format!("decoy:{}", d.name), d.status),
        None if landing => ("landing".to_string(), 200),
        None => ("not-found".to_string(), 404),
    };
    // Recorded apart from the answer: hyper drops this future when the
    // client resets the stream or the connection ends, which must not lose
    // the request or a batch of light rows taken but not yet written.
    let slot = state.guards.slot().await;
    tokio::spawn(record_trap(
        state.clone(),
        (in_flight, slot),
        ip,
        parts,
        body,
        Served {
            page_token: page_token.clone(),
            answer,
            status,
            now,
            host,
            decoy_v: decoy.is_some().then_some(crate::canary::DECOY_V),
            word,
            decoy_in,
            held_ms: None,
            upload: None,
        },
    ));
    if let Some(d) = decoy {
        return decoy_response(d);
    }
    if landing {
        return Html((persona.landing)(
            &page_token,
            &state.cfg.trap.helper_prefix,
        ))
        .into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Html(pages::trap_page(&page_token, &state.cfg.trap.helper_prefix)),
    )
        .into_response()
}

/// The response for a decoy answer.
fn decoy_response(d: decoy::Decoy) -> Response {
    let mut resp = (
        StatusCode::from_u16(d.status).unwrap_or(StatusCode::OK),
        d.body,
    )
        .into_response();
    for (k, v) in d.headers {
        if let Ok(v) = axum::http::HeaderValue::from_str(&v) {
            resp.headers_mut().insert(k, v);
        }
    }
    resp
}

/// The legacy MCP stream: answered at once, recorded once it ends (with
/// the time it held the client).
#[allow(clippy::too_many_arguments)]
fn sse_answer(
    state: Arc<TrapState>,
    in_flight: InFlight,
    ip: IpAddr,
    parts: axum::http::request::Parts,
    body: ReadBody,
    stream: impl futures::Stream<Item = Result<axum::body::Bytes, std::convert::Infallible>>
    + Send
    + 'static,
    held: tokio::sync::oneshot::Receiver<u64>,
    page_token: String,
    now: chrono::DateTime<chrono::Utc>,
    host: Option<String>,
    decoy_in: Option<String>,
    word: &'static str,
) -> Response {
    let hold = state.sse.hold();
    let wait = hold + TARPIT_MARGIN;
    if let Some(meta) = parts.extensions.get::<listen::ConnMeta>() {
        meta.handover.take_over(tokio::time::Instant::now() + wait);
    }
    tokio::spawn(async move {
        let held_ms = tokio::time::timeout(wait, held)
            .await
            .ok()
            .and_then(Result::ok)
            .map(|ms| i64::try_from(ms).unwrap_or(i64::MAX))
            // A stream the client never read is ended by the connection
            // deadline (hold + margin); it was still held only `hold` long.
            .map(|ms| ms.min(i64::try_from(hold.as_millis()).unwrap_or(i64::MAX)));
        let slot = state.guards.slot().await;
        record_trap(
            state.clone(),
            (in_flight, slot),
            ip,
            parts,
            body,
            Served {
                page_token,
                answer: "decoy:mcp:sse".into(),
                status: 200,
                now,
                host,
                decoy_v: Some(crate::canary::DECOY_V),
                word,
                held_ms,
                decoy_in,
                upload: None,
            },
        )
        .await;
    });
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// Answer from the tarpit: a dripping `200`, recorded once the hold ends.
#[allow(clippy::too_many_arguments)]
fn tarpit_answer(
    state: Arc<TrapState>,
    in_flight: InFlight,
    ip: IpAddr,
    parts: axum::http::request::Parts,
    body: ReadBody,
    hold: tarpit::Hold,
    page_token: String,
    now: chrono::DateTime<chrono::Utc>,
    host: Option<String>,
) -> Response {
    // Past the cap the drip ends on its own; the margin lets it say so.
    let wait = hold.cap() + TARPIT_MARGIN;
    if let Some(meta) = parts.extensions.get::<listen::ConnMeta>() {
        meta.handover.take_over(tokio::time::Instant::now() + wait);
    }
    let (drip, held) = hold.drip();
    let word = crate::canary::site::word(state.recorder.node_id().as_ref().map(|n| &n.0[..]));
    tokio::spawn(async move {
        let held_ms = tokio::time::timeout(wait, held)
            .await
            .ok()
            .and_then(Result::ok)
            .map(|ms| i64::try_from(ms).unwrap_or(i64::MAX));
        // The recording slot only now: the pool bounds the holds.
        let slot = state.guards.slot().await;
        record_trap(
            state.clone(),
            (in_flight, slot),
            ip,
            parts,
            body,
            Served {
                page_token,
                answer: "tarpit".into(),
                status: 200,
                now,
                host,
                decoy_v: None,
                word,
                decoy_in: None,
                held_ms,
                upload: None,
            },
        )
        .await;
    });
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        axum::body::Body::from_stream(drip),
    )
        .into_response()
}

/// How long past its cap a tarpitted connection may last, and its row
/// waits for the time held.
const TARPIT_MARGIN: Duration = Duration::from_secs(5);

/// What the trap sent, for the row.
struct Served {
    page_token: String,
    answer: String,
    status: u16,
    now: chrono::DateTime<chrono::Utc>,
    host: Option<String>,
    decoy_v: Option<i64>,
    /// The site word the decoy was served under.
    word: &'static str,
    /// What an MCP or LLM decoy was rendered from.
    decoy_in: Option<String>,
    /// How long the tarpit held the client, in milliseconds.
    held_ms: Option<i64>,
    /// The file the request dropped, recorded with it, and its path's
    /// [`webshell::PathMap::reserve`].
    upload: Option<(upload::Upload, u64)>,
}

/// The credential tokens whose canary would change this request's answer:
/// `Authorization` anywhere (a Basic canary opens the admin page), `Cookie`
/// only under `/wp-admin`, the body only on a wp-login POST. Anything else
/// costs no lookup, so cookie-carrying crawlers stay on the cheap path.
fn credentials(
    headers: &[(String, String)],
    method: &str,
    path: &str,
    body: &[u8],
) -> Vec<(String, i64)> {
    let wp_admin = path == "/wp-admin" || path.starts_with("/wp-admin/");
    let login_post = method == "POST" && path.rsplit('/').next() == Some("wp-login.php");
    let kept: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| wp_admin || !k.eq_ignore_ascii_case("cookie"))
        .cloned()
        .collect();
    crate::canary::tokens::of_credentials(&kept, login_post.then_some(body))
}

/// Which credential places carried a canary this node knows.
async fn presented(
    state: &TrapState,
    headers: &[(String, String)],
    method: &str,
    path: &str,
    body: &[u8],
) -> decoy::Presented {
    let tokens = credentials(headers, method, path, body);
    if tokens.is_empty() {
        return decoy::Presented::default();
    }
    let hashes: Vec<i64> = tokens.iter().map(|(_, h)| *h).collect();
    let known = state
        .store
        .known_canaries(&hashes)
        .await
        .unwrap_or_default();
    let at = |place: &str| tokens.iter().any(|(p, h)| p == place && known.contains(h));
    decoy::Presented {
        basic: at("header:authorization"),
        cookie: at("header:cookie"),
        body: at("body"),
    }
}

/// The recording part of [`trap_handler`]: a full row, or a light row when
/// this IP is over its recording rate or its body did not fit the budget.
/// In flight until it is done.
#[allow(clippy::too_many_arguments)]
async fn record_trap(
    state: Arc<TrapState>,
    _in_flight: (InFlight, tokio::sync::OwnedSemaphorePermit),
    ip: IpAddr,
    parts: axum::http::request::Parts,
    body: ReadBody,
    served: Served,
) {
    let method = parts.method.as_str();
    let path = parts.uri.path();
    let admission = if body.hold.is_none() {
        debug!(%ip, "trap: body over the in-memory budget; answered, light row only");
        state.guards.flood.count_unrecorded(ip, &state.cfg.trap);
        flood::Admission::Skip
    } else {
        let a = state.guards.flood.admit(ip, &state.cfg.trap);
        if a == flood::Admission::Skip {
            debug!(%ip, "trap: over the recording rate; answered, light row only");
        }
        a
    };
    let ReadBody {
        bytes: body,
        received,
        hold: _hold,
    } = body;
    let node_id = state.recorder.node_id();
    let persona = persona::resolve(node_id.as_ref().map(|n| &n.0[..]), served.host.as_deref()).name;
    match admission {
        flood::Admission::Skip => {
            let answer = match (served.decoy_v, served.held_ms) {
                (Some(v), _) => skiplog::SkipAnswer::Decoy(skiplog::SkipDecoy {
                    page_token: served.page_token.clone(),
                    host: served.host.clone(),
                    answer: served.answer.clone(),
                    decoy_v: v,
                    site: served.word.to_string(),
                    decoy_in: served.decoy_in.clone(),
                }),
                (None, Some(held_ms)) => skiplog::SkipAnswer::Tarpit { held_ms },
                (None, None) => skiplog::SkipAnswer::Plain,
            };
            if let Some((u, seq)) = &served.upload {
                state
                    .webshells
                    .settle(&u.answered_path, u.path_is_prefix, *seq, None);
            }
            let full = state.guards.skips.note(
                ip,
                served.now.timestamp_millis(),
                method,
                path,
                answer,
                persona,
                state.cfg.trap.skip_log_rate,
                Instant::now(),
            );
            if let Some(b) = full {
                write_skips(&state, b).await;
            }
        }
        flood::Admission::Record { unrecorded } => {
            // The light rows before it go first, so they precede it in time.
            if let Some(b) = state.guards.skips.take(ip) {
                write_skips(&state, b).await;
            }
            let mut raw = vec![(":version".to_string(), format!("{:?}", parts.version))];
            let authority = parts.uri.authority().map(|a| a.as_str());
            if let Some(a) = authority {
                raw.push((":authority".into(), a.to_string()));
            }
            if let Some(n) = received {
                raw.push((":body-truncated".into(), n.to_string()));
            }
            raw.extend(header_pairs(&parts.headers));
            // HTTP/2 always names the authority; in HTTP/1 only a client
            // that takes us for a forward proxy does.
            let proxy_target = authority.filter(|_| parts.version < Version::HTTP_2);
            let classified = crate::classify::decoded_body(&raw, &body);
            let view = RequestView {
                method,
                path,
                query: parts.uri.query(),
                headers: raw.clone(),
                body: (!classified.is_empty()).then_some(&classified[..]),
                proxy_target,
            };
            let ts = served.now.format("%Y-%m-%d %H:%M:%S").to_string();
            let capture = Capture {
                ip,
                view,
                raw_headers: &raw,
                // An upload's content is never a request body: it leaves
                // only as the encrypted zip (plan §5.2). The classifier
                // above has seen it.
                body: (served.upload.is_none() && !body.is_empty()).then(|| body.clone()),
                is_fp_claim: false,
                page_token: served.page_token,
                ts: ts.clone(),
                decoy_v: served.decoy_v,
                decoy_site: served.decoy_v.map(|_| served.word.to_string()),
                decoy_in: served.decoy_in,
                answer: served.answer,
                held_ms: served.held_ms,
                persona,
                status: served.status,
                unrecorded,
                conn: parts
                    .extensions
                    .get::<listen::ConnMeta>()
                    .map(|m| ConnCapture::of(m, parts.version)),
            };
            match (record(&state, capture).await, served.upload) {
                (Ok(rec), Some((u, seq))) => {
                    record_upload(&state, ip, rec.request_id, ts, u, seq).await;
                }
                (Ok(_), None) => {}
                // Answered as always: an error page would tell a scanner it
                // found something other than a missing route.
                (Err(e), u) => {
                    if let Some((u, seq)) = u {
                        state
                            .webshells
                            .settle(&u.answered_path, u.path_is_prefix, seq, None);
                    }
                    warn!(%ip, error = %e, "trap: recording the request failed");
                }
            }
        }
    }
}

/// Record the file a recorded request dropped. Only an upload whose
/// request the flood gate admitted gets here; the per-source rate decides
/// whether it may bring content, and counts only those that did.
async fn record_upload(
    state: &TrapState,
    ip: IpAddr,
    request_id: i64,
    ts: String,
    u: upload::Upload,
    seq: u64,
) {
    let request_uid: Option<String> = sqlx::query_scalar("SELECT uid FROM requests WHERE id = ?")
        .bind(request_id)
        .fetch_optional(&state.store.pool)
        .await
        .unwrap_or_else(|e| {
            warn!(%ip, error = %e, "trap: reading the upload's request failed");
            None
        });
    let (answered, prefix) = (u.answered_path.clone(), u.path_is_prefix);
    let Some(request_uid) = request_uid else {
        state.webshells.settle(&answered, prefix, seq, None);
        return;
    };
    let rate_ok = state.guards.uploads.allow(ip, u.per_source);
    let r = crate::cluster::record::UploadRec {
        request_uid,
        ts,
        ip: ip.to_string(),
        kind: u.kind.as_str().into(),
        filename: u.filename,
        sniffed_type: u.sniffed.into(),
        size: u.size,
        truncated: u.truncated,
        answered_path: u.answered_path,
        path_is_prefix: u.path_is_prefix,
        ..Default::default()
    };
    // Only content-bearing uploads use the source's hour: a spray of a file
    // held already leaves room for the next new one.
    match state.recorder.record_upload(r, &u.content, rate_ok).await {
        Ok((_, brought, uid)) => {
            state.webshells.settle(&answered, prefix, seq, Some(&uid));
            if !brought {
                state.guards.uploads.refund(ip);
            }
        }
        Err(e) => {
            state.webshells.settle(&answered, prefix, seq, None);
            state.guards.uploads.refund(ip);
            warn!(%ip, error = %e, "trap: recording the upload failed");
        }
    }
}

/// Whether the request's media type (without parameters) passes `is`.
fn media_type(headers: &HeaderMap, is: impl Fn(&str) -> bool) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| is(&m.trim().to_ascii_lowercase()))
}

#[derive(serde::Deserialize)]
pub struct ClaimForm {
    email: Option<String>,
}

async fn claim_handler(
    State(state): State<Arc<TrapState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let in_flight = state.guards.enter();
    let (parts, body) = req.into_parts();
    let ip = client_ip(&parts.headers, peer.ip(), &state.cfg.trusted_proxies);
    if !state.helper_rate.allow(ip, HELPER_LIMIT, HELPER_WINDOW) {
        return (StatusCode::TOO_MANY_REQUESTS, "slow down").into_response();
    }
    let body = read_body(body, &state.guards.bodies).await;
    let form = (body.whole()
        && media_type(&parts.headers, |m| m == "application/x-www-form-urlencoded"))
    .then(|| serde_urlencoded::from_bytes::<ClaimForm>(&body.bytes).ok())
    .flatten();
    let Some(form) = form else {
        return trap(state, peer, in_flight, parts, body, None).await;
    };
    drop(body);
    let headers = parts.headers;
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let raw = header_pairs(&headers);
    let path = format!("{}/claim", state.cfg.trap.helper_prefix);
    let conn = parts
        .extensions
        .get::<listen::ConnMeta>()
        .map(|m| ConnCapture::of(m, parts.version));
    // Recorded apart from the answer, as in `trap_handler`.
    let in_flight = (in_flight, state.guards.slot().await);
    tokio::spawn(async move {
        let _in_flight = in_flight;
        let capture = Capture {
            ip,
            view: RequestView {
                method: "POST",
                path: &path,
                query: None,
                headers: raw.clone(),
                body: None,
                proxy_target: None,
            },
            raw_headers: &raw,
            body: None,
            is_fp_claim: true,
            page_token: uuid::Uuid::new_v4().to_string(),
            ts: crate::store::data::now_ts(),
            decoy_v: None,
            decoy_site: None,
            decoy_in: None,
            answer: "claim".into(),
            held_ms: None,
            persona: persona::resolve(
                state.recorder.node_id().as_ref().map(|n| &n.0[..]),
                crate::canary::site::request_host(&raw),
            )
            .name,
            status: 200,
            unrecorded: 0,
            conn,
        };
        if let Ok(rec) = record(&state, capture).await {
            let email = form.email.filter(|e| !e.trim().is_empty());
            if let Err(e) = state
                .recorder
                .insert_fp_claim(rec.ip_id, rec.request_id, email.as_deref(), &ua)
                .await
            {
                debug!(?e, "recording a fingerprint claim failed");
            }
        }
    });
    Html(pages::claim_confirmation()).into_response()
}

async fn collector_js() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "text/javascript")],
        COLLECTOR_JS,
    )
}

#[derive(serde::Deserialize)]
pub struct CollectPayload {
    token: String,
    attrs: serde_json::Value,
    behavior: serde_json::Value,
}

async fn collect_handler(
    State(state): State<Arc<TrapState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let in_flight = state.guards.enter();
    let (parts, body) = req.into_parts();
    let ip = client_ip(&parts.headers, peer.ip(), &state.cfg.trusted_proxies);
    if !state.helper_rate.allow(ip, HELPER_LIMIT, HELPER_WINDOW) {
        return (StatusCode::TOO_MANY_REQUESTS, "slow down").into_response();
    }
    let body = read_body(body, &state.guards.bodies).await;
    let json = |m: &str| {
        m == "application/json" || (m.starts_with("application/") && m.ends_with("+json"))
    };
    let payload = (body.whole() && media_type(&parts.headers, json))
        .then(|| serde_json::from_slice::<CollectPayload>(&body.bytes).ok())
        .flatten();
    let Some(payload) = payload else {
        return trap(state, peer, in_flight, parts, body, None).await;
    };
    drop(body);
    // Recorded apart from the answer, as in `trap_handler`.
    let in_flight = (in_flight, state.guards.slot().await);
    tokio::spawn(async move {
        let _in_flight = in_flight;
        // Attribute the fingerprint to the page view that issued the token.
        let req: Option<(i64, i64, String)> = sqlx::query_as(
            "SELECT r.id, r.ip_id, i.ip FROM requests r JOIN ips i ON i.id = r.ip_id
             WHERE r.page_token = ? ORDER BY r.id DESC LIMIT 1",
        )
        .bind(&payload.token)
        .fetch_optional(&state.store.pool)
        .await
        .unwrap_or(None);
        let hash = crate::fingerprint::fp_hash(&payload.attrs);
        let visitor = payload
            .attrs
            .get("visitor_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let events = payload
            .behavior
            .get("events")
            .map(|e| e.to_string())
            .unwrap_or_default();
        let (attrs, behavior) = (payload.attrs.to_string(), payload.behavior.to_string());
        let Some((request_id, ip_id, page_ip)) = req else {
            // Unknown token (the page view was not recorded in full, or not
            // yet): stored against the connection IP, whose row the record
            // creates, and never escalated.
            if let Err(e) = state
                .recorder
                .insert_fingerprint_from(
                    &ip.to_string(),
                    None,
                    &hash,
                    visitor.as_deref(),
                    &attrs,
                    &behavior,
                    events.as_bytes(),
                )
                .await
            {
                debug!(?e, "recording a fingerprint failed");
            }
            return;
        };
        if let Err(e) = state
            .recorder
            .insert_fingerprint(
                Some(request_id),
                ip_id,
                &hash,
                visitor.as_deref(),
                &attrs,
                &behavior,
                events.as_bytes(),
            )
            .await
        {
            debug!(?e, "recording a fingerprint failed");
        }

        // The fingerprint arrives after the page view that triggered it, so it
        // cannot influence that request's own verdict. When it reveals a bot
        // (navigator.webdriver, or a form filled inhumanly fast with no pointer,
        // touch or keyboard input), escalate a counter-scan now — of the
        // address the page was served to, subject to the same tor / never_scan
        // / non-global guards as the request path. Bot evidence posted from
        // another address than the page's is stored but escalates nothing: it
        // is not tied to one address, and a token alone must not aim a scan.
        let tells = crate::fingerprint::bot_tells(&payload.attrs, &payload.behavior);
        if (tells.webdriver || tells.inhuman_fill)
            && let Ok(target) = page_ip.parse::<IpAddr>().map(crate::net::canonical)
            && target == crate::net::canonical(ip)
            && !state.tor.read_or_recover().contains(&target)
            && may_scan(&state, target)
        {
            let level = if tells.inhuman_fill { 3 } else { 2 };
            if let Err(e) = enqueue(&state, ip_id, level).await {
                warn!(?e, "queueing a counter-scan for a fingerprinted bot failed");
            }
        }
    });
    axum::Json(serde_json::json!({"ok": true})).into_response() // opaque ack (spec §8.3)
}

async fn panel_handler(
    State(state): State<Arc<TrapState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let ip = client_ip(&parts.headers, peer.ip(), &state.cfg.trusted_proxies);
    if !state.panel_rate.allow(ip, PANEL_LIMIT, HELPER_WINDOW) {
        return (StatusCode::TOO_MANY_REQUESTS, "slow down").into_response();
    }
    let token = parts
        .uri
        .query()
        .and_then(|q| serde_urlencoded::from_str::<HashMap<String, String>>(q).ok())
        .and_then(|mut q| q.remove("token"));
    let Some(token) = token else {
        let in_flight = state.guards.enter();
        let body = read_body(body, &state.guards.bodies).await;
        return trap(state, peer, in_flight, parts, body, None).await;
    };
    match state.store.fingerprint_by_token(&token).await {
        Ok(Some((ip_id, hash, attrs, behavior))) => {
            let attrs: serde_json::Value = serde_json::from_str(&attrs).unwrap_or_default();
            let behavior: serde_json::Value = serde_json::from_str(&behavior).unwrap_or_default();
            let seen = state
                .store
                .fingerprint_ip_count(&hash, ip_id)
                .await
                .unwrap_or(0);
            let pairs = crate::fingerprint::panel_summary(&attrs, &behavior, seen);
            Html(render_panel_scrambled(&pairs)).into_response()
        }
        // No fingerprint yet: still scrambled markup (bot-unfriendly, spec §8.3).
        // 202 tells the page to poll again; the beacon may still be in flight.
        _ => (
            StatusCode::ACCEPTED,
            Html(render_panel_scrambled(&[(
                "Status".into(),
                "collecting browser characteristics…".into(),
            )])),
        )
            .into_response(),
    }
}

/// Bot-unfriendly panel rendering (spec §8.3): randomized ids/classes,
/// shuffled section order, values split across multiple text nodes.
fn render_panel_scrambled(pairs: &[(String, String)]) -> String {
    use rand::seq::SliceRandom;
    let mut rng = rand::rng();
    let mut items: Vec<&(String, String)> = pairs.iter().collect();
    items.shuffle(&mut rng);
    let rid = |rng: &mut rand::rngs::ThreadRng| -> String {
        (0..8)
            .map(|_| (b'a' + (rand::RngExt::random_range(rng, 0..26)) as u8) as char)
            .collect()
    };
    let mut html = String::from("<div><h2>What we see about you</h2>");
    for (k, v) in items {
        let cls = rid(&mut rng);
        html.push_str(&format!(
            "<div class=\"{cls}\"><span>{}</span>: ",
            escape(k)
        ));
        // Split value into 2-4 chunks across separate <i> nodes with decoys.
        // Short values stay whole (splitting would destroy any readability gain).
        let chars: Vec<char> = v.chars().collect();
        let n = if chars.len() <= 8 {
            1
        } else {
            2 + rand::RngExt::random_range(&mut rng, 0..3usize)
        };
        let mut idx = 0usize;
        for i in 0..n {
            let end = if i == n - 1 {
                chars.len()
            } else {
                idx + (chars.len() - idx) / (n - i)
            };
            let chunk: String = chars[idx..end].iter().collect();
            idx = end;
            html.push_str(&format!(
                "<i data-x=\"{}\">{}</i><b style=\"display:none\">{}</b>",
                rid(&mut rng),
                escape(&chunk),
                rid(&mut rng)
            ));
        }
        html.push_str("</div>");
    }
    html.push_str("</div>");
    html
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_credentials_that_change_the_answer_cost_a_lookup() {
        let h = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect()
        };
        let cookie = h(&[("cookie", "s=Zx8kQ2mPvR4tW6yB1nC3")]);
        let auth = h(&[("authorization", "Bearer Zx8kQ2mPvR4tW6yB1nC3")]);
        let body = b"pwd=Zx8kQ2mPvR4tW6yB1nC3";
        // A cookie jar on any page but wp-admin: nothing to look up.
        assert!(credentials(&cookie, "GET", "/", body).is_empty());
        assert!(!credentials(&cookie, "GET", "/wp-admin/", body).is_empty());
        // Authorization opens the admin page anywhere.
        assert!(!credentials(&auth, "GET", "/", body).is_empty());
        // A body only on a wp-login POST.
        assert!(credentials(&[], "POST", "/contact", body).is_empty());
        assert!(!credentials(&[], "POST", "/blog/wp-login.php", body).is_empty());
    }

    fn hm(entries: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for e in entries {
            h.append(
                "x-forwarded-for",
                axum::http::HeaderValue::from_str(e).unwrap(),
            );
        }
        h
    }
    fn trusted() -> Vec<IpNet> {
        vec![
            "10.0.0.0/8".parse().unwrap(),
            "127.0.0.1/32".parse().unwrap(),
        ]
    }

    #[test]
    fn untrusted_peer_is_believed_over_any_xff() {
        // A direct (untrusted) client cannot forge its address via XFF.
        let ip = client_ip(&hm(&["1.2.3.4"]), "8.8.8.8".parse().unwrap(), &trusted());
        assert_eq!(ip, "8.8.8.8".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn rightmost_untrusted_entry_wins() {
        // peer is the trusted proxy; the proxy appended the real client last.
        // A client-forged "9.9.9.9" earlier in the list must be ignored.
        let ip = client_ip(
            &hm(&["9.9.9.9", "203.0.113.9"]),
            "10.0.0.1".parse().unwrap(),
            &trusted(),
        );
        assert_eq!(ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn trusted_hops_are_skipped() {
        // Two trusted proxies in the chain; the client is the first untrusted
        // entry walking right to left.
        let ip = client_ip(
            &hm(&["203.0.113.9", "10.0.0.2"]),
            "10.0.0.1".parse().unwrap(),
            &trusted(),
        );
        assert_eq!(ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn multiple_header_lines_are_joined_newest_last() {
        // A proxy may emit several XFF lines; the last entry overall wins.
        let ip = client_ip(
            &hm(&["9.9.9.9", "203.0.113.42"]),
            "10.0.0.1".parse().unwrap(),
            &trusted(),
        );
        assert_eq!(ip, "203.0.113.42".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn non_ascii_xff_does_not_pin_on_proxy() {
        // A garbage byte must not blank the header and pin everything on the
        // proxy; the valid trailing entry is still used.
        let mut h = HeaderMap::new();
        h.append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(b"\xff, 203.0.113.1").unwrap(),
        );
        let ip = client_ip(&h, "10.0.0.1".parse().unwrap(), &trusted());
        assert_eq!(ip, "203.0.113.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn entries_with_ports_are_parsed() {
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        for (xff, want) in [
            ("203.0.113.9:4711", "203.0.113.9"),
            ("[2001:db8::1]:4711", "2001:db8::1"),
            ("[2001:db8::1]", "2001:db8::1"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            // A forged entry on the left must not win over the proxy's.
            let ip = client_ip(&hm(&["6.6.6.6", xff]), peer, &trusted());
            assert_eq!(ip, want.parse::<IpAddr>().unwrap(), "{xff}");
        }
        // A trusted hop written with a port is still skipped.
        let ip = client_ip(&hm(&["203.0.113.9", "10.0.0.2:80"]), peer, &trusted());
        assert_eq!(ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn unparsable_entry_stops_the_walk_at_the_last_trusted_hop() {
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        // Skipping "garbage" would let the forged 6.6.6.6 win.
        let ip = client_ip(&hm(&["6.6.6.6", "garbage", "10.0.0.2"]), peer, &trusted());
        assert_eq!(ip, "10.0.0.2".parse::<IpAddr>().unwrap());
        // Unparsable as the rightmost entry: the peer.
        let ip = client_ip(&hm(&["6.6.6.6, unknown"]), peer, &trusted());
        assert_eq!(ip, peer);
        let ip = client_ip(&hm(&["6.6.6.6", "203.0.113.9:x"]), peer, &trusted());
        assert_eq!(ip, peer);
        // Empty entries are not addresses a proxy wrote; they are skipped.
        let ip = client_ip(&hm(&["6.6.6.6,, 203.0.113.9,"]), peer, &trusted());
        assert_eq!(ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn mapped_v4_proxy_is_recognised_as_trusted() {
        // An IPv4-mapped IPv6 proxy address is canonicalised before the trust
        // check, so XFF from it is honoured.
        let ip = client_ip(
            &hm(&["203.0.113.1"]),
            "::ffff:10.0.0.1".parse().unwrap(),
            &trusted(),
        );
        assert_eq!(ip, "203.0.113.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn the_rate_limit_holds_for_a_whole_ipv6_64() {
        let l = RateLimiter::default();
        let w = Duration::from_secs(60);
        let t0 = Instant::now();
        let v6 = |i: u16| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 1, i, 0, 0, i));
        for i in 0..3 {
            assert!(l.allow_at(v6(i), 3, w, t0));
        }
        assert!(!l.allow_at(v6(99), 3, w, t0), "another address, same /64");
        assert!(l.allow_at("2001:db8:0:2::1".parse().unwrap(), 3, w, t0));
        assert!(l.allow_at(v6(5), 3, w, t0 + w), "a new window");
    }

    #[test]
    fn the_rate_limiter_forgets_oldest_first_and_stays_bounded() {
        let l = RateLimiter::default();
        let w = Duration::from_secs(60);
        let t0 = Instant::now();
        let first: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(l.allow_at(first, 1, w, t0));
        assert!(!l.allow_at(first, 1, w, t0));
        // A flood of sources inside one window: each insert evicts at most
        // the oldest window, never scans the map.
        for i in 0..(RateLimiter::MAX_TRACKED as u32 + 10) {
            l.allow_at(IpAddr::V4((0x0a00_0000 + i).into()), 1, w, t0);
        }
        {
            let ws = l.windows.lock_or_recover();
            assert!(ws.open.len() <= RateLimiter::MAX_TRACKED);
            assert!(ws.order.len() <= RateLimiter::MAX_TRACKED);
            assert!(!ws.open.contains_key(&first), "the oldest went first");
        }
        // Past the window everything expired goes, in order.
        assert!(l.allow_at(first, 1, w, t0 + w));
        let ws = l.windows.lock_or_recover();
        assert_eq!((ws.open.len(), ws.order.len()), (1, 1));
    }

    #[test]
    fn body_holds_share_the_budget_and_give_it_back() {
        let b = BodyBudget::new(100);
        let mut h1 = b.hold();
        assert!(h1.grow(60));
        let mut h2 = b.hold();
        assert!(!h2.grow(41), "does not fit");
        assert!(h2.grow(40));
        drop(h1);
        assert!(h2.grow(60));
        drop(h2);
        assert_eq!(b.0.used.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_body_past_the_budget_is_not_kept() {
        let b = BodyBudget::new(1000);
        let read = read_body(axum::body::Body::from(vec![1u8; 600]), &b).await;
        assert!(read.whole() && read.bytes.len() == 600);
        let over = read_body(axum::body::Body::from(vec![1u8; 600]), &b).await;
        assert!(over.hold.is_none() && over.bytes.is_empty() && !over.whole());
        drop(read);
        // Past MAX_BODY nothing more is held: only what is kept counts.
        let b = BodyBudget::new(MAX_BODY);
        let big = read_body(axum::body::Body::from(vec![1u8; MAX_BODY * 2]), &b).await;
        assert_eq!(big.bytes.len(), MAX_BODY);
        assert_eq!(big.received, Some(MAX_BODY as u64 * 2));
    }
}
