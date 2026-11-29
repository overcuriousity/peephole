//! Per-client rate limits on the web listener: anonymous traffic to the
//! public pages, the unauthenticated WebAuthn endpoints (each sign-in
//! attempt stores a ceremony) and the password checks (sign-in, and the
//! current password a change asks for). Token buckets in memory, keyed by the client
//! address (an IPv6 client by its /64, or its /48 for the ceremonies),
//! resolved with the same `X-Forwarded-For` logic as the trap. Sign-in
//! starts also share one global bucket, so many sources together cannot
//! churn through the open ceremonies faster than a pending one may be
//! evicted. A client with a live session or a ceremony in flight is not
//! held to that shared bucket (its own still applies), so a flood cannot
//! lock out an admin already signing in.
//!
//! The admin listener normally sits behind a local nginx; loopback peers
//! are trusted to report the client in `X-Forwarded-For`. Without that
//! header every client looks like the proxy itself, so no per-client limit
//! applies (a shared bucket would let one client lock everyone out); a
//! warning says so once.
use crate::admin::AdminState;
use crate::lock::MutexExt;
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Public pages: sustained requests per minute and burst, per client.
pub const PUBLIC_PER_MINUTE: u32 = 120;
pub const PUBLIC_BURST: u32 = 60;
/// `/login/*`, `/enroll/*` and password-change POSTs, per client.
pub const AUTH_PER_MINUTE: u32 = 10;
pub const AUTH_BURST: u32 = 10;
/// `/login/start` and `/login/password` POSTs from all clients together.
/// Starts within [`MIN_CEREMONY_SECS`](crate::store::auth::MIN_CEREMONY_SECS)
/// stay well under
/// [`MAX_OPEN_CEREMONIES`](crate::store::auth::MAX_OPEN_CEREMONIES), so at
/// the cap an old one is always there to evict.
pub const LOGIN_PER_MINUTE: u32 = 120;
pub const LOGIN_BURST: u32 = 30;
const _: () = assert!(
    (LOGIN_PER_MINUTE as i64) * crate::store::auth::MIN_CEREMONY_SECS / 60 + (LOGIN_BURST as i64)
        < crate::store::auth::MAX_OPEN_CEREMONIES
);
/// Clients tracked at most; past it idle (full) buckets are dropped, then
/// the least recently used.
const MAX_CLIENTS: usize = 20_000;

struct Bucket {
    tokens: f64,
    /// Last refill, which is also the last use.
    at: Instant,
}

impl Bucket {
    fn full(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            at: now,
        }
    }

    /// Tokens at `now`, not stored.
    fn level(&self, now: Instant, per_sec: f64, burst: f64) -> f64 {
        (self.tokens + now.duration_since(self.at).as_secs_f64() * per_sec).min(burst)
    }

    /// Refill to `now` and take one token; `false` when empty.
    fn take(&mut self, now: Instant, per_sec: f64, burst: f64) -> bool {
        self.tokens = self.level(now, per_sec, burst);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// A token bucket per client: an address, or a bearer token's device id.
pub struct RateLimiter<K = IpAddr> {
    buckets: Mutex<HashMap<K, Bucket>>,
    per_sec: f64,
    burst: f64,
}

impl<K: std::hash::Hash + Eq> RateLimiter<K> {
    pub fn new(per_minute: u32, burst: u32) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            per_sec: f64::from(per_minute) / 60.0,
            burst: f64::from(burst.max(1)),
        }
    }

    /// Whole seconds until an empty bucket holds a token again (an upper
    /// bound, for `Retry-After`).
    pub fn retry_after_secs(&self) -> u64 {
        (1.0 / self.per_sec).ceil().max(1.0) as u64
    }

    /// Take one token for `client`; `false` when its bucket is empty.
    pub fn allow(&self, client: K) -> bool {
        let now = Instant::now();
        let (per_sec, burst) = (self.per_sec, self.burst);
        let mut map = self.buckets.lock_or_recover();
        if map.len() >= MAX_CLIENTS && !map.contains_key(&client) {
            map.retain(|_, b| b.level(now, per_sec, burst) < burst);
            if map.len() >= MAX_CLIENTS {
                // Under a flood of distinct sources: drop the least recently
                // used tenth (one pass, then room for many), not everyone.
                let mut ats: Vec<Instant> = map.values().map(|b| b.at).collect();
                let (_, &mut cutoff, _) = ats.select_nth_unstable(MAX_CLIENTS / 10);
                map.retain(|_, b| b.at > cutoff);
            }
        }
        map.entry(client)
            .or_insert_with(|| Bucket::full(burst, now))
            .take(now, per_sec, burst)
    }
}

/// One token bucket shared by all clients.
pub struct GlobalLimiter {
    bucket: Mutex<Bucket>,
    per_sec: f64,
    burst: f64,
}

impl GlobalLimiter {
    pub fn new(per_minute: u32, burst: u32) -> Self {
        let burst = f64::from(burst.max(1));
        Self {
            bucket: Mutex::new(Bucket::full(burst, Instant::now())),
            per_sec: f64::from(per_minute) / 60.0,
            burst,
        }
    }

    /// Take one token; `false` when the bucket is empty.
    pub fn allow(&self) -> bool {
        let mut b = self.bucket.lock_or_recover();
        b.take(Instant::now(), self.per_sec, self.burst)
    }
}

/// The limits of one web listener.
pub struct Limits {
    public: RateLimiter,
    auth: RateLimiter,
    /// Per `/api/v1` bearer token, keyed by its device id (`[limits]`);
    /// taken by `api_v1::DeviceAuth` once the token is valid.
    pub api_key: RateLimiter<String>,
    login: GlobalLimiter,
    /// `trusted_proxies` plus loopback (the local reverse proxy).
    trusted: Vec<IpNet>,
    warned: AtomicBool,
}

/// Loopback is always a trusted proxy (checked at compile time).
const LOOPBACK: [IpNet; 2] = [
    IpNet::new_assert(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8),
    IpNet::new_assert(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 128),
];

impl Limits {
    pub fn new(cfg: &crate::config::Config) -> Self {
        let mut trusted = cfg.trusted_proxies.clone();
        trusted.extend(LOOPBACK);
        Self {
            public: RateLimiter::new(PUBLIC_PER_MINUTE, PUBLIC_BURST),
            auth: RateLimiter::new(AUTH_PER_MINUTE, AUTH_BURST),
            api_key: RateLimiter::new(cfg.limits.api_per_minute, cfg.limits.api_burst),
            login: GlobalLimiter::new(LOGIN_PER_MINUTE, LOGIN_BURST),
            trusted,
            warned: AtomicBool::new(false),
        }
    }
}

#[derive(Debug, PartialEq)]
enum Class {
    /// Unauthenticated WebAuthn ceremony endpoints and password checks.
    Auth,
    /// Public pages and their JSON.
    Public,
    /// Assets, health check, admin pages (a session gates them anyway).
    Free,
}

fn classify(method: &axum::http::Method, path: &str) -> Class {
    if method == axum::http::Method::POST
        && (path.starts_with("/login/")
            || path.starts_with("/enroll/")
            || path == "/admin/system/password"
            // Anonymous by design (the pairing code is the credential), so
            // it gets the sign-in endpoints' tighter per-client budget.
            || path == "/api/v1/pair")
    {
        return Class::Auth;
    }
    if path == "/" || path == "/ips" || path.starts_with("/ip/") || path.starts_with("/api/") {
        return Class::Public;
    }
    Class::Free
}

/// The bucket key: the address, an IPv6 client by its /64 (one host
/// usually holds a whole /64), or by its /48 for the ceremonies (one site
/// usually holds a whole /48; a /64 apiece would give it 65536 budgets).
fn client_key(ip: IpAddr, class: &Class) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let fourth = if *class == Class::Auth { 0 } else { s[3] };
            IpAddr::V6(std::net::Ipv6Addr::new(
                s[0], s[1], s[2], fourth, 0, 0, 0, 0,
            ))
        }
        v4 => v4,
    }
}

fn too_many(path: &str) -> Response {
    let base = (
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        [(axum::http::header::RETRY_AFTER, "30")],
    );
    // API clients get the JSON error shape (docs/api-v1.md), browsers prose.
    if path.starts_with("/api/") {
        (
            base.0,
            base.1,
            axum::Json(serde_json::json!({
                "error": {"code": "rate_limited", "message": "too many requests; slow down"}
            })),
        )
            .into_response()
    } else {
        (base.0, base.1, "too many requests; slow down").into_response()
    }
}

/// Middleware enforcing [`Limits`].
pub async fn enforce(State(state): State<Arc<AdminState>>, req: Request, next: Next) -> Response {
    let class = classify(req.method(), req.uri().path());
    if class == Class::Free {
        return next.run(req).await;
    }
    let path = req.uri().path().to_string();
    let limits = &state.limits;
    // Sign-in starts from everyone share one budget as well, taken after the
    // client's own so a client over its limit does not spend it. A client
    // holding a live session is not refused by it (checked only once it is
    // empty, so a flood costs no lookups while it lasts). A ceremony cookie
    // does not count: one free `/login/start` hands it to anyone.
    let is_sign_in =
        class == Class::Auth && matches!(path.as_str(), "/login/start" | "/login/password");
    let jar = axum_extra::extract::CookieJar::from_headers(req.headers());
    let global = async || {
        !is_sign_in || limits.login.allow() || crate::admin::auth::session_valid(&state, &jar).await
    };
    // No peer address (in-process callers, tests): nothing to key on.
    let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>().copied() else {
        if !global().await {
            return too_many(&path);
        }
        return next.run(req).await;
    };
    let client = crate::trap::client_ip(req.headers(), peer.ip(), &limits.trusted);
    if client.is_loopback() {
        if !limits.warned.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "web requests arrive from a local proxy without X-Forwarded-For: per-client \
                 rate limits are off. Add `proxy_set_header X-Forwarded-For $remote_addr;` \
                 to the nginx location blocks of the admin site."
            );
        }
        if !global().await {
            return too_many(&path);
        }
        return next.run(req).await;
    }
    let key = client_key(client, &class);
    let allowed = match class {
        Class::Auth => limits.auth.allow(key) && global().await,
        _ => limits.public.allow(key),
    };
    if allowed {
        return next.run(req).await;
    }
    // An admin browsing the public pages is not limited (checked only once
    // the bucket is empty, so anonymous traffic costs no session lookup).
    if class == Class::Public && crate::admin::auth::session_valid(&state, &jar).await {
        return next.run(req).await;
    }
    too_many(&path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_refill_and_are_per_client() {
        let l = RateLimiter::new(60, 3);
        let a: IpAddr = "203.0.113.1".parse().unwrap();
        let b: IpAddr = "203.0.113.2".parse().unwrap();
        assert!((0..3).all(|_| l.allow(a)));
        assert!(!l.allow(a), "burst used up");
        assert!(l.allow(b), "another client has its own bucket");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(l.allow(a), "one token back after a second at 60/min");
    }

    #[test]
    fn ipv6_clients_share_their_64_or_48_for_ceremonies() {
        let key = |ip: &str, class| client_key(ip.parse().unwrap(), &class);
        let a = key("2001:db8:1:2:aaaa::1", Class::Public);
        let b = key("2001:db8:1:2:bbbb::9", Class::Public);
        let c = key("2001:db8:1:3::1", Class::Public);
        assert_eq!(a, b);
        assert_ne!(a, c);
        let a = key("2001:db8:1:2::1", Class::Auth);
        assert_eq!(a, key("2001:db8:1:ffff::1", Class::Auth));
        assert_ne!(a, key("2001:db8:2:2::1", Class::Auth));
        let v4 = key("203.0.113.1", Class::Auth);
        assert_eq!(v4, "203.0.113.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn a_full_table_drops_the_least_recently_used() {
        let l = RateLimiter::new(1, 3); // Slow refill: none turns idle meanwhile.
        let ip = |i: usize| IpAddr::from(std::net::Ipv6Addr::from(i as u128 + 1));
        // Every tracked client has spent a token (none idle).
        for i in 0..MAX_CLIENTS {
            assert!(l.allow(ip(i)));
        }
        // The most recent drains its bucket.
        let hot = ip(MAX_CLIENTS - 1);
        assert!(l.allow(hot) && l.allow(hot));
        assert!(!l.allow(hot));
        assert!(l.allow(ip(MAX_CLIENTS)), "a newcomer gets room");
        let map = l.buckets.lock_or_recover();
        assert!(map.len() < MAX_CLIENTS);
        assert!(!map.contains_key(&ip(0)), "oldest dropped");
        // Not everyone was forgotten: the drained client stays limited.
        assert!(map.contains_key(&hot));
        drop(map);
        assert!(!l.allow(hot));
    }

    #[test]
    fn the_global_bucket_is_shared() {
        let g = GlobalLimiter::new(60, 2);
        assert!(g.allow() && g.allow());
        assert!(!g.allow());
    }

    /// The full router with its limits, on a fresh store in `dir`, and the
    /// store.
    async fn limited_app_and_store(dir: &tempfile::TempDir) -> (axum::Router, crate::store::Store) {
        let cfg: crate::config::Config = toml::from_str(&format!(
            r#"
admin_listen = "127.0.0.1:1"
database_path = "{db}"
data_dir = "{d}"
[roles]
listener = false
scanner = false
[webauthn]
rp_id = "localhost"
origin = "https://localhost"
rp_name = "t"
secure_cookies = false
"#,
            db = dir.path().join("t.db").display(),
            d = dir.path().display()
        ))
        .unwrap();
        let store = crate::store::Store::connect(&cfg.database_path)
            .await
            .unwrap();
        let state = Arc::new(AdminState::public_only(store.clone(), cfg));
        (crate::admin::full_router(state), store)
    }

    /// The full router with its limits, on a fresh store in `dir`.
    async fn limited_app(dir: &tempfile::TempDir) -> axum::Router {
        limited_app_and_store(dir).await.0
    }

    /// One request from `peer`, with `xff` as its X-Forwarded-For if any.
    async fn call_from(
        app: &axum::Router,
        peer: &str,
        method: &str,
        path: &str,
        xff: Option<&str>,
    ) -> Response {
        use tower::ServiceExt;
        let peer: SocketAddr = peer.parse().unwrap();
        let mut b = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .extension(ConnectInfo(peer));
        if let Some(c) = xff {
            b = b.header("x-forwarded-for", c);
        }
        app.clone()
            .oneshot(b.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn the_router_limits_each_client_separately() {
        let dir = tempfile::tempdir().unwrap();
        let app = limited_app(&dir).await;
        // nginx on loopback reports the client in X-Forwarded-For.
        let call = |method: &'static str, path: &'static str, client: Option<&str>| {
            let (app, client) = (app.clone(), client.map(str::to_string));
            async move {
                Ok::<_, std::convert::Infallible>(
                    call_from(&app, "127.0.0.1:40000", method, path, client.as_deref()).await,
                )
            }
        };
        for _ in 0..PUBLIC_BURST {
            let r = call("GET", "/api/countries", Some("203.0.113.1"))
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
        }
        let r = call("GET", "/api/countries", Some("203.0.113.1"))
            .await
            .unwrap();
        assert_eq!(r.status(), 429);
        assert!(r.headers().contains_key(axum::http::header::RETRY_AFTER));
        // Security headers still apply to the refusal.
        assert!(r.headers().contains_key("x-content-type-options"));
        // API paths refuse in the JSON error shape.
        let body = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"]["code"], "rate_limited", "{v}");
        let r = call("GET", "/api/countries", Some("203.0.113.2"))
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "another client");
        let r = call("GET", "/assets/js/app.js", Some("203.0.113.1"))
            .await
            .unwrap();
        assert_ne!(r.status(), 429, "assets are not limited");
        // Without X-Forwarded-For all clients look like the proxy: no limit.
        for _ in 0..(PUBLIC_BURST + 5) {
            let r = call("GET", "/api/countries", None).await.unwrap();
            assert_eq!(r.status(), 200);
        }
        // Sign-in ceremonies have a tighter budget.
        for _ in 0..AUTH_BURST {
            let r = call("POST", "/login/start", Some("198.51.100.7"))
                .await
                .unwrap();
            assert_eq!(r.status(), 412, "no keys enrolled");
        }
        let r = call("POST", "/login/start", Some("198.51.100.7"))
            .await
            .unwrap();
        assert_eq!(r.status(), 429);
        // Many sources together run out of the shared sign-in budget.
        let mut refused = None;
        for i in 0..(LOGIN_BURST * 4) {
            let ip = format!("192.0.2.{i}");
            if call("POST", "/login/start", Some(&ip))
                .await
                .unwrap()
                .status()
                == 429
            {
                refused = Some(i);
                break;
            }
        }
        assert!(
            refused.is_some_and(|i| i >= LOGIN_BURST - AUTH_BURST),
            "{refused:?}"
        );
        // Password sign-ins share it.
        let r = call("POST", "/login/password", Some("192.0.2.251"))
            .await
            .unwrap();
        assert_eq!(r.status(), 429);
        // Other ceremony endpoints are not in it.
        let r = call("POST", "/login/finish", Some("192.0.2.250"))
            .await
            .unwrap();
        assert_ne!(r.status(), 429);
    }

    /// T6 (MIK-391): a misconfigured proxy (every request from loopback,
    /// with no X-Forwarded-For or one the client controls) turns off the
    /// per-client limits, but sign-in stays capped by the shared budget.
    #[tokio::test]
    async fn a_misconfigured_proxy_keeps_the_sign_in_limit() {
        let refused_at = |app: axum::Router, peer: &'static str, path: &'static str, xff: bool| async move {
            for i in 0..(LOGIN_BURST * 4) {
                let ip = format!("192.0.2.{i}");
                let xff = xff.then_some(ip.as_str());
                if call_from(&app, peer, "POST", path, xff).await.status() == 429 {
                    return Some(i);
                }
            }
            None
        };
        for path in ["/login/start", "/login/password"] {
            // No X-Forwarded-For: every client looks like the proxy.
            let dir = tempfile::tempdir().unwrap();
            let app = limited_app(&dir).await;
            assert_eq!(
                refused_at(app, "127.0.0.1:40000", path, false).await,
                Some(LOGIN_BURST),
                "{path} without XFF"
            );
            // The proxy passes on a client-chosen X-Forwarded-For: a fresh
            // address per request dodges the per-client bucket only.
            let dir = tempfile::tempdir().unwrap();
            let app = limited_app(&dir).await;
            assert_eq!(
                refused_at(app, "[::1]:40000", path, true).await,
                Some(LOGIN_BURST),
                "{path} with a spoofed XFF per request"
            );
            // An untrusted peer's X-Forwarded-For is ignored: its own
            // per-client budget applies.
            let dir = tempfile::tempdir().unwrap();
            let app = limited_app(&dir).await;
            assert_eq!(
                refused_at(app, "203.0.113.9:40000", path, true).await,
                Some(AUTH_BURST),
                "{path} from an untrusted peer"
            );
        }
        // Pinned, not a brute-force path: setup (`/enroll/*`) and pairing
        // are outside the shared budget, so behind such a proxy they have
        // no limit. Their credentials are a 122-bit setup token and a
        // 192-bit pairing code.
        let dir = tempfile::tempdir().unwrap();
        let app = limited_app(&dir).await;
        for path in ["/enroll/start", "/api/v1/pair"] {
            assert_eq!(
                refused_at(app.clone(), "127.0.0.1:40000", path, false).await,
                None,
                "{path} without XFF"
            );
        }
    }

    /// With the shared sign-in budget used up, a client holding a live
    /// session still gets through; one without, with a dead cookie, or with
    /// only a live ceremony cookie (free from `/login/start`) is refused.
    /// Its own budget still applies.
    #[tokio::test]
    async fn only_a_signed_in_client_skips_the_shared_budget() {
        use axum::body::Body;
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let (app, store) = limited_app_and_store(&dir).await;
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let call = |client: &str, cookie: Option<String>| {
            let mut b = axum::http::Request::post("/login/start")
                .extension(ConnectInfo(peer))
                .header("x-forwarded-for", client)
                .header("sec-fetch-site", "same-origin");
            if let Some(c) = cookie {
                b = b.header("cookie", c);
            }
            app.clone().oneshot(b.body(Body::empty()).unwrap())
        };
        // Many sources together empty the shared bucket.
        let mut i = 0;
        while call(&format!("192.0.2.{i}"), None).await.unwrap().status() != 429 {
            i += 1;
            assert!(i < LOGIN_BURST * 4, "the shared budget never ran out");
        }
        let session = store.create_session().await.unwrap();
        let ceremony = store
            .put_webauthn_state("auth", "{}", None)
            .await
            .unwrap()
            .unwrap();
        let cases = [
            ("198.51.100.1", None, 429),
            ("198.51.100.2", Some("peephole-session=forged".into()), 429),
            ("198.51.100.3", Some("wa_sid=forged".into()), 429),
            (
                "198.51.100.4",
                Some(format!("peephole-session={session}")),
                412,
            ),
            ("198.51.100.5", Some(format!("wa_sid={ceremony}")), 429),
        ];
        for (client, cookie, want) in cases {
            let r = call(client, cookie.clone()).await.unwrap();
            assert_eq!(r.status(), want, "{cookie:?}");
        }
        // The client's own bucket applies to a session holder all the same.
        let cookie = format!("peephole-session={session}");
        for _ in 1..AUTH_BURST {
            let r = call("198.51.100.4", Some(cookie.clone())).await.unwrap();
            assert_eq!(r.status(), 412);
        }
        let r = call("198.51.100.4", Some(cookie)).await.unwrap();
        assert_eq!(r.status(), 429);
    }

    #[test]
    fn only_public_pages_and_ceremonies_are_limited() {
        use axum::http::Method;
        assert_eq!(classify(&Method::POST, "/login/start"), Class::Auth);
        assert_eq!(classify(&Method::POST, "/login/password"), Class::Auth);
        assert_eq!(classify(&Method::POST, "/enroll/finish"), Class::Auth);
        // Changing the password checks the current one.
        assert_eq!(
            classify(&Method::POST, "/admin/system/password"),
            Class::Auth
        );
        // Pairing is anonymous (the code is the credential): sign-in budget.
        assert_eq!(classify(&Method::POST, "/api/v1/pair"), Class::Auth);
        assert_eq!(classify(&Method::GET, "/api/v1/pair"), Class::Public);
        assert_eq!(classify(&Method::GET, "/ips"), Class::Public);
        assert_eq!(classify(&Method::GET, "/ip/203.0.113.1"), Class::Public);
        assert_eq!(classify(&Method::GET, "/api/stats"), Class::Public);
        assert_eq!(classify(&Method::GET, "/"), Class::Public);
        assert_eq!(classify(&Method::GET, "/assets/css/app.css"), Class::Free);
        assert_eq!(classify(&Method::GET, "/healthz"), Class::Free);
        assert_eq!(classify(&Method::GET, "/admin"), Class::Free);
        assert_eq!(classify(&Method::GET, "/login"), Class::Free);
    }
}
