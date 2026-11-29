//! Shared template context. Every page struct carries a `Chrome`.
use crate::admin::assets::{STAMP, VERSION};

pub struct Chrome {
    pub authed: bool,
    /// Which nav item is current: "wall" | "ips" | "requests" | "admin" | "".
    pub active: &'static str,
    pub stamp: &'static str,
    pub version: &'static str,
    /// This node is in a cluster: the admin nav shows the Network pages
    /// in `CLUSTER_ONLY` (they answer 404 on a standalone node).
    pub market: bool,
}

tokio::task_local! {
    /// Whether this node runs a cluster (the Network pages answer), set by
    /// the admin router's middleware for the nav.
    pub(crate) static MARKET: bool;
}

/// The project's source repository.
pub const REPO: &str = "https://github.com/overcuriousity/peephole";
/// The placeholder origin in the API page's curl examples.
pub const EXAMPLE_ORIGIN: &str = "https://<this host>";

impl Chrome {
    /// Where this build comes from: a release tag's release page, else its
    /// commit; none for a source tree without either.
    pub fn version_href(&self) -> Option<String> {
        let v = self.version;
        if v.starts_with('v') && v.contains('.') {
            Some(format!("{REPO}/releases/tag/{v}"))
        } else if crate::COMMIT.len() >= 7 && crate::COMMIT.chars().all(|c| c.is_ascii_hexdigit()) {
            Some(format!("{REPO}/commit/{}", crate::COMMIT))
        } else {
            None
        }
    }

    pub fn new(authed: bool, active: &'static str) -> Self {
        Self {
            authed,
            active,
            stamp: STAMP,
            version: VERSION,
            market: MARKET.try_with(|m| *m).unwrap_or(false),
        }
    }
}

/// Anything a template may hand us as a severity (or another integer):
/// `i64` or any depth of reference to one (askama binds loop variables and `{% let %}` by reference).
pub trait SevValue {
    fn sev(&self) -> i64;
}
impl SevValue for i64 {
    fn sev(&self) -> i64 {
        *self
    }
}
impl<T: SevValue + ?Sized> SevValue for &T {
    fn sev(&self) -> i64 {
        (**self).sev()
    }
}

/// CSS class for a severity 0..4 (clamped).
pub fn sev_class<S: SevValue>(sev: S) -> String {
    format!("sev sev-{}", sev.sev().clamp(0, 4))
}

/// CSS modifier class colouring a label by family
/// ([`crate::classify::label_family`]); a label of no known family keeps
/// the neutral `.badge-label` accent.
pub fn label_class<S: AsRef<str>>(label: S) -> &'static str {
    family_class(crate::classify::label_family(label.as_ref()))
}

/// CSS modifier class of a label family; "" for "other".
pub fn family_class<S: AsRef<str>>(family: S) -> &'static str {
    match family.as_ref() {
        "recon" => "badge-cat-recon",
        "exposure" => "badge-cat-exposure",
        "inject" => "badge-cat-inject",
        "impact" => "badge-cat-impact",
        "interact" => "badge-cat-interact",
        "postex" => "badge-cat-postex",
        "bot" => "badge-cat-bot",
        _ => "",
    }
}

/// Human name of a label family.
pub fn family_name<S: AsRef<str>>(family: S) -> &'static str {
    match family.as_ref() {
        "recon" => "Reconnaissance",
        "exposure" => "Exposure",
        "inject" => "Injection",
        "impact" => "Impact",
        "interact" => "Interaction",
        "postex" => "Post-exploitation",
        "bot" => "Automation",
        _ => "Other",
    }
}

/// A UTC point in time as stored: SQLite text (`YYYY-MM-DD HH:MM:SS`) or a
/// decoded `DateTime<Utc>`, or any reference to either.
pub trait Stamp {
    fn utc(&self) -> Option<chrono::NaiveDateTime>;
}
impl Stamp for str {
    /// SQLite's `YYYY-MM-DD HH:MM:SS`, or RFC 3339 (intel, scans).
    fn utc(&self) -> Option<chrono::NaiveDateTime> {
        chrono::NaiveDateTime::parse_from_str(self, "%Y-%m-%d %H:%M:%S")
            .ok()
            .or_else(|| {
                chrono::DateTime::parse_from_rfc3339(self)
                    .ok()
                    .map(|t| t.naive_utc())
            })
    }
}
impl Stamp for String {
    fn utc(&self) -> Option<chrono::NaiveDateTime> {
        self.as_str().utc()
    }
}
impl Stamp for chrono::DateTime<chrono::Utc> {
    fn utc(&self) -> Option<chrono::NaiveDateTime> {
        Some(self.naive_utc())
    }
}
impl<T: Stamp + ?Sized> Stamp for &T {
    fn utc(&self) -> Option<chrono::NaiveDateTime> {
        (**self).utc()
    }
}

/// `YYYY-MM-DD HH:MM:SS` (UTC), the form `<time datetime>` carries for
/// the page script; "" when unparsable.
pub fn stamp<S: Stamp>(ts: S) -> String {
    ts.utc()
        .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

/// "3 s", "5 min", "2 h", "4 d" since a UTC timestamp, for compact "ago"
/// columns; "" when unparsable. The page script keeps these current; this
/// is the no-script value.
pub fn ago<S: Stamp>(ts: S) -> String {
    let Some(t) = ts.utc() else {
        return String::new();
    };
    let s = (chrono::Utc::now().naive_utc() - t).num_seconds().max(0);
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", s / 60),
        3600..86400 => format!("{} h", s / 3600),
        _ => format!("{} d", s / 86400),
    }
}

/// `YYYY-MM-DD HH:MM` (UTC) for static times on public pages; "" when
/// unparsable.
pub fn minute<S: Stamp>(ts: S) -> String {
    ts.utc()
        .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

/// `YYYY-MM-DD HH:MM` (UTC) for a summary time on admin pages; an
/// unparsable value is shown as it is, a missing one as a dash.
pub fn when(ts: Option<&str>) -> String {
    match ts {
        None => "—".into(),
        Some(t) => match minute(t) {
            m if m.is_empty() => t.to_string(),
            m => m,
        },
    }
}

/// Longest path "Recent requests" shows, "…" included.
const PUBLIC_PATH_MAX: usize = 80;

/// A request path for the public "Recent requests": whole up to
/// [`PUBLIC_PATH_MAX`] characters, else cut to fit with a trailing "…".
pub fn public_path<S: AsRef<str>>(path: S) -> String {
    let p = path.as_ref();
    if p.chars().count() <= PUBLIC_PATH_MAX {
        return p.to_string();
    }
    let cut: String = p.chars().take(PUBLIC_PATH_MAX - 1).collect();
    format!("{cut}…")
}

/// Change against a previous value as "+23%" / "−5%" and a direction
/// ("up" | "down" | "flat"); `None` without a previous value to compare.
pub fn delta(cur: i64, prev: Option<i64>) -> Option<(String, &'static str)> {
    let prev = prev?;
    if prev == 0 {
        return (cur > 0).then(|| ("new".to_string(), "up"));
    }
    let pct = ((cur - prev) as f64 / prev as f64 * 100.0).round() as i64;
    Some(match pct {
        0 => ("±0%".to_string(), "flat"),
        p if p > 0 => (format!("+{p}%"), "up"),
        p => (format!("−{}%", -p), "down"),
    })
}

/// Thousands separators: 12345 → "12,345".
pub fn thousands<N: std::fmt::Display>(n: N) -> String {
    let s = n.to_string();
    let (sign, digits) = s.strip_prefix('-').map_or(("", s.as_str()), |d| ("-", d));
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    format!("{sign}{out}")
}

/// Bar width in percent of `max`, at least 1 for a non-zero value. Takes
/// any integer a template hands over (see [`SevValue`]).
pub fn pct<V: SevValue, M: SevValue>(v: V, max: M) -> i64 {
    let (v, max) = (v.sev(), max.sev());
    if max <= 0 || v <= 0 {
        return 0;
    }
    ((v as f64 / max as f64) * 100.0).round().clamp(1.0, 100.0) as i64
}

/// Human name of an OWASP tag, for badge tooltips; "" for unknown tags.
pub fn owasp_name<S: AsRef<str>>(tag: S) -> &'static str {
    match tag.as_ref() {
        "A01:2021" => "Broken Access Control",
        "A02:2021" => "Cryptographic Failures",
        "A03:2021" => "Injection",
        "A04:2021" => "Insecure Design",
        "A05:2021" => "Security Misconfiguration",
        "A06:2021" => "Vulnerable and Outdated Components",
        "A07:2021" => "Identification and Authentication Failures",
        "A08:2021" => "Software and Data Integrity Failures",
        "A09:2021" => "Security Logging and Monitoring Failures",
        "A10:2021" => "Server-Side Request Forgery",
        "OAT-001" => "Carding",
        "OAT-002" => "Token Cracking",
        "OAT-003" => "Ad Fraud",
        "OAT-004" => "Fingerprinting",
        "OAT-005" => "Scalping",
        "OAT-006" => "Expediting",
        "OAT-007" => "Account Cracking",
        "OAT-008" => "Credential Stuffing",
        "OAT-009" => "CAPTCHA Bypass",
        "OAT-010" => "Card Cracking",
        "OAT-011" => "Scraping",
        "OAT-012" => "Cashing Out",
        "OAT-013" => "Sniping",
        "OAT-014" => "Vulnerability Scanning",
        "OAT-015" => "Denial of Service",
        "OAT-016" => "Skewing",
        "OAT-017" => "Spam",
        "OAT-018" => "Footprinting",
        "OAT-019" => "Account Creation",
        "OAT-020" => "Account Aggregation",
        "OAT-021" => "Denial of Inventory",
        _ => "",
    }
}

/// A time span for people: `45 s`, `12 min`, `3 h 5 min`, `2 d 4 h`.
pub fn duration<S: SevValue>(secs: S) -> String {
    let s = secs.sev().max(0);
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", s / 60),
        3600..86400 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        _ => format!("{} d {} h", s / 86400, s % 86400 / 3600),
    }
}

/// One group of the admin nav (MIK-711): its key, label and children
/// `(key, href, label)`. The group lands on its first child.
pub struct NavGroup {
    pub key: &'static str,
    pub label: &'static str,
    pub children: &'static [(&'static str, &'static str, &'static str)],
}

impl NavGroup {
    pub fn href(&self) -> &'static str {
        self.children[0].1
    }
}

/// The admin nav, both rows: drawn by `_admin_nav.html` and `_subtabs.html`.
/// URLs follow the tree; `admin::moved` sends the old ones here.
pub const ADMIN_TREE: &[NavGroup] = &[
    NavGroup {
        key: "overview",
        label: "Overview",
        children: &[
            ("now", "/admin", "Now"),
            ("analytics", "/admin/overview/analytics", "Analytics"),
        ],
    },
    NavGroup {
        key: "investigate",
        label: "Investigate",
        children: &[
            ("lookup", "/admin/investigate/lookup", "Lookup"),
            ("scans", "/admin/investigate/scans", "Scans"),
        ],
    },
    NavGroup {
        key: "evidence",
        label: "Evidence",
        children: &[
            ("chains", "/admin/evidence/chains", "Chains"),
            ("campaigns", "/admin/evidence/campaigns", "Campaigns"),
            ("links", "/admin/evidence/links", "Links"),
            ("canaries", "/admin/evidence/canaries", "Canaries"),
            ("paths", "/admin/evidence/paths", "New paths"),
        ],
    },
    NavGroup {
        key: "traps",
        label: "Traps",
        children: &[
            ("mcp", "/admin/traps/mcp", "MCP"),
            ("llm", "/admin/traps/llm", "LLM"),
            ("web", "/admin/traps/web", "Web"),
            ("uploads", "/admin/traps/uploads", "Uploads"),
        ],
    },
    NavGroup {
        key: "network",
        label: "Network",
        children: &[
            ("members", "/admin/network/members", "Members"),
            ("access", "/admin/network/access", "Access"),
            ("ownership", "/admin/network/ownership", "Ownership"),
            ("credits", "/admin/network/credits", "Credits"),
        ],
    },
    NavGroup {
        key: "system",
        label: "System",
        children: &[
            ("status", "/admin/system/status", "Status"),
            ("settings", "/admin/system/settings", "Settings"),
            ("inbox", "/admin/system/inbox", "Inbox"),
            ("devices", "/admin/system/devices", "Devices"),
            ("keys", "/admin/system/keys", "Security keys"),
            ("export", "/admin/system/export", "Export"),
        ],
    },
];

/// Network pages that need a cluster; a standalone node shows Members only.
pub const CLUSTER_ONLY: &[&str] = &["access", "ownership", "credits"];

/// Where a page sits in `ADMIN_TREE`; every admin page sets one.
pub struct Nav {
    pub group: &'static str,
    pub child: &'static str,
    /// A query (no `?`) the children in `carry` keep, e.g. the decoy range.
    qs: String,
    carry: &'static [&'static str],
}

impl Nav {
    pub fn new(group: &'static str, child: &'static str) -> Self {
        debug_assert!(
            ADMIN_TREE
                .iter()
                .any(|g| g.key == group && g.children.iter().any(|c| c.0 == child)),
            "Nav: no {group}/{child} in ADMIN_TREE"
        );
        Self {
            group,
            child,
            qs: String::new(),
            carry: &[],
        }
    }

    /// The children named in `carry` link with `qs` appended.
    pub fn carrying(mut self, qs: String, carry: &'static [&'static str]) -> Self {
        self.qs = qs;
        self.carry = carry;
        self
    }

    pub fn current(&self) -> &'static NavGroup {
        ADMIN_TREE
            .iter()
            .find(|g| g.key == self.group)
            .unwrap_or(&ADMIN_TREE[0])
    }

    pub fn child_href(&self, key: &str, href: &str) -> String {
        if self.qs.is_empty() || !self.carry.contains(&key) {
            href.to_string()
        } else {
            format!("{href}?{}", self.qs)
        }
    }
}

/// A value's page under Links. Values are percent-encoded: SSH
/// fingerprints are base64 (`/`, `+`).
pub fn link_href(kind: &str, value: &str) -> String {
    format!(
        "/admin/evidence/links/{kind}/{}",
        crate::admin::public::urlencode(value)
    )
}

/// The uploads list filtered to one SHA-256. The old `sha256` pivot
/// target; it keeps working, and the File page links to it.
pub fn uploads_by_hash_href(sha256: &str) -> String {
    format!(
        "/admin/traps/uploads?sha256={}",
        crate::admin::public::urlencode(sha256)
    )
}

/// The list a value pivots to, already filtered to it (MIK-482 table
/// 5.3): `ua` to its Links page (MIK-504; no header, which links nothing,
/// to the requests); `path` and `cmd` to the requests; `port`, `product`, `os` and `label` to the IPs; `sha256` (lowercase hex) to its File page (the uploads list, `uploads_by_hash_href`, still takes `?sha256=`);
/// `campaign` (its key) to its page. The value is urlencoded, so a
/// template never builds such an `href` by concatenation.
pub fn pivot_href(kind: &str, value: &str) -> String {
    let v = crate::admin::public::urlencode(value);
    match kind {
        "ua" if value != crate::store::useragent::NONE => link_href("ua", value),
        "ua" | "path" | "cmd" => format!("/requests?{kind}={v}"),
        "port" | "product" | "os" | "label" => format!("/ips?{kind}={v}"),
        "sha256" => link_href("file", value),
        "campaign" => format!("/admin/evidence/campaigns/{v}"),
        _ => {
            debug_assert!(false, "pivot_href: unknown kind {kind}");
            format!("/admin/search?q={v}")
        }
    }
}

impl crate::store::hostkeys::HostKeyRow {
    /// Its page under Links.
    pub fn link_href(&self) -> String {
        let kind =
            crate::store::links::LinkKind::of_host_kind(&self.kind).map_or("ssh", |k| k.key());
        link_href(kind, &self.fingerprint)
    }
}

/// A page that moved: 308 to `to`, keeping the query string.
pub fn moved(to: &str, uri: &axum::http::Uri) -> axum::response::Response {
    use axum::response::IntoResponse;
    let loc = match uri.query() {
        Some(q) => format!("{to}?{q}"),
        None => to.to_string(),
    };
    (
        axum::http::StatusCode::PERMANENT_REDIRECT,
        [(axum::http::header::LOCATION, loc)],
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pivot_href_encodes_the_value() {
        assert_eq!(
            pivot_href("ua", "Mozilla/5.0 (X11)"),
            "/admin/evidence/links/ua/Mozilla%2F5.0%20%28X11%29"
        );
        assert_eq!(pivot_href("ua", "(none)"), "/requests?ua=%28none%29");
        assert_eq!(
            pivot_href("path", "/a.php?x=1&y"),
            "/requests?path=%2Fa.php%3Fx%3D1%26y"
        );
        assert_eq!(pivot_href("cmd", "id;ls"), "/requests?cmd=id%3Bls");
        assert_eq!(pivot_href("port", "22/tcp"), "/ips?port=22%2Ftcp");
        assert_eq!(
            pivot_href("product", "OpenSSH 9.6p1"),
            "/ips?product=OpenSSH%209.6p1"
        );
        assert_eq!(pivot_href("os", "Linux 5.X"), "/ips?os=Linux%205.X");
        assert_eq!(pivot_href("label", "scanner"), "/ips?label=scanner");
        assert_eq!(
            pivot_href("sha256", "ab01"),
            "/admin/evidence/links/file/ab01"
        );
        assert_eq!(
            uploads_by_hash_href("ab01"),
            "/admin/traps/uploads?sha256=ab01"
        );
        assert_eq!(
            pivot_href("campaign", "192.0.2.4"),
            "/admin/evidence/campaigns/192.0.2.4"
        );
    }

    #[test]
    fn minute_and_public_path() {
        assert_eq!(minute("2026-10-05 12:34:56"), "2026-10-05 12:34");
        assert_eq!(minute("garbage"), "");
        // Intel and scan times come as RFC 3339.
        assert_eq!(minute("2026-10-07T19:07:20Z"), "2026-10-07 19:07");
        assert_eq!(minute("2026-10-04T02:07:49+00:00"), "2026-10-04 02:07");
        assert_eq!(minute("2026-10-04T04:07:49+02:00"), "2026-10-04 02:07");
        assert_eq!(when(Some("2026-10-07T19:07:20Z")), "2026-10-07 19:07");
        assert_eq!(when(Some("soon")), "soon");
        assert_eq!(when(None), "—");
        assert_eq!(public_path("/short"), "/short");
        let long = format!("/{}", "a".repeat(100));
        let cut = public_path(&long);
        assert_eq!(cut.chars().count(), 80);
        assert!(cut.ends_with('…'));
        let exact = format!("/{}", "é".repeat(79));
        assert_eq!(public_path(&exact), exact, "80 characters stay whole");
    }

    #[test]
    fn durations_read_like_people_say_them() {
        assert_eq!(duration(45), "45 s");
        assert_eq!(duration(720), "12 min");
        assert_eq!(duration(10_800), "3 h 0 min");
        assert_eq!(duration(-5), "0 s");
        assert_eq!(duration(200_000), "2 d 7 h");
    }

    #[test]
    fn label_families_map_to_their_colour_class() {
        assert_eq!(label_class("sqli"), "badge-cat-inject");
        assert_eq!(label_class("xss"), "badge-cat-inject");
        assert_eq!(label_class("rce"), "badge-cat-impact");
        assert_eq!(label_class("ssrf"), "badge-cat-impact");
        assert_eq!(label_class("form-interaction"), "badge-cat-interact");
        assert_eq!(label_class("credential-attack"), "badge-cat-interact");
        assert_eq!(label_class("webshell"), "badge-cat-postex");
        assert_eq!(label_class("mcp-abuse"), "badge-cat-postex");
        assert_eq!(label_class("automation"), "badge-cat-bot");
        // An explicit entry beats the suffix rule.
        assert_eq!(label_class("proxy-probe"), "badge-cat-bot");
        // The suffix rule covers every probe family, including future ones.
        assert_eq!(label_class("appliance-probe"), "badge-cat-recon");
        assert_eq!(label_class("some-future-probe"), "badge-cat-recon");
        // Everything else keeps the neutral accent.
        assert_eq!(label_class("fp-claim"), "");
        assert_eq!(label_class("path-scanner"), "badge-cat-recon");
        assert_eq!(label_class("sensitive-path"), "badge-cat-exposure");
    }

    #[test]
    fn deltas_and_thousands() {
        assert_eq!(delta(123, Some(100)), Some(("+23%".into(), "up")));
        assert_eq!(delta(95, Some(100)), Some(("−5%".into(), "down")));
        assert_eq!(delta(100, Some(100)), Some(("±0%".into(), "flat")));
        assert_eq!(delta(4, Some(0)), Some(("new".into(), "up")));
        assert_eq!(delta(4, None), None);
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(-1000), "-1,000");
        // Templates hand over references, at any depth.
        let (ten, one) = (10i64, 1i64);
        let (r, rr) = (&ten, &&one);
        assert_eq!(pct(5, r), 50);
        assert_eq!(pct(rr, 1000), 1);
        assert_eq!(pct(0, 10), 0);
    }

    #[test]
    fn owasp_tags_have_names() {
        assert_eq!(owasp_name("A03:2021"), "Injection");
        assert_eq!(owasp_name("A10:2021"), "Server-Side Request Forgery");
        assert_eq!(owasp_name("OAT-014"), "Vulnerability Scanning");
        assert_eq!(owasp_name("OAT-018"), "Footprinting");
        assert_eq!(owasp_name("bogus"), "");
    }
}
