//! Contrast floors for the colour tokens in `assets/css/00-tokens.css`, in
//! both themes (dev manifest 10-visual: primary text 7:1, other text 4.5:1,
//! meaningful non-text UI 3:1). Ported from oc-kit's `tests/contrast.rs`,
//! plus peephole's own severity, label-family, ramp and brand tokens.
use std::collections::BTreeMap;

const TOKENS: &str = include_str!("../assets/css/00-tokens.css");
const BACKGROUNDS: [&str; 3] = [
    "--color-bg-base",
    "--color-bg-surface",
    "--color-bg-elevated",
];

type Theme = BTreeMap<String, String>;

/// The declarations of the block that opens at the first `{` after `selector`.
fn block<'a>(css: &'a str, selector: &str) -> &'a str {
    let at = css
        .find(selector)
        .unwrap_or_else(|| panic!("no {selector} block"));
    let open = at + css[at..].find('{').unwrap() + 1;
    let close = open + css[open..].find('}').unwrap();
    &css[open..close]
}

fn declarations(body: &str) -> Theme {
    let mut out = Theme::new();
    let mut in_comment = false;
    for line in body.lines() {
        let line = line.trim();
        if in_comment || line.starts_with("/*") {
            in_comment = !line.contains("*/");
            continue;
        }
        if let Some((k, v)) = line.strip_suffix(';').and_then(|l| l.split_once(':'))
            && k.starts_with("--")
        {
            out.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

/// The light tokens, then the dark ones layered over them (as the cascade does).
fn themes() -> (Theme, Theme) {
    let light = declarations(block(TOKENS, ":root {"));
    let mut dark = light.clone();
    dark.extend(declarations(block(TOKENS, ":root[data-theme=\"dark\"]")));
    (light, dark)
}

fn rgb(hex: &str) -> [f64; 3] {
    let h = hex
        .strip_prefix('#')
        .unwrap_or_else(|| panic!("{hex} is not a hex colour"));
    assert_eq!(h.len(), 6, "{hex}");
    let c = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).unwrap() as f64;
    [c(0), c(2), c(4)]
}

fn luminance([r, g, b]: [f64; 3]) -> f64 {
    let lin = |c: f64| {
        let c = c / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

fn ratio(a: [f64; 3], b: [f64; 3]) -> f64 {
    let (x, y) = (luminance(a), luminance(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

/// `top` at `percent` over `under`: what `color-mix(in srgb, top p%, …)` paints.
fn mix(top: [f64; 3], percent: f64, under: [f64; 3]) -> [f64; 3] {
    let p = percent / 100.0;
    [0, 1, 2].map(|i| top[i] * p + under[i] * (1.0 - p))
}

fn percent(theme: &Theme, token: &str) -> f64 {
    theme[token].trim_end_matches('%').parse().unwrap()
}

fn color(theme: &Theme, token: &str) -> [f64; 3] {
    rgb(&theme[token])
}

struct Check<'a> {
    theme: &'a str,
    failures: Vec<String>,
}

impl Check<'_> {
    fn floor(&mut self, what: &str, fg: [f64; 3], bg: [f64; 3], floor: f64) {
        let r = ratio(fg, bg);
        if r < floor {
            self.failures
                .push(format!("{}: {what} is {r:.2}, needs {floor}", self.theme));
        }
    }
}

fn each_theme(mut f: impl FnMut(&Theme, &mut Check)) {
    let (light, dark) = themes();
    let mut failures = Vec::new();
    for (name, theme) in [("light", &light), ("dark", &dark)] {
        let mut c = Check {
            theme: name,
            failures: Vec::new(),
        };
        f(theme, &mut c);
        failures.extend(c.failures);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_manifest_pair_meets_its_floor_in_both_themes() {
    each_theme(|t, c| {
        for bg in BACKGROUNDS {
            c.floor(
                &format!("fg-primary on {bg}"),
                color(t, "--color-fg-primary"),
                color(t, bg),
                7.0,
            );
            for fg in [
                "fg-secondary",
                "fg-muted",
                "accent",
                "danger",
                "warning",
                "success",
            ] {
                let token = format!("--color-{fg}");
                c.floor(
                    &format!("{fg} on {bg}"),
                    color(t, &token),
                    color(t, bg),
                    4.5,
                );
            }
            c.floor(
                &format!("border-control on {bg}"),
                color(t, "--color-border-control"),
                color(t, bg),
                3.0,
            );
        }
        c.floor(
            "accent-fg on accent",
            color(t, "--color-accent-fg"),
            color(t, "--color-accent"),
            4.5,
        );
        for bg in ["--color-bg-hover", "--color-bg-active"] {
            c.floor(
                &format!("fg-secondary on {bg}"),
                color(t, "--color-fg-secondary"),
                color(t, bg),
                4.5,
            );
        }
    });
}

#[test]
fn status_text_stays_readable_on_its_own_tint() {
    each_theme(|t, c| {
        let dim = percent(t, "--alpha-dim");
        let card = color(t, "--color-bg-elevated");
        for s in ["accent", "danger", "warning", "success", "brand"] {
            let fg = color(t, &format!("--color-{s}"));
            c.floor(&format!("{s} on its tint"), fg, mix(fg, dim, card), 4.5);
        }
    });
}

#[test]
fn severity_and_label_family_text_is_readable_on_every_surface_and_its_tint() {
    each_theme(|t, c| {
        let dim = percent(t, "--alpha-dim");
        let card = color(t, "--color-bg-elevated");
        let inks = (0..5).map(|n| format!("--sev-{n}")).chain(
            ["recon", "exposure", "inject", "impact", "interact", "bot"]
                .map(|f| format!("--cat-{f}")),
        );
        for ink in inks {
            let fg = color(t, &ink);
            for bg in BACKGROUNDS.into_iter().chain(["--color-bg-hover"]) {
                c.floor(&format!("{ink} on {bg}"), fg, color(t, bg), 4.5);
            }
            c.floor(&format!("{ink} on its tint"), fg, mix(fg, dim, card), 4.5);
        }
        for bg in BACKGROUNDS {
            c.floor(
                &format!("brand on {bg}"),
                color(t, "--color-brand"),
                color(t, bg),
                4.5,
            );
        }
    });
}

#[test]
fn text_on_the_ramp_steps_is_readable() {
    each_theme(|t, c| {
        let accent = color(t, "--color-accent");
        let card = color(t, "--color-bg-elevated");
        let step3 = mix(accent, percent(t, "--ramp-step-3"), card);
        c.floor("ramp-3-fg on ramp-3", color(t, "--ramp-3-fg"), step3, 4.5);
        c.floor(
            "fg-secondary on ramp-0",
            color(t, "--color-fg-secondary"),
            color(t, "--ramp-0"),
            4.5,
        );
        for step in ["--ramp-step-1", "--ramp-step-2"] {
            let bg = mix(accent, percent(t, step), card);
            c.floor(
                &format!("fg-primary on {step}"),
                color(t, "--color-fg-primary"),
                bg,
                4.5,
            );
        }
    });
}

#[test]
fn no_background_or_body_text_is_pure_black_or_white() {
    let (light, dark) = themes();
    for theme in [&light, &dark] {
        for token in [
            "--color-bg-base",
            "--color-bg-surface",
            "--color-fg-primary",
        ] {
            assert!(
                !["#000000", "#ffffff"].contains(&theme[token].as_str()),
                "{token} is {}",
                theme[token]
            );
        }
    }
}

#[test]
fn the_dark_block_is_identical_under_media_query_and_data_theme() {
    let media = declarations(block(TOKENS, ":root:not([data-theme=\"light\"])"));
    let forced = declarations(block(TOKENS, ":root[data-theme=\"dark\"]"));
    assert!(!media.is_empty());
    assert_eq!(media, forced);
}

#[test]
fn every_manifest_colour_token_has_the_manifest_value() {
    let (light, dark) = themes();
    let manifest = [
        ("--color-bg-base", "#f8f6f1", "#0e1015"),
        ("--color-bg-surface", "#f2f0ea", "#14171d"),
        ("--color-bg-elevated", "#ffffff", "#1b1e26"),
        ("--color-bg-hover", "#ece9e2", "#262a34"),
        ("--color-bg-active", "#e2ded3", "#2d3140"),
        ("--color-fg-primary", "#2d2d2d", "#e2e4ec"),
        ("--color-fg-secondary", "#5a5a5a", "#9599b0"),
        ("--color-fg-muted", "#6c6c65", "#8185a3"),
        ("--color-border", "#ddd8cc", "#232636"),
        ("--color-border-strong", "#c9c3b4", "#2e3244"),
        ("--color-border-subtle", "#eae7de", "#191c26"),
        ("--color-border-control", "#8a8478", "#6a6f87"),
        ("--color-accent", "#386889", "#5aa8b0"),
        ("--color-accent-fg", "#ffffff", "#0e1015"),
        ("--color-danger", "#b3382c", "#e77676"),
        ("--color-warning", "#845b16", "#e8a839"),
        ("--color-success", "#2b7048", "#4caf7d"),
    ];
    for (token, l, d) in manifest {
        assert_eq!(light[token], l, "light {token}");
        assert_eq!(dark[token], d, "dark {token}");
    }
}
