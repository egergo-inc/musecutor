//! Embedded next-UI app (#613): hand-rolled single-page app served
//! under `/ui/next/`, the only approval UI since the #676
//! cutover and the #677 deletion of the server-rendered pages:
//! approval links land here and the old entry points redirect
//! here.
//!
//! Assets are compiled into the binary; there is no Node in
//! production. The index page carries the CSRF authenticity token in
//! a meta tag for the JSON action endpoints; every other asset is
//! static. Data and actions live under `/ui/next/api/` and live
//! updates on `/ui/next/events` (separate tasks); this module only
//! serves the app shell and its assets, behind the same UI session
//! as the JSON endpoints.

use axum::extract::{OriginalUri, Path};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum_csrf::CsrfToken;

const INDEX_HTML: &str = include_str!("../assets/next/index.html");
const APP_CSS: &str = include_str!("../assets/next/app.css");
/// Pip head mark, simplified from the mascot for favicon sizes.
const FAVICON_SVG: &str = include_str!("../assets/next/favicon.svg");
/// Notification icon (#802): 192x192 PNG rendered from
/// `favicon.svg`, because SVG notification icons render
/// unreliably across browsers. The SVG stays the source.
const ICON_PNG: &[u8] = include_bytes!("../assets/next/icon-192.png");
const JS_MAIN: &str = include_str!("../assets/next/js/main.js");
const JS_API: &str = include_str!("../assets/next/js/api.js");
const JS_DOM: &str = include_str!("../assets/next/js/dom.js");
const JS_NOTIFY: &str = include_str!("../assets/next/js/notify.js");
const JS_MASCOT: &str = include_str!("../assets/next/js/mascot.js");
const JS_SCREENS: &str = include_str!("../assets/next/js/screens.js");
const JS_SCROLL: &str = include_str!("../assets/next/js/scroll.js");
const JS_THEME: &str = include_str!("../assets/next/js/theme.js");
const SERVICE_WORKER: &str = include_str!("../assets/next/sw.js");

/// Placeholder in the embedded index replaced with the per-session
/// CSRF authenticity token at serve time.
const CSRF_PLACEHOLDER: &str = "__CSRF_TOKEN__";

/// Strict CSP for the next UI: same-origin script/style/connect only,
/// no inline script, no framing. Applied by the security-headers
/// middleware to `/ui/next/` paths.
pub const NEXT_UI_CSP: &str = "default-src 'self'; script-src 'self'; \
    style-src 'self'; img-src 'self' data:; connect-src 'self'; \
    worker-src 'self'; base-uri 'none'; form-action 'self'; \
    frame-ancestors 'none'";

/// Whether a request path belongs to the next UI.
#[must_use]
pub fn is_next_ui_path(path: &str) -> bool {
    path == "/ui/next" || path.starts_with("/ui/next/")
}

/// `/`, `/ui/next`, and `/ui/next/` redirect to the canonical
/// first screen (#659: the coordinator root is the human entry
/// point; #676 made this UI canonical for approval links too).
/// A fragment on an
/// old hash link (`/ui/next/#/sessions`) is inherited across
/// the redirect by the browser and translated to the
/// equivalent path by the client on boot.
pub async fn next_ui_root() -> Response {
    axum::response::Redirect::to("/ui/next/pending").into_response()
}

/// Login redirect for an unauthenticated app path, preserving the
/// path as the post-login return target. The login handler
/// re-validates the return path; anything outside its charset is
/// dropped there and lands on the default page instead.
fn login_redirect(path: &str) -> String {
    format!("/ui/login?return_to={path}")
}

/// App shell, served for every app path (`pending`, `sessions`,
/// `audit`, `executors`, `requests/{id}`); the client routes on
/// the path. Requires the UI session like every other UI page;
/// unauthenticated requests redirect to login with a return path
/// back to the exact screen requested.
pub async fn next_ui_index(
    OriginalUri(uri): OriginalUri,
    ui_session: tower_sessions::Session,
    csrf: CsrfToken,
) -> Response {
    if crate::ui::load_session(&ui_session, crate::http::now_unix())
        .await
        .is_none()
    {
        return axum::response::Redirect::to(&login_redirect(uri.path())).into_response();
    }
    let token = csrf.authenticity_token().unwrap_or_default();
    let html = INDEX_HTML.replacen(CSRF_PLACEHOLDER, &token, 1);
    (csrf, axum::response::Html(html)).into_response()
}

/// Static stylesheet; no session data, but served under the same
/// route prefix so the strict CSP applies.
pub async fn next_ui_css() -> Response {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS).into_response()
}

/// Favicon: Pip head mark. No session data; also served at
/// `/favicon.ico` so old-UI pages and bare browser requests get it.
pub async fn next_ui_favicon() -> Response {
    ([(header::CONTENT_TYPE, "image/svg+xml")], FAVICON_SVG).into_response()
}

/// Notification icon (#802): dragon PNG for in-page and
/// web-push notifications. No session data.
pub async fn next_ui_icon() -> Response {
    ([(header::CONTENT_TYPE, "image/png")], ICON_PNG).into_response()
}

/// Static JS modules by file name. Unknown names are a plain 404;
/// the name is matched against the embedded set, never the disk.
pub async fn next_ui_js(Path(name): Path<String>) -> Response {
    let body = match name.as_str() {
        "main.js" => JS_MAIN,
        "api.js" => JS_API,
        "dom.js" => JS_DOM,
        "mascot.js" => JS_MASCOT,
        "notify.js" => JS_NOTIFY,
        "screens.js" => JS_SCREENS,
        "scroll.js" => JS_SCROLL,
        "theme.js" => JS_THEME,
        _ => return (StatusCode::NOT_FOUND, "no such asset").into_response(),
    };
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        body,
    )
        .into_response()
}

/// Web-push service worker (#674), served same-origin at
/// `/ui/next/sw.js` so its scope covers the next UI. Static,
/// no session data; registration happens only after explicit
/// opt-in in the UI. `Service-Worker-Allowed` pins the scope
/// to the next-UI prefix.
pub async fn next_ui_service_worker() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (
                axum::http::HeaderName::from_static("service-worker-allowed"),
                "/ui/next/",
            ),
        ],
        SERVICE_WORKER,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_carries_csrf_placeholder_and_no_inline_script() {
        assert!(INDEX_HTML.contains(CSRF_PLACEHOLDER));
        // Every script tag loads a same-origin module; CSP
        // script-src 'self' would refuse anything inline.
        for line in INDEX_HTML.lines().filter(|line| line.contains("<script")) {
            assert!(line.contains("src=\"/ui/next/js/"), "inline script: {line}");
        }
    }

    #[test]
    fn assets_have_no_html_string_rendering() {
        // The CI grep enforces this too; the test keeps the ban
        // visible beside the assets it protects.
        for (name, body) in [
            ("main.js", JS_MAIN),
            ("api.js", JS_API),
            ("dom.js", JS_DOM),
            ("mascot.js", JS_MASCOT),
            ("notify.js", JS_NOTIFY),
            ("screens.js", JS_SCREENS),
            ("scroll.js", JS_SCROLL),
            ("theme.js", JS_THEME),
            ("sw.js", SERVICE_WORKER),
        ] {
            assert!(!body.contains("innerHTML"), "{name} uses innerHTML");
            assert!(!body.contains("outerHTML"), "{name} uses outerHTML");
            assert!(
                !body.contains("insertAdjacentHTML"),
                "{name} uses insertAdjacentHTML"
            );
            assert!(
                !body.contains("document.write"),
                "{name} uses document.write"
            );
        }
    }

    #[test]
    fn csp_allows_same_origin_worker_and_sw_handles_push() {
        assert!(NEXT_UI_CSP.contains("worker-src 'self'"));
        assert!(SERVICE_WORKER.contains("addEventListener(\"push\""));
        assert!(SERVICE_WORKER.contains("notificationclick"));
        assert!(SERVICE_WORKER.contains("musecutor-request-"));
    }

    #[test]
    fn sw_closes_notification_on_resolve_push() {
        // Resolve push (#771): the worker branches on the
        // resolved marker, looks the pending notification up
        // by its dedupe tag, and closes it instead of showing
        // a new notification.
        assert!(SERVICE_WORKER.contains("payload.resolved === true"));
        assert!(SERVICE_WORKER.contains("getNotifications"));
        assert!(SERVICE_WORKER.contains("notification.close()"));
        // The close branch returns before the show path, so a
        // resolve push shows nothing new.
        let resolved_at = SERVICE_WORKER.find("payload.resolved").unwrap();
        let show_at = SERVICE_WORKER.find("showNotification").unwrap();
        assert!(resolved_at < show_at);
    }

    #[test]
    fn index_carries_build_footer() {
        // Footer build identity (#781): the shell carries the
        // footer on every screen; main.js fills it from the
        // snapshot envelope as text only.
        assert!(INDEX_HTML.contains(r#"<footer class="app-footer">"#));
        assert!(INDEX_HTML.contains(r#"<span id="buildInfo"></span>"#));
        assert!(JS_MAIN.contains("buildInfo.textContent"));
        assert!(JS_API.contains("build.version"));
    }

    #[test]
    fn index_links_favicon_and_asset_is_svg() {
        assert!(INDEX_HTML.contains(r#"<link rel="icon" href="/ui/next/favicon.svg""#));
        assert!(FAVICON_SVG.starts_with("<svg "));
        assert!(FAVICON_SVG.contains("#4f83d1"));
    }

    #[test]
    fn index_carries_theme_toggle_before_stylesheet() {
        // Theme toggle (#800): theme.js loads synchronously
        // before the stylesheet so a stored choice applies
        // before first paint; the top bar carries the toggle
        // with an accessible label and pressed state.
        let script_at = INDEX_HTML.find("/ui/next/js/theme.js").unwrap();
        let css_at = INDEX_HTML.find("/ui/next/app.css").unwrap();
        assert!(script_at < css_at);
        assert!(INDEX_HTML.contains(r#"id="themeBtn""#));
        assert!(INDEX_HTML.contains(r#"aria-label="Dark theme""#));
        assert!(JS_THEME.contains("musecutor-theme"));
        assert!(JS_THEME.contains("prefers-color-scheme"));
        assert!(JS_THEME.contains("aria-pressed"));
    }

    #[test]
    fn notifications_carry_dragon_icon() {
        // Both notification paths (#802) name the same
        // same-origin PNG icon; the embedded bytes are a PNG.
        assert!(JS_NOTIFY.contains(r#"icon: "/ui/next/icon-192.png""#));
        assert!(SERVICE_WORKER.contains(r#"icon: "/ui/next/icon-192.png""#));
        assert!(ICON_PNG.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[test]
    fn login_redirect_preserves_app_path() {
        assert_eq!(
            login_redirect("/ui/next/sessions"),
            "/ui/login?return_to=/ui/next/sessions"
        );
        assert_eq!(
            login_redirect("/ui/next/requests/req-1"),
            "/ui/login?return_to=/ui/next/requests/req-1"
        );
    }

    #[test]
    fn executors_audit_links_are_path_based() {
        // Routing is path-based (#632); a `#/audit` hash href
        // resolves against the current pathname in the click
        // interceptor and never navigates (#820). Both
        // in-flight rows link to the audit path directly.
        assert_eq!(JS_SCREENS.matches(r#"href: "/ui/next/audit""#).count(), 2);
        assert!(!JS_SCREENS.contains("#/audit"));
    }

    #[test]
    fn rerenders_anchor_the_viewport() {
        // Live updates must not move the reader (#845): render()
        // captures scroll state before rebuilding #app and
        // restores it after, audit cards and output blocks carry
        // the stable keys the anchoring matches on, and
        // restoration is instant despite the smooth global
        // scroll-behavior.
        assert!(JS_MAIN.contains("captureScrollState(app)"));
        assert!(JS_MAIN.contains("restoreScrollState(app, scrollState)"));
        assert!(JS_MAIN.contains(r#"from "./scroll.js""#));
        assert!(JS_SCROLL.contains("data-scroll-anchor"));
        assert!(JS_SCROLL.contains("data-output-key"));
        assert!(JS_SCROLL.contains(r#"behavior: "instant""#));
        assert!(JS_SCREENS.contains(r#""data-scroll-anchor": `cmd:${r.id}`"#));
        assert!(JS_SCREENS.contains(r#""data-scroll-anchor": `cmd:${e.id}`"#));
        assert!(JS_SCREENS.contains(r#""data-scroll-anchor": `transfer:${t.id}`"#));
        assert!(JS_SCREENS.contains(r#""data-output-key": `${ownerKey}:${name}`"#));
    }

    #[test]
    fn next_ui_path_matching_is_exact() {
        assert!(is_next_ui_path("/ui/next"));
        assert!(is_next_ui_path("/ui/next/"));
        assert!(is_next_ui_path("/ui/next/js/main.js"));
        assert!(!is_next_ui_path("/ui/nextish"));
        assert!(!is_next_ui_path("/ui/pending"));
    }
}
