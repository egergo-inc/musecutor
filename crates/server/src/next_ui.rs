//! Embedded next-UI app (#613): hand-rolled single-page app served
//! from `/ui/next/` beside the server-rendered UI, which stays
//! canonical for approval links until a separate cutover decision.
//!
//! Assets are compiled into the binary; there is no Node in
//! production. The index page carries the CSRF authenticity token in
//! a meta tag for the JSON action endpoints; every other asset is
//! static. Data and actions live under `/ui/next/api/` and live
//! updates on `/ui/next/events` (separate tasks); this module only
//! serves the app shell and its assets, behind the same UI session
//! as the current pages.

use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum_csrf::CsrfToken;

const INDEX_HTML: &str = include_str!("../assets/next/index.html");
const APP_CSS: &str = include_str!("../assets/next/app.css");
/// Pip head mark, simplified from the mascot for favicon sizes.
const FAVICON_SVG: &str = include_str!("../assets/next/favicon.svg");
const JS_MAIN: &str = include_str!("../assets/next/js/main.js");
const JS_API: &str = include_str!("../assets/next/js/api.js");
const JS_DOM: &str = include_str!("../assets/next/js/dom.js");
const JS_MASCOT: &str = include_str!("../assets/next/js/mascot.js");
const JS_SCREENS: &str = include_str!("../assets/next/js/screens.js");

/// Placeholder in the embedded index replaced with the per-session
/// CSRF authenticity token at serve time.
const CSRF_PLACEHOLDER: &str = "__CSRF_TOKEN__";

/// Strict CSP for the next UI: same-origin script/style/connect only,
/// no inline script, no framing. Applied by the security-headers
/// middleware to `/ui/next/` paths.
pub const NEXT_UI_CSP: &str = "default-src 'self'; script-src 'self'; \
    style-src 'self'; img-src 'self' data:; connect-src 'self'; \
    base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// Whether a request path belongs to the next UI.
#[must_use]
pub fn is_next_ui_path(path: &str) -> bool {
    path == "/ui/next" || path.starts_with("/ui/next/")
}

/// `/ui/next` redirects to the canonical trailing-slash app root.
pub async fn next_ui_root() -> Response {
    axum::response::Redirect::to("/ui/next/").into_response()
}

/// App shell. Requires the UI session like every other UI page;
/// unauthenticated requests redirect to login with a return path
/// back here.
pub async fn next_ui_index(ui_session: tower_sessions::Session, csrf: CsrfToken) -> Response {
    if crate::ui::load_session(&ui_session, crate::http::now_unix())
        .await
        .is_none()
    {
        return axum::response::Redirect::to("/ui/login?return_to=/ui/next/").into_response();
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

/// Static JS modules by file name. Unknown names are a plain 404;
/// the name is matched against the embedded set, never the disk.
pub async fn next_ui_js(Path(name): Path<String>) -> Response {
    let body = match name.as_str() {
        "main.js" => JS_MAIN,
        "api.js" => JS_API,
        "dom.js" => JS_DOM,
        "mascot.js" => JS_MASCOT,
        "screens.js" => JS_SCREENS,
        _ => return (StatusCode::NOT_FOUND, "no such asset").into_response(),
    };
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        body,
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
            ("screens.js", JS_SCREENS),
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
    fn index_links_favicon_and_asset_is_svg() {
        assert!(INDEX_HTML.contains(r#"<link rel="icon" href="/ui/next/favicon.svg""#));
        assert!(FAVICON_SVG.starts_with("<svg "));
        assert!(FAVICON_SVG.contains("#4f83d1"));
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
