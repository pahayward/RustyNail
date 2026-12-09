//! The web UI, built by `npm run build` in web/ and embedded in the binary
//! (debug builds read web/dist from disk). Any path that is not a file serves
//! index.html, so the browser router handles it.

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};

#[derive(rust_embed::Embed)]
#[folder = "../../web/dist"] // relative to crates/console
#[allow_missing = true]
struct Assets;

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" => "application/json",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn file(path: &str, data: Vec<u8>, cache: &'static str) -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, content_type(path))
        .header(header::CACHE_CONTROL, cache)
        .body(Body::from(data))
        .unwrap()
}

pub fn serve(path: &str) -> Response {
    let p = path.trim_start_matches('/');
    if !p.is_empty()
        && !p.contains("..")
        && let Some(f) = Assets::get(p)
    {
        // Vite puts a content hash in every name under assets/.
        let cache = if p.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        return file(p, f.data.into_owned(), cache);
    }
    match Assets::get("index.html") {
        Some(f) => file("index.html", f.data.into_owned(), "no-store"),
        None => (
            StatusCode::NOT_FOUND,
            "The web UI is not built into this console binary (run `npm run build` in web/ before `cargo build`).",
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn embeds_the_built_ui() {
        let built = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist/index.html");
        if built.exists() {
            assert!(
                super::Assets::get("index.html").is_some(),
                "web/dist exists but is not embedded"
            );
            let r = super::serve("/some/deep/link");
            assert_eq!(r.headers()["content-type"], "text/html; charset=utf-8");
        }
    }
}
