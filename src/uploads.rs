//! Short-lived, write-only capabilities. No link or file data is persisted.
use crate::http::json_error;
use crate::oauth::OAuth;
use crate::prelude::*;
use crate::tools::core::post_document;
use axum::body::Body;
use axum::http::{header, Method, Request, Response};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;
use tokio::time::{timeout, Duration, Instant};

const MAX_BYTES: usize = 64 * 1024 * 1024;
const TTL: Duration = Duration::from_secs(600);
type Key = [u8; 32];

struct Ticket {
    client: PaperlessClient,
    grant: Option<String>,
    args: Args,
    expires: Instant,
}

pub struct Uploads {
    pending: Mutex<HashMap<Key, Ticket>>,
    transfers: Semaphore,
}

impl Default for Uploads {
    fn default() -> Self {
        Self {
            pending: Mutex::default(),
            transfers: Semaphore::new(2),
        }
    }
}

impl Uploads {
    pub(crate) fn issue(self: &Arc<Self>, ctx: &Ctx, args: Args) -> Result<Value> {
        let origin = ctx
            .config
            .upload_origin
            .as_deref()
            .ok_or_else(|| Error::new("Missing MCP_PUBLIC_URL"))?;
        let filename = args.req("filename");
        if filename.trim().is_empty()
            || filename.len() > 255
            || matches!(filename, "." | "..")
            || filename.contains(['/', '\\', '"'])
            || filename.chars().any(char::is_control)
        {
            return Err(Error::new(
                "Expected a plain filename without a path or control characters",
            ));
        }
        if serde_json::to_vec(args.map()).unwrap_or_default().len() > 16 * 1024 {
            return Err(Error::new("Upload metadata exceeds 16 KiB"));
        }
        let secret = hex::encode(rand::random::<Key>());
        let key: Key = Sha256::digest(secret.as_bytes()).into();
        let expires = Instant::now() + TTL;
        let mut pending = self.pending.lock().unwrap();
        if pending.len() >= 512
            || pending
                .values()
                .filter(|t| t.client.token() == ctx.client.token())
                .count()
                >= 16
        {
            return Err(Error::new(
                "Too many unused upload links. Use an existing link or wait for expiry.",
            ));
        }
        pending.insert(
            key,
            Ticket {
                client: ctx.client.clone(),
                grant: ctx.grant.clone(),
                args,
                expires,
            },
        );
        let store = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep_until(expires).await;
            if let Some(store) = store.upgrade() {
                store.pending.lock().unwrap().remove(&key);
            }
        });
        Ok(
            json!({"upload_url":format!("{origin}/upload/{secret}"),"method":"POST",
            "headers":{"Content-Type":"application/octet-stream"},"body":"raw file bytes",
            "expires_in_seconds":TTL.as_secs(),"max_bytes":MAX_BYTES}),
        )
    }

    pub(crate) async fn redeem(&self, req: Request<Body>, oauth: Option<&OAuth>) -> Response<Body> {
        let mut response = self.receive(req, oauth).await;
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        response
    }

    async fn receive(&self, req: Request<Body>, oauth: Option<&OAuth>) -> Response<Body> {
        if req.method() != Method::POST {
            return json_error(405, "POST required");
        }
        if req.headers().contains_key(header::ORIGIN) {
            return json_error(403, "Browser uploads are not supported");
        }
        if req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/octet-stream")
        {
            return json_error(
                415,
                "POST raw bytes with Content-Type: application/octet-stream",
            );
        }
        let secret = req
            .uri()
            .path()
            .strip_prefix("/upload/")
            .unwrap_or_default();
        let key: Key = Sha256::digest(secret.as_bytes()).into();
        let Ok(_permit) = self.transfers.try_acquire() else {
            return json_error(503, "Uploads busy. Try again shortly.");
        };
        // Claim before reading any bytes so concurrent requests cannot both submit.
        let ticket = self.pending.lock().unwrap().remove(&key);
        let Some(ticket) = ticket.filter(|t| t.expires > Instant::now()) else {
            return json_error(410, "Invalid, expired or already used upload link");
        };
        let valid = || {
            ticket
                .grant
                .as_ref()
                .is_none_or(|g| oauth.is_some_and(|o| o.grant_active(g)))
        };
        if !valid() {
            return json_error(410, "Authorization expired");
        }
        let length = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|n| n.to_str().ok()?.parse::<u64>().ok());
        if length.is_some_and(|n| n > MAX_BYTES as u64) {
            return json_error(413, "Document exceeds 64 MiB");
        }
        let mut body = req.into_body();
        let read = async {
            let mut bytes = Vec::with_capacity(length.unwrap_or(0) as usize);
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|_| json_error(400, "Incomplete upload"))?;
                if let Ok(chunk) = frame.into_data() {
                    if chunk.len() > MAX_BYTES - bytes.len() {
                        return Err(json_error(413, "Document exceeds 64 MiB"));
                    }
                    bytes.extend_from_slice(&chunk);
                }
            }
            Ok(bytes)
        };
        let bytes = match timeout(Duration::from_secs(300), read).await {
            Ok(Ok(bytes)) if bytes.is_empty() => {
                return json_error(400, "Document cannot be empty")
            }
            Ok(Ok(bytes)) => bytes,
            Ok(Err(error)) => return error,
            Err(_) => return json_error(408, "Upload timed out"),
        };
        if !valid() {
            return json_error(410, "Authorization expired");
        }
        let form = Form::new().bytes(
            "document",
            bytes,
            ticket.args.req("filename"),
            "application/octet-stream",
        );
        let submit = post_document(&ticket.client, ticket.args, form);
        match timeout(Duration::from_secs(120), submit).await {
            Ok(Ok(value)) => Response::builder()
                .status(202)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(value.to_string()))
                .unwrap(),
            _ => json_error(
                502,
                "Could not confirm acceptance. Check Paperless before retrying.",
            ),
        }
    }
}
