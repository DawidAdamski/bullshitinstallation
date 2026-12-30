//! Downloading the script — deliberately, visibly, and only once.
//!
//! The one thing a pipe-to-shell cannot do is let you look at what you ran.
//! So we fetch to memory, record everything about the transfer, and hand the
//! bytes to the rest of the pipeline. We also fetch the URL more than once,
//! with different `User-Agent` headers, because a server that returns a
//! different script to `curl` than it does to a browser is the single
//! highest-signal red flag there is.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;

pub const UA_CURL: &str = "curl/8.7.1";
pub const UA_BROWSER: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
                              AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

#[derive(Debug, Clone, Serialize)]
pub struct HttpMeta {
    pub requested_url: String,
    pub final_url: String,
    pub status: u16,
    pub redirects: Vec<String>,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    pub server: Option<String>,
    pub last_modified: Option<String>,
    pub etag: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Fetched {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub meta: HttpMeta,
    /// Result of the differential re-fetch, when it was performed.
    pub consistency: Consistency,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum Consistency {
    /// The check was skipped (`--no-cloaking-check`).
    Skipped,
    /// Every fetch returned byte-identical content.
    Stable,
    /// Repeated fetches with the *same* client differ — the endpoint is
    /// dynamic, so a checksum can never be pinned, but it is not necessarily
    /// targeting us.
    Nondeterministic { second_sha256: String },
    /// Same request, different `User-Agent`, different script. This is
    /// user-agent cloaking: the version a human reviews in a browser is not
    /// the version that gets executed.
    Cloaked {
        curl_sha256: String,
        browser_sha256: String,
        browser_len: usize,
    },
}

pub struct FetchOptions {
    pub timeout: Duration,
    pub max_bytes: u64,
    pub allow_http: bool,
    pub check_cloaking: bool,
    pub extra_headers: Vec<(String, String)>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_bytes: 8 * 1024 * 1024,
            allow_http: false,
            check_cloaking: true,
            extra_headers: Vec::new(),
        }
    }
}

fn build_client(
    opts: &FetchOptions,
    chain: Arc<Mutex<Vec<String>>>,
) -> Result<reqwest::blocking::Client> {
    let allow_http = opts.allow_http;
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("too many redirects (>10)");
        }
        // Never let a redirect silently downgrade us to cleartext.
        if attempt.url().scheme() == "http" && !allow_http {
            return attempt
                .error("redirect downgraded to http://; refusing (use --allow-http to override)");
        }
        chain.lock().unwrap().push(attempt.url().to_string());
        attempt.follow()
    });

    reqwest::blocking::Client::builder()
        .timeout(opts.timeout)
        .connect_timeout(Duration::from_secs(15))
        .redirect(policy)
        .https_only(!allow_http)
        .build()
        .context("failed to build HTTP client")
}

fn read_capped(mut resp: reqwest::blocking::Response, max: u64) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    // +1 so we can tell "exactly at the cap" from "over the cap".
    let read = resp.by_ref().take(max + 1).read_to_end(&mut buf)?;
    if read as u64 > max {
        bail!(
            "script is larger than the {} byte limit; raise it with --max-size if this is expected",
            max
        );
    }
    Ok(buf)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn header_str(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

/// One GET. Returns the body bytes plus transfer metadata.
fn get_once(
    client: &reqwest::blocking::Client,
    url: &Url,
    ua: &str,
    opts: &FetchOptions,
    chain: Arc<Mutex<Vec<String>>>,
) -> Result<(Vec<u8>, HttpMeta)> {
    chain.lock().unwrap().clear();

    let mut req = client
        .get(url.clone())
        .header(reqwest::header::USER_AGENT, ua)
        .header(reqwest::header::ACCEPT, "*/*");
    for (k, v) in &opts.extra_headers {
        req = req.header(k.as_str(), v.as_str());
    }

    let resp = req
        .send()
        .with_context(|| format!("request to {url} failed"))?;

    let status = resp.status();
    let final_url = resp.url().to_string();
    let headers = resp.headers().clone();

    if !status.is_success() {
        bail!("server returned HTTP {} for {}", status.as_u16(), final_url);
    }

    let meta = HttpMeta {
        requested_url: url.to_string(),
        final_url,
        status: status.as_u16(),
        redirects: chain.lock().unwrap().clone(),
        content_type: header_str(&headers, "content-type"),
        content_length: header_str(&headers, "content-length").and_then(|v| v.parse().ok()),
        server: header_str(&headers, "server"),
        last_modified: header_str(&headers, "last-modified"),
        etag: header_str(&headers, "etag"),
    };

    let bytes = read_capped(resp, opts.max_bytes)?;
    Ok((bytes, meta))
}

pub fn fetch(url: &Url, opts: &FetchOptions) -> Result<Fetched> {
    if url.scheme() == "http" && !opts.allow_http {
        bail!(
            "refusing to fetch over plain http:// — the script could be rewritten in transit. \
             Put https:// in front of the address, or pass --allow-http if you truly mean it."
        );
    }
    if url.scheme() != "http" && url.scheme() != "https" {
        bail!("unsupported URL scheme: {}", url.scheme());
    }

    let chain = Arc::new(Mutex::new(Vec::new()));
    let client = build_client(opts, chain.clone())?;

    let (bytes, meta) = get_once(&client, url, UA_CURL, opts, chain.clone())?;
    let sha = sha256_hex(&bytes);

    let consistency = if !opts.check_cloaking {
        Consistency::Skipped
    } else {
        differential_check(&client, url, opts, chain, &bytes, &sha)
    };

    Ok(Fetched {
        bytes,
        sha256: sha,
        meta,
        consistency,
    })
}

/// Re-fetch the same URL twice more: once as `curl` again (to detect merely
/// dynamic content) and once as a browser (to detect targeted cloaking).
/// Network hiccups here are not fatal — we downgrade to `Skipped`.
fn differential_check(
    client: &reqwest::blocking::Client,
    url: &Url,
    opts: &FetchOptions,
    chain: Arc<Mutex<Vec<String>>>,
    first: &[u8],
    first_sha: &str,
) -> Consistency {
    let Ok((again, _)) = get_once(client, url, UA_CURL, opts, chain.clone()) else {
        return Consistency::Skipped;
    };
    let again_sha = sha256_hex(&again);
    if again_sha != first_sha {
        return Consistency::Nondeterministic {
            second_sha256: again_sha,
        };
    }

    let Ok((browser, _)) = get_once(client, url, UA_BROWSER, opts, chain) else {
        return Consistency::Skipped;
    };
    let browser_sha = sha256_hex(&browser);
    if browser_sha != first_sha {
        return Consistency::Cloaked {
            curl_sha256: first_sha.to_string(),
            browser_sha256: browser_sha,
            browser_len: browser.len(),
        };
    }
    let _ = first;
    Consistency::Stable
}

/// Fetch a checksum manifest (`SHA256SUMS`-style) and find the digest that
/// belongs to `want_name`, or the sole digest if the file has just one entry.
pub fn fetch_checksum(url: &Url, want_name: &str, opts: &FetchOptions) -> Result<String> {
    let chain = Arc::new(Mutex::new(Vec::new()));
    let client = build_client(opts, chain.clone())?;
    let (bytes, _) = get_once(&client, url, UA_CURL, opts, chain)?;
    let text = String::from_utf8_lossy(&bytes);
    parse_checksum_manifest(&text, want_name)
}

pub fn parse_checksum_manifest(text: &str, want_name: &str) -> Result<String> {
    let mut only: Option<String> = None;
    let mut count = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(digest) = parts.next() else { continue };
        let digest = digest.trim_start_matches('\\');
        if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        count += 1;
        let name = parts.next().unwrap_or("").trim_start_matches('*');
        if only.is_none() {
            only = Some(digest.to_ascii_lowercase());
        }
        if !want_name.is_empty() && (name == want_name || name.ends_with(&format!("/{want_name}")))
        {
            return Ok(digest.to_ascii_lowercase());
        }
    }
    match (count, only) {
        (1, Some(d)) => Ok(d),
        (0, _) => bail!("no SHA-256 digest found in the checksum file"),
        (_, _) => bail!(
            "checksum file has multiple entries but none named `{want_name}`; \
             pass the digest directly with --sha256"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha_of_empty() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn manifest_single_entry() {
        let m = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  install.sh\n";
        assert!(parse_checksum_manifest(m, "install.sh").is_ok());
        assert!(parse_checksum_manifest(m, "").is_ok());
    }

    #[test]
    fn manifest_picks_named_entry() {
        let m = "1111111111111111111111111111111111111111111111111111111111111111  other.sh\n\
                 2222222222222222222222222222222222222222222222222222222222222222  install.sh\n";
        assert_eq!(
            parse_checksum_manifest(m, "install.sh").unwrap(),
            "2222222222222222222222222222222222222222222222222222222222222222"
        );
        assert!(parse_checksum_manifest(m, "missing.sh").is_err());
    }
}
