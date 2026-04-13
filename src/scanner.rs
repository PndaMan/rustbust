use crate::fingerprint;
use crate::security;
use indicatif::{ProgressBar, ProgressStyle};
use reqwest::Client;
use serde::Serialize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

pub struct SubConfig {
    pub target: String,
    pub concurrency: usize,
    pub timeout: u64,
    pub fingerprint: bool,
    pub security: bool,
}

pub struct DirConfig {
    pub target: String,
    pub concurrency: usize,
    pub timeout: u64,
    pub status_codes: Vec<u16>,
    pub follow_redirects: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubdomainResult {
    pub subdomain: String,
    pub ips: Vec<String>,
    pub status: Option<u16>,
    pub url: Option<String>,
    pub service: Option<ServiceInfo>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirResult {
    pub path: String,
    pub url: String,
    pub status: u16,
    pub size: u64,
    pub redirect: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceInfo {
    pub name: String,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub target: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

async fn resolve_host(host: &str) -> Option<Vec<String>> {
    match tokio::net::lookup_host(format!("{}:80", host)).await {
        Ok(addrs) => {
            let ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
            if ips.is_empty() { None } else { Some(ips) }
        }
        Err(_) => None,
    }
}

async fn detect_wildcard(target: &str) -> Option<Vec<String>> {
    let random = format!("xyznoexist9182.{}", target);
    resolve_host(&random).await
}

fn progress_bar(total: u64, prefix: &str) -> ProgressBar {
    let pb = ProgressBar::new(total);
    pb.set_prefix(prefix.to_string());
    pb.set_style(
        ProgressStyle::default_bar()
            .template("  | {bar:30.cyan/blue} {percent:>3}% | {pos}/{len} [{msg}] {prefix}")
            .unwrap()
            .progress_chars("██░"),
    );
    pb.set_message("0 found");
    pb
}

fn http_client(timeout: u64, follow_redirects: bool) -> Client {
    let policy = if follow_redirects {
        reqwest::redirect::Policy::limited(5)
    } else {
        reqwest::redirect::Policy::limited(3)
    };
    Client::builder()
        .timeout(Duration::from_millis(timeout))
        .danger_accept_invalid_certs(true)
        .redirect(policy)
        .pool_max_idle_per_host(20)
        .user_agent("Mozilla/5.0 (compatible; rustbust/0.1)")
        .build()
        .unwrap()
}

pub async fn scan_subdomains(config: &SubConfig, words: Vec<String>) -> Vec<SubdomainResult> {
    let wildcard = detect_wildcard(&config.target).await;
    if wildcard.is_some() {
        eprintln!("  | \x1b[33m[!] wildcard DNS detected, filtering false positives\x1b[0m");
    }

    let total = words.len() as u64;
    let pb = progress_bar(total, &config.target);
    let found = Arc::new(AtomicUsize::new(0));
    let sem = Arc::new(Semaphore::new(config.concurrency));
    let wc = Arc::new(wildcard);

    let tasks: Vec<_> = words
        .into_iter()
        .map(|word| {
            let target = config.target.clone();
            let sem = sem.clone();
            let wc = wc.clone();
            let pb = pb.clone();
            let found = found.clone();
            tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();
                let subdomain = format!("{}.{}", word, target);
                let ips = match resolve_host(&subdomain).await {
                    Some(ips) => ips,
                    None => {
                        pb.inc(1);
                        return None;
                    }
                };
                if let Some(ref wc_ips) = *wc {
                    if ips.iter().all(|ip| wc_ips.contains(ip)) {
                        pb.inc(1);
                        return None;
                    }
                }
                let count = found.fetch_add(1, Ordering::Relaxed) + 1;
                pb.set_message(format!("{} found", count));
                pb.inc(1);
                Some((subdomain, ips))
            })
        })
        .collect();

    let resolved: Vec<(String, Vec<String>)> = futures::future::join_all(tasks)
        .await
        .into_iter()
        .filter_map(|r| r.ok().flatten())
        .collect();

    pb.finish_and_clear();

    if resolved.is_empty() {
        return Vec::new();
    }

    let pb2 = progress_bar(resolved.len() as u64, "probing");
    pb2.set_message("probing");
    let client = http_client(config.timeout, true);
    let sem2 = Arc::new(Semaphore::new(config.concurrency));
    let do_fp = config.fingerprint;
    let do_sec = config.security;

    let probe_tasks: Vec<_> = resolved
        .into_iter()
        .map(|(subdomain, ips)| {
            let client = client.clone();
            let sem = sem2.clone();
            let pb = pb2.clone();
            tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();
                let mut result = SubdomainResult {
                    subdomain: subdomain.clone(),
                    ips,
                    status: None,
                    url: None,
                    service: None,
                    findings: Vec::new(),
                };

                for scheme in &["https", "http"] {
                    let url = format!("{}://{}", scheme, subdomain);
                    if let Ok(resp) = client.get(&url).send().await {
                        result.status = Some(resp.status().as_u16());
                        result.url = Some(url);
                        let headers = resp.headers().clone();
                        let body = resp.text().await.unwrap_or_default();
                        if do_fp {
                            result.service = fingerprint::identify(&headers, &body);
                        }
                        if do_sec {
                            result.findings =
                                security::check(&headers, &body, &subdomain, &result.service);
                        }
                        break;
                    }
                }

                pb.inc(1);
                result
            })
        })
        .collect();

    let results = futures::future::join_all(probe_tasks)
        .await
        .into_iter()
        .filter_map(|r| r.ok())
        .collect();

    pb2.finish_and_clear();
    results
}

pub async fn scan_directories(config: &DirConfig, words: Vec<String>) -> Vec<DirResult> {
    let client = http_client(config.timeout, config.follow_redirects);
    let target = config.target.trim_end_matches('/');
    let total = words.len() as u64;
    let pb = progress_bar(total, target);
    let found = Arc::new(AtomicUsize::new(0));
    let sem = Arc::new(Semaphore::new(config.concurrency));
    let codes = Arc::new(config.status_codes.clone());

    let tasks: Vec<_> = words
        .into_iter()
        .map(|word| {
            let client = client.clone();
            let sem = sem.clone();
            let pb = pb.clone();
            let found = found.clone();
            let target = target.to_string();
            let codes = codes.clone();
            tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();
                let path = if word.starts_with('/') {
                    word.clone()
                } else {
                    format!("/{}", word)
                };
                let url = format!("{}{}", target, path);

                let result = match client.get(&url).send().await {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        if !codes.contains(&status) {
                            return None;
                        }
                        let redirect = resp
                            .headers()
                            .get("location")
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string());
                        let size = resp.content_length().unwrap_or(0);
                        let count = found.fetch_add(1, Ordering::Relaxed) + 1;
                        pb.set_message(format!("{} found", count));
                        Some(DirResult {
                            path,
                            url,
                            status,
                            size,
                            redirect,
                        })
                    }
                    Err(_) => None,
                };

                pb.inc(1);
                result
            })
        })
        .collect();

    let results = futures::future::join_all(tasks)
        .await
        .into_iter()
        .filter_map(|r| r.ok().flatten())
        .collect();

    pb.finish_and_clear();
    results
}
