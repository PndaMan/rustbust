use crate::scanner::{Finding, ServiceInfo, Severity};
use reqwest::header::HeaderMap;

fn finding(severity: Severity, target: &str, desc: &str) -> Finding {
    Finding {
        severity,
        target: target.to_string(),
        description: desc.to_string(),
    }
}

fn hdr_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(|s| s.to_string())
}

pub fn check(
    headers: &HeaderMap,
    body: &str,
    target: &str,
    service: &Option<ServiceInfo>,
) -> Vec<Finding> {
    let mut out = Vec::new();

    // missing security headers
    if headers.get("strict-transport-security").is_none() {
        out.push(finding(Severity::Info, target, "Missing HSTS header"));
    }
    if headers.get("x-frame-options").is_none()
        && headers.get("content-security-policy").is_none()
    {
        out.push(finding(
            Severity::Low,
            target,
            "Missing X-Frame-Options / CSP (clickjacking risk)",
        ));
    }
    if headers.get("x-content-type-options").is_none() {
        out.push(finding(
            Severity::Info,
            target,
            "Missing X-Content-Type-Options header",
        ));
    }

    // version disclosure
    if let Some(server) = hdr_str(headers, "server") {
        if server.contains('/') {
            out.push(finding(
                Severity::Low,
                target,
                &format!("Server version disclosed: {}", server),
            ));
        }
    }
    if let Some(xpb) = hdr_str(headers, "x-powered-by") {
        out.push(finding(
            Severity::Low,
            target,
            &format!("X-Powered-By disclosed: {}", xpb),
        ));
    }

    // CORS wildcard
    if let Some(cors) = hdr_str(headers, "access-control-allow-origin") {
        if cors == "*" {
            out.push(finding(
                Severity::Medium,
                target,
                "CORS allows all origins (Access-Control-Allow-Origin: *)",
            ));
        }
    }

    // directory listing
    let body_lower = body.to_ascii_lowercase();
    if body_lower.contains("index of /") || body_lower.contains("directory listing") {
        out.push(finding(
            Severity::Medium,
            target,
            "Directory listing enabled",
        ));
    }

    // exposed sensitive files
    if body_lower.contains("db_password") || body_lower.contains("database_url") {
        out.push(finding(
            Severity::High,
            target,
            "Possible .env / config leak (DB credentials in response)",
        ));
    }

    // service-specific checks
    if let Some(svc) = service {
        match svc.name.as_str() {
            "Grafana" => {
                if !body_lower.contains("login") {
                    out.push(finding(
                        Severity::High,
                        target,
                        "Grafana accessible without authentication",
                    ));
                }
            }
            "Portainer" => {
                if body_lower.contains("\"adminonly\":false")
                    || body_lower.contains("initialization")
                {
                    out.push(finding(
                        Severity::High,
                        target,
                        "Portainer setup wizard exposed (no admin configured)",
                    ));
                }
            }
            "Jenkins" => {
                if !body_lower.contains("login") && !body_lower.contains("sign in") {
                    out.push(finding(
                        Severity::High,
                        target,
                        "Jenkins dashboard accessible without auth",
                    ));
                }
            }
            "Prometheus" => {
                out.push(finding(
                    Severity::Medium,
                    target,
                    "Prometheus UI exposed (metrics data leakage)",
                ));
            }
            "Kibana" => {
                if !body_lower.contains("login") {
                    out.push(finding(
                        Severity::High,
                        target,
                        "Kibana accessible without authentication",
                    ));
                }
            }
            "phpMyAdmin" | "Adminer" => {
                out.push(finding(
                    Severity::High,
                    target,
                    &format!("{} exposed (database admin panel)", svc.name),
                ));
            }
            "Kubernetes Dashboard" => {
                out.push(finding(
                    Severity::High,
                    target,
                    "Kubernetes Dashboard exposed",
                ));
            }
            "ArgoCD" => {
                if !body_lower.contains("login") {
                    out.push(finding(
                        Severity::High,
                        target,
                        "ArgoCD accessible without authentication",
                    ));
                }
            }
            "Dozzle" => {
                if !body_lower.contains("login") {
                    out.push(finding(
                        Severity::Medium,
                        target,
                        "Dozzle log viewer accessible without auth",
                    ));
                }
            }
            "Proxmox VE" => {
                out.push(finding(
                    Severity::Medium,
                    target,
                    "Proxmox management interface exposed",
                ));
            }
            "MinIO" => {
                if !body_lower.contains("login") {
                    out.push(finding(
                        Severity::High,
                        target,
                        "MinIO console accessible without auth",
                    ));
                }
            }
            "Uptime Kuma" => {
                if body_lower.contains("setup") {
                    out.push(finding(
                        Severity::Medium,
                        target,
                        "Uptime Kuma setup page exposed",
                    ));
                }
            }
            "Zabbix" | "Nagios" => {
                if !body_lower.contains("login") {
                    out.push(finding(
                        Severity::High,
                        target,
                        &format!("{} monitoring accessible without auth", svc.name),
                    ));
                }
            }
            "Home Assistant" => {
                if body_lower.contains("onboarding") {
                    out.push(finding(
                        Severity::High,
                        target,
                        "Home Assistant onboarding exposed (unconfigured instance)",
                    ));
                }
            }
            _ => {}
        }
    }

    out
}
