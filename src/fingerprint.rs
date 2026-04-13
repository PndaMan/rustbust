use crate::scanner::ServiceInfo;
use reqwest::header::HeaderMap;

fn hdr(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(|s| s.to_string())
}

fn body_has(body: &str, needle: &str) -> bool {
    body.to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

fn svc(name: &str, version: Option<String>) -> Option<ServiceInfo> {
    Some(ServiceInfo {
        name: name.to_string(),
        version,
    })
}

fn extract_version_near(body: &str, keyword: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let kw = keyword.to_ascii_lowercase();
    let idx = lower.find(&kw)?;
    let region = &body[idx..std::cmp::min(idx + 200, body.len())];
    for pat in &["version\":\"", "version\": \"", "Version ", "v"] {
        if let Some(start) = region.find(pat) {
            let after = &region[start + pat.len()..];
            let ver: String = after
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if ver.len() >= 3 && ver.contains('.') {
                return Some(ver);
            }
        }
    }
    None
}

pub fn identify(headers: &HeaderMap, body: &str) -> Option<ServiceInfo> {
    // --- Header-based detection (highest confidence) ---

    if let Some(v) = hdr(headers, "x-grafana-version") {
        return svc("Grafana", Some(v));
    }
    if let Some(v) = hdr(headers, "x-jenkins") {
        return svc("Jenkins", Some(v));
    }
    if let Some(v) = hdr(headers, "x-gitea-version") {
        return svc("Gitea", Some(v));
    }
    if let Some(v) = hdr(headers, "x-vaultwarden-version") {
        return svc("Vaultwarden", Some(v));
    }
    if hdr(headers, "x-gitlab-meta").is_some() {
        return svc("GitLab", extract_version_near(body, "gitlab"));
    }
    if let Some(v) = hdr(headers, "x-plex-version") {
        return svc("Plex", Some(v));
    }
    if let Some(s) = hdr(headers, "server") {
        let sl = s.to_ascii_lowercase();
        if sl.contains("minio") {
            return svc("MinIO", None);
        }
        if sl.contains("proxmox") {
            return svc("Proxmox VE", None);
        }
        if sl.contains("traefik") {
            return svc("Traefik", None);
        }
        if sl.contains("caddy") {
            return svc("Caddy", None);
        }
    }
    if hdr(headers, "x-pihole").is_some() {
        return svc("Pi-hole", None);
    }

    // --- Body-based detection ---

    if body_has(body, "vaultwarden") || body_has(body, "bitwarden_rs") {
        return svc("Vaultwarden", extract_version_near(body, "vaultwarden"));
    }
    if body_has(body, "\"portainer\"") || body_has(body, "portainer.io") {
        return svc("Portainer", extract_version_near(body, "portainer"));
    }
    if body_has(body, "grafana") && body_has(body, "grafana-app") {
        return svc("Grafana", extract_version_near(body, "grafana"));
    }
    if body_has(body, "forgejo") {
        return svc("Forgejo", extract_version_near(body, "forgejo"));
    }
    if body_has(body, "gitea") {
        return svc("Gitea", extract_version_near(body, "gitea"));
    }
    if body_has(body, "gitlab") && body_has(body, "gl-") {
        return svc("GitLab", extract_version_near(body, "gitlab"));
    }
    if body_has(body, "nextcloud") {
        return svc("Nextcloud", extract_version_near(body, "nextcloud"));
    }
    if body_has(body, "home assistant") || body_has(body, "home-assistant") {
        return svc("Home Assistant", extract_version_near(body, "home assistant"));
    }
    if body_has(body, "jenkins") {
        return svc("Jenkins", extract_version_near(body, "jenkins"));
    }
    if body_has(body, "dozzle") {
        return svc("Dozzle", extract_version_near(body, "dozzle"));
    }
    if body_has(body, "jellyfin") {
        return svc("Jellyfin", extract_version_near(body, "jellyfin"));
    }
    if body_has(body, "sonarr") {
        return svc("Sonarr", extract_version_near(body, "sonarr"));
    }
    if body_has(body, "radarr") {
        return svc("Radarr", extract_version_near(body, "radarr"));
    }
    if body_has(body, "prowlarr") {
        return svc("Prowlarr", extract_version_near(body, "prowlarr"));
    }
    if body_has(body, "uptime kuma") || body_has(body, "uptimekuma") {
        return svc("Uptime Kuma", extract_version_near(body, "uptime"));
    }
    if body_has(body, "keycloak") {
        return svc("Keycloak", extract_version_near(body, "keycloak"));
    }
    if body_has(body, "authentik") {
        return svc("Authentik", extract_version_near(body, "authentik"));
    }
    if body_has(body, "pi-hole") || body_has(body, "pihole") {
        return svc("Pi-hole", extract_version_near(body, "pi-hole"));
    }
    if body_has(body, "adguard") {
        return svc("AdGuard Home", extract_version_near(body, "adguard"));
    }
    if body_has(body, "proxmox") {
        return svc("Proxmox VE", extract_version_near(body, "proxmox"));
    }
    if body_has(body, "phpmyadmin") {
        return svc("phpMyAdmin", extract_version_near(body, "phpmyadmin"));
    }
    if body_has(body, "adminer") && !body_has(body, "administrator") {
        return svc("Adminer", extract_version_near(body, "adminer"));
    }
    if body_has(body, "argocd") || body_has(body, "argo-cd") {
        return svc("ArgoCD", extract_version_near(body, "argo"));
    }
    if body_has(body, "rancher") {
        return svc("Rancher", extract_version_near(body, "rancher"));
    }
    if body_has(body, "kubernetes dashboard") {
        return svc("Kubernetes Dashboard", None);
    }
    if body_has(body, "prometheus") && body_has(body, "graph") {
        return svc("Prometheus", extract_version_near(body, "prometheus"));
    }
    if body_has(body, "alertmanager") {
        return svc("Alertmanager", extract_version_near(body, "alertmanager"));
    }
    if body_has(body, "minio") {
        return svc("MinIO", extract_version_near(body, "minio"));
    }
    if body_has(body, "wp-content") || body_has(body, "wp-includes") {
        return svc("WordPress", extract_version_near(body, "wordpress"));
    }
    if body_has(body, "joomla") {
        return svc("Joomla", extract_version_near(body, "joomla"));
    }
    if body_has(body, "drupal") {
        return svc("Drupal", extract_version_near(body, "drupal"));
    }
    if body_has(body, "confluence") {
        return svc("Confluence", extract_version_near(body, "confluence"));
    }
    if body_has(body, "jira") {
        return svc("Jira", extract_version_near(body, "jira"));
    }
    if body_has(body, "sentry") && body_has(body, "sentry-") {
        return svc("Sentry", extract_version_near(body, "sentry"));
    }
    if body_has(body, "kibana") {
        return svc("Kibana", extract_version_near(body, "kibana"));
    }
    if body_has(body, "zabbix") {
        return svc("Zabbix", extract_version_near(body, "zabbix"));
    }
    if body_has(body, "nagios") {
        return svc("Nagios", extract_version_near(body, "nagios"));
    }
    if body_has(body, "roundcube") {
        return svc("Roundcube", extract_version_near(body, "roundcube"));
    }

    // --- Server header fallback ---
    if let Some(s) = hdr(headers, "server") {
        let sl = s.to_ascii_lowercase();
        if sl.contains("nginx") {
            let ver = s.split('/').nth(1).map(|v| v.to_string());
            return svc("nginx", ver);
        }
        if sl.contains("apache") {
            let ver = s.split('/').nth(1).map(|v| v.split(' ').next().unwrap_or(v).to_string());
            return svc("Apache", ver);
        }
        if sl.contains("lighttpd") {
            return svc("lighttpd", s.split('/').nth(1).map(|v| v.to_string()));
        }
        return svc(&s, None);
    }

    None
}
