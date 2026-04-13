use crate::scanner::{DirConfig, DirResult, Finding, Severity, SubConfig, SubdomainResult};
use colored::Colorize;
use std::time::Duration;

const BANNER: &str = r#"
    ██████╗ ██╗   ██╗███████╗████████╗██████╗ ██╗   ██╗███████╗████████╗
    ██╔══██╗██║   ██║██╔════╝╚══██╔══╝██╔══██╗██║   ██║██╔════╝╚══██╔══╝
    ██████╔╝██║   ██║███████╗   ██║   ██████╔╝██║   ██║███████╗   ██║
    ██╔══██╗██║   ██║╚════██║   ██║   ██╔══██╗██║   ██║╚════██║   ██║
    ██║  ██║╚██████╔╝███████║   ██║   ██████╔╝╚██████╔╝███████║   ██║
    ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝   ╚═════╝  ╚═════╝ ╚══════╝   ╚═╝"#;

const SEP: &str = "  ─────────────────────────────────────────────────────────";

pub fn banner() {
    println!("{}", BANNER.cyan());
    println!(
        "  {}  |  {}",
        format!("v{}", env!("CARGO_PKG_VERSION")).dimmed(),
        "⚡ sehr quick".bold()
    );
    println!();
}

pub fn sub_config(config: &SubConfig, wordcount: usize) {
    println!("  {}", ">> SCAN CONFIG".cyan().bold());
    println!("{}", SEP);
    println!("  | {:<14}: {}", "Mode", "subdomain");
    println!("  | {:<14}: {}", "Target", config.target.bold());
    println!("  | {:<14}: {} entries", "Wordlist", wordcount);
    println!("  | {:<14}: {}", "Concurrency", config.concurrency);
    println!("  | {:<14}: {}ms", "Timeout", config.timeout);
    println!(
        "  | {:<14}: {}",
        "Fingerprint",
        if config.fingerprint { "on" } else { "off" }
    );
    println!(
        "  | {:<14}: {}",
        "Security",
        if config.security { "on" } else { "off" }
    );
    println!();
    println!("  {}", ">> ENUMERATING".cyan().bold());
    println!("{}", SEP);
}

pub fn dir_config(config: &DirConfig, wordcount: usize) {
    println!("  {}", ">> SCAN CONFIG".cyan().bold());
    println!("{}", SEP);
    println!("  | {:<14}: {}", "Mode", "directory");
    println!("  | {:<14}: {}", "Target", config.target.bold());
    println!("  | {:<14}: {} entries", "Wordlist", wordcount);
    println!("  | {:<14}: {}", "Concurrency", config.concurrency);
    println!("  | {:<14}: {}ms", "Timeout", config.timeout);
    println!(
        "  | {:<14}: {:?}",
        "Status codes", config.status_codes
    );
    println!(
        "  | {:<14}: {}",
        "Follow redir",
        if config.follow_redirects { "on" } else { "off" }
    );
    println!();
    println!("  {}", ">> ENUMERATING".cyan().bold());
    println!("{}", SEP);
}

pub fn sub_results(results: &[SubdomainResult], target: &str, elapsed: Duration) {
    println!();
    let live = results.iter().filter(|r| r.status.is_some()).count();
    let svc_count = results.iter().filter(|r| r.service.is_some()).count();
    let total_findings: usize = results.iter().map(|r| r.findings.len()).sum();

    println!(
        "  +- {}: {}  ({} live, {} services identified)",
        "Target".bold(),
        target.bold(),
        live.to_string().green(),
        svc_count.to_string().cyan()
    );
    println!(
        "  | Scanned in {}ms",
        elapsed.as_millis()
    );
    println!("  |");

    if results.is_empty() {
        println!("  |  no subdomains found");
    } else {
        println!(
            "  |  {:<24} {:<16} {:<16} {:<10} {}",
            "SUBDOMAIN", "IP", "SERVICE", "VERSION", "STATUS"
        );
        println!(
            "  |  {:<24} {:<16} {:<16} {:<10} {}",
            "────────────────────────",
            "────────────────",
            "────────────────",
            "──────────",
            "──────"
        );
        for r in results {
            let ip = r.ips.first().map(|s| s.as_str()).unwrap_or("-");
            let svc_name = r
                .service
                .as_ref()
                .map(|s| s.name.as_str())
                .unwrap_or("-");
            let version = r
                .service
                .as_ref()
                .and_then(|s| s.version.as_deref())
                .unwrap_or("-");
            let status = r
                .status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".to_string());
            let status_colored = match r.status {
                Some(200..=299) => status.green(),
                Some(300..=399) => status.yellow(),
                Some(401 | 403) => status.red(),
                _ => status.dimmed(),
            };
            let findings_marker = if r.findings.iter().any(|f| f.severity == Severity::High) {
                " [!]".red().bold().to_string()
            } else if !r.findings.is_empty() {
                " [~]".yellow().to_string()
            } else {
                String::new()
            };

            println!(
                "  |  {:<24} {:<16} {:<16} {:<10} {}{}",
                r.subdomain.green(),
                ip,
                svc_name.cyan(),
                version,
                status_colored,
                findings_marker
            );
        }
    }
    println!("  +-");

    // findings section
    let all_findings: Vec<&Finding> = results.iter().flat_map(|r| &r.findings).collect();
    let high = all_findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let med = all_findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let low = all_findings
        .iter()
        .filter(|f| f.severity == Severity::Low)
        .count();
    let info = all_findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .count();

    if !all_findings.is_empty() {
        println!();
        println!("  {}", ">> SECURITY FINDINGS".cyan().bold());
        println!("{}", SEP);
        for f in &all_findings {
            let tag = match f.severity {
                Severity::High => "[HIGH]".red().bold().to_string(),
                Severity::Medium => "[MED] ".yellow().bold().to_string(),
                Severity::Low => "[LOW] ".dimmed().to_string(),
                Severity::Info => "[INFO]".blue().to_string(),
            };
            println!("  |  {} {} - {}", tag, f.target, f.description);
        }
    }

    // summary
    println!();
    println!("  {}", "* SCAN SUMMARY".bold());
    println!("{}", SEP);
    println!("  | {:<18}: {}", "Subdomains found", results.len());
    println!("  | {:<18}: {}", "Services ID'd", svc_count);
    println!(
        "  | {:<18}: {} ({} high, {} med, {} low, {} info)",
        "Findings",
        total_findings,
        high.to_string().red(),
        med.to_string().yellow(),
        low,
        info
    );
    println!("  | {:<18}: {:.2}s", "Total time", elapsed.as_secs_f64());
    let throughput = if elapsed.as_secs_f64() > 0.0 {
        (results.len() as f64 / elapsed.as_secs_f64()) as u64
    } else {
        0
    };
    println!("  | {:<18}: {} hosts/sec", "Throughput", throughput);
    println!("{}", SEP);
}

pub fn dir_results(results: &[DirResult], target: &str, elapsed: Duration) {
    println!();
    println!(
        "  +- {}: {}  ({} found)",
        "Target".bold(),
        target.bold(),
        results.len().to_string().green()
    );
    println!(
        "  | Scanned in {}ms",
        elapsed.as_millis()
    );
    println!("  |");

    if results.is_empty() {
        println!("  |  no paths found");
    } else {
        println!(
            "  |  {:<6} {:<8} {:<40} {}",
            "STATUS", "SIZE", "PATH", "REDIRECT"
        );
        println!(
            "  |  {:<6} {:<8} {:<40} {}",
            "──────", "────────", "────────────────────────────────────────", "────────────────"
        );
        for r in results {
            let status = r.status.to_string();
            let status_colored = match r.status {
                200..=299 => status.green(),
                301 | 302 | 307 => status.yellow(),
                401 | 403 => status.red(),
                _ => status.dimmed(),
            };
            let size_str = format_size(r.size);
            let redir = r.redirect.as_deref().unwrap_or("");
            println!(
                "  |  {:<6} {:<8} {:<40} {}",
                status_colored,
                size_str,
                r.path.cyan(),
                redir.dimmed()
            );
        }
    }
    println!("  +-");

    println!();
    println!("  {}", "* SCAN SUMMARY".bold());
    println!("{}", SEP);
    println!("  | {:<18}: {}", "Paths found", results.len());
    println!("  | {:<18}: {:.2}s", "Total time", elapsed.as_secs_f64());
    let throughput = if elapsed.as_secs_f64() > 0.0 {
        (results.len() as f64 / elapsed.as_secs_f64()) as u64
    } else {
        0
    };
    println!("  | {:<18}: {} req/sec", "Throughput", throughput);
    println!("{}", SEP);
}

pub fn json_written(path: &str) {
    println!();
    println!("  {} results written to {}", ">>".cyan(), path.bold());
}

pub fn footer() {
    println!();
    println!("  {} {}", ">>".cyan(), "scan complete".bold());
    println!();
}

fn format_size(bytes: u64) -> String {
    if bytes == 0 {
        return "-".to_string();
    }
    if bytes < 1024 {
        return format!("{}B", bytes);
    }
    if bytes < 1024 * 1024 {
        return format!("{:.1}KB", bytes as f64 / 1024.0);
    }
    format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
}
