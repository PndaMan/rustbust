mod display;
mod fingerprint;
mod scanner;
mod security;
mod wordlist;

use clap::{Parser, Subcommand};
use std::time::Instant;

#[derive(Parser)]
#[command(name = "rustbust", version, about = "⚡ sehr quick")]
struct Cli {
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Subcommand)]
enum Mode {
    /// Enumerate subdomains for a target domain
    Sub {
        /// Target domain (e.g. example.com)
        target: String,
        /// Path to custom wordlist file
        #[arg(short, long)]
        wordlist: Option<String>,
        /// Concurrent tasks
        #[arg(short, long, default_value_t = 200)]
        concurrency: usize,
        /// Request timeout in ms
        #[arg(short, long, default_value_t = 3000)]
        timeout: u64,
        /// Disable service fingerprinting
        #[arg(long)]
        no_fingerprint: bool,
        /// Disable security checks
        #[arg(long)]
        no_security: bool,
        /// Output results to JSON file
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Bruteforce directories on a target URL
    Dir {
        /// Target URL (e.g. https://example.com)
        target: String,
        /// Path to custom wordlist file
        #[arg(short, long)]
        wordlist: Option<String>,
        /// Concurrent tasks
        #[arg(short, long, default_value_t = 200)]
        concurrency: usize,
        /// Request timeout in ms
        #[arg(short, long, default_value_t = 3000)]
        timeout: u64,
        /// Status codes to include (comma-separated)
        #[arg(long, default_value = "200,204,301,302,307,401,403")]
        status_codes: String,
        /// Follow redirects
        #[arg(long)]
        follow_redirects: bool,
        /// Output results to JSON file
        #[arg(short, long)]
        output: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    display::banner();

    let start = Instant::now();

    match cli.mode {
        Mode::Sub {
            target,
            wordlist,
            concurrency,
            timeout,
            no_fingerprint,
            no_security,
            output,
        } => {
            let config = scanner::SubConfig {
                target: target.clone(),
                concurrency,
                timeout,
                fingerprint: !no_fingerprint,
                security: !no_security,
            };

            let words = wordlist::load_subdomain_wordlist(&wordlist);
            display::sub_config(&config, words.len());

            let results = scanner::scan_subdomains(&config, words).await;
            let elapsed = start.elapsed();
            display::sub_results(&results, &target, elapsed);

            if let Some(path) = output {
                if let Ok(json) = serde_json::to_string_pretty(&results) {
                    let _ = std::fs::write(&path, json);
                    display::json_written(&path);
                }
            }
        }
        Mode::Dir {
            target,
            wordlist,
            concurrency,
            timeout,
            status_codes,
            follow_redirects,
            output,
        } => {
            let codes: Vec<u16> = status_codes
                .split(',')
                .filter_map(|s| s.trim().parse().ok())
                .collect();

            let config = scanner::DirConfig {
                target: target.clone(),
                concurrency,
                timeout,
                status_codes: codes,
                follow_redirects,
            };

            let words = wordlist::load_directory_wordlist(&wordlist);
            display::dir_config(&config, words.len());

            let results = scanner::scan_directories(&config, words).await;
            let elapsed = start.elapsed();
            display::dir_results(&results, &target, elapsed);

            if let Some(path) = output {
                if let Ok(json) = serde_json::to_string_pretty(&results) {
                    let _ = std::fs::write(&path, json);
                    display::json_written(&path);
                }
            }
        }
    }

    display::footer();
}
