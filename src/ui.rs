// SPDX-License-Identifier: LGPL-2.1-or-later
//! Small dependency-free terminal helpers for a friendly CLI.

use std::io::{IsTerminal, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const BLUE: &str = "\x1b[34m";
const CYAN: &str = "\x1b[36m";

pub fn colors() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if matches!(std::env::var("TERM").as_deref(), Ok("dumb")) {
        return false;
    }
    std::io::stdout().is_terminal()
}

fn paint(code: &str, text: &str) -> String {
    if colors() {
        format!("{code}{text}{RESET}")
    } else {
        text.to_string()
    }
}

pub fn bold(text: &str) -> String {
    paint(BOLD, text)
}
pub fn dim(text: &str) -> String {
    paint(DIM, text)
}
pub fn green(text: &str) -> String {
    paint(GREEN, text)
}
pub fn yellow(text: &str) -> String {
    paint(YELLOW, text)
}
pub fn red(text: &str) -> String {
    paint(RED, text)
}
pub fn blue(text: &str) -> String {
    paint(BLUE, text)
}
pub fn cyan(text: &str) -> String {
    paint(CYAN, text)
}

pub fn heading(text: &str) {
    println!("\n{}", bold(&format!("==> {text}")));
}

pub fn success(text: &str) {
    println!("  {} {text}", green("✓"));
}

/// A success line as a string, for printing with other formatting.
pub fn success_text(text: &str) -> String {
    format!("{} {text}", green("✓"))
}

pub fn warn(text: &str) {
    eprintln!("  {} {text}", yellow("!"));
}

pub fn error(text: &str) {
    eprintln!("  {} {text}", red("✗"));
}

pub fn info(text: &str) {
    println!("  {} {text}", blue("•"));
}

pub fn item(text: &str) {
    println!("    {text}");
}

pub fn kv(key: &str, value: &str) {
    println!("  {:<22} {}", dim(key), value);
}

pub fn check(ok: bool, label: &str, detail: &str) {
    if ok {
        println!("  {} {:<34} {}", green("✓"), label, dim(detail));
    } else {
        println!("  {} {:<34} {}", red("✗"), label, detail);
    }
}

/// A tiny terminal spinner used while waiting for the sensor.
pub struct Spinner {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Spinner {
    pub fn start(message: &str) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let handle = if std::io::stderr().is_terminal() && colors() {
            let stop2 = Arc::clone(&stop);
            let message = message.to_string();
            Some(std::thread::spawn(move || {
                let frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
                let mut i = 0usize;
                while !stop2.load(Ordering::Relaxed) {
                    eprint!(
                        "\r{} {}",
                        cyan(&frames[i % frames.len()].to_string()),
                        message
                    );
                    let _ = std::io::stderr().flush();
                    i += 1;
                    std::thread::sleep(Duration::from_millis(90));
                }
                eprint!("\r{}\r", " ".repeat(message.chars().count() + 2));
                let _ = std::io::stderr().flush();
            }))
        } else {
            None
        };
        Self { stop, handle }
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

pub fn confirm(question: &str, default_yes: bool) -> bool {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    eprint!("{} {} ", question, dim(hint));
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return default_yes;
    }
    match line.trim().to_ascii_lowercase().as_str() {
        "" => default_yes,
        "y" | "yes" => true,
        _ => false,
    }
}
