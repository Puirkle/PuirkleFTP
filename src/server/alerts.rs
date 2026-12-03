//! Notifications to Discord, Telegram or any JSON webhook when something
//! happens on the server (an address is banned, a user logs in, …).
//! Messages are sent from one background thread, at most 20 a minute.

use super::config::{Alerts, ServerConfig};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Ban,
    Login,
    Upload,
    Refused,
    Problem,
}

fn wanted(a: &Alerts, kind: Kind) -> bool {
    match kind {
        Kind::Ban => a.on_ban,
        Kind::Login => a.on_login,
        Kind::Upload => a.on_upload,
        Kind::Refused => a.on_refused,
        Kind::Problem => a.on_problem,
    }
}

fn prefix() -> String {
    let host = std::env::var("COMPUTERNAME").unwrap_or_default();
    if host.is_empty() { "PuirkleFTP Server".into() } else { format!("PuirkleFTP Server ({host})") }
}

static QUEUE: OnceLock<Mutex<Sender<(Alerts, String)>>> = OnceLock::new();

/// Send a notification in the background if the settings ask for this kind.
pub fn notify(cfg: &ServerConfig, kind: Kind, text: impl Into<String>) {
    let a = &cfg.alerts;
    if !a.any_target() || !wanted(a, kind) {
        return;
    }
    let tx = QUEUE.get_or_init(|| {
        let (tx, rx) = channel::<(Alerts, String)>();
        std::thread::Builder::new()
            .name("alerts".into())
            .spawn(move || {
                let mut window = Instant::now();
                let mut sent = 0u32;
                let mut skipped = 0u32;
                for (a, text) in rx {
                    if window.elapsed() > Duration::from_secs(60) {
                        if skipped > 0 {
                            let _ = send_now(&a, &format!("{skipped} more notifications were skipped (too many in one minute)."));
                        }
                        window = Instant::now();
                        sent = 0;
                        skipped = 0;
                    }
                    if sent >= 20 {
                        skipped += 1;
                        continue;
                    }
                    sent += 1;
                    let _ = send_now(&a, &text);
                }
            })
            .expect("alerts thread");
        Mutex::new(tx)
    });
    if let Ok(tx) = tx.lock() {
        let _ = tx.send((a.clone(), text.into()));
    }
}

/// Send one message to every configured target now. Errors are joined.
pub fn send_now(a: &Alerts, text: &str) -> Result<(), String> {
    let text = format!("[{}] {text}", prefix());
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(15)).build();
    let mut errors = Vec::new();
    let mut post = |name: &str, url: &str, body: serde_json::Value| {
        if let Err(e) = agent.post(url).send_json(body) {
            // Don't put the URL (it holds the secret) in the message.
            let msg = match e {
                ureq::Error::Status(code, _) => format!("HTTP {code}"),
                ureq::Error::Transport(t) => t.kind().to_string(),
            };
            errors.push(format!("{name}: {msg}"));
        }
    };
    if !a.discord_webhook.trim().is_empty() {
        post("Discord", a.discord_webhook.trim(), serde_json::json!({ "content": text }));
    }
    if !a.telegram_token.trim().is_empty() && !a.telegram_chat.trim().is_empty() {
        let url = format!("https://api.telegram.org/bot{}/sendMessage", a.telegram_token.trim());
        post("Telegram", &url, serde_json::json!({ "chat_id": a.telegram_chat.trim(), "text": text }));
    }
    if !a.webhook.trim().is_empty() {
        post("Webhook", a.webhook.trim(), serde_json::json!({ "text": text }));
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};

    #[test]
    fn posts_json_to_webhook() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0;
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            (&s).write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").unwrap();
            String::from_utf8(body).unwrap()
        });
        let a = Alerts { webhook: format!("http://127.0.0.1:{port}/hook"), ..Default::default() };
        send_now(&a, "hello ทดสอบ").unwrap();
        let body: serde_json::Value = serde_json::from_str(&server.join().unwrap()).unwrap();
        assert!(body["text"].as_str().unwrap().ends_with("] hello ทดสอบ"));
    }

    #[test]
    fn only_wanted_kinds() {
        let a = Alerts::default();
        assert!(wanted(&a, Kind::Ban) && wanted(&a, Kind::Refused) && wanted(&a, Kind::Problem));
        assert!(!wanted(&a, Kind::Login) && !wanted(&a, Kind::Upload));
    }
}
