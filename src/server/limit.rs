//! Token-bucket speed limits. A bucket may be shared by many transfers
//! (the server-wide limit) or belong to one transfer (user / group limit).

use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

/// How much a transfer may get ahead of its limit, in seconds of traffic.
const BURST_SECS: f64 = 0.1;

pub struct Bucket {
    /// Bytes per second; 0 means unlimited.
    rate: u64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    pub fn new(rate: u64) -> Self {
        Self { rate, tokens: Self::capacity(rate), last: Instant::now() }
    }

    fn capacity(rate: u64) -> f64 {
        (rate as f64 * BURST_SECS).max(1024.0)
    }

    pub fn set_rate(&mut self, rate: u64) {
        if rate != self.rate {
            *self = Self::new(rate);
        }
    }

    /// Take `n` bytes and return how long the caller must wait before going on.
    /// Tokens may go negative; the debt is paid by waiting.
    pub fn take(&mut self, n: usize) -> Duration {
        if self.rate == 0 {
            return Duration::ZERO;
        }
        let now = Instant::now();
        let rate = self.rate as f64;
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * rate).min(Self::capacity(self.rate));
        self.last = now;
        self.tokens -= n as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / rate)
        }
    }
}

/// A bucket that many threads use at once.
pub struct SharedBucket(Mutex<Bucket>);

impl SharedBucket {
    pub fn new(rate: u64) -> Self {
        Self(Mutex::new(Bucket::new(rate)))
    }

    pub fn set_rate(&self, rate: u64) {
        if let Ok(mut b) = self.0.lock() {
            b.set_rate(rate);
        }
    }

    /// Take `n` bytes, sleeping if over the limit (without holding the lock).
    pub fn throttle(&self, n: usize) {
        let wait = self.0.lock().map(|mut b| b.take(n)).unwrap_or_default();
        if !wait.is_zero() {
            thread::sleep(wait);
        }
    }
}

/// A good read size for a transfer with these limits (0 = unlimited):
/// small chunks keep throttled transfers smooth.
pub fn chunk_size(limits: &[u64]) -> usize {
    match limits.iter().copied().filter(|&r| r > 0).min() {
        None => 128 * 1024,
        Some(r) => ((r / 8) as usize).clamp(1024, 32 * 1024),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_never_waits() {
        let mut b = Bucket::new(0);
        assert!(b.take(10_000_000).is_zero());
    }

    #[test]
    fn throttles_to_the_rate() {
        // 400 KB/s with a 40 KB burst: 200 KB should take about (200-40)/400 = 0.4 s.
        let rate = 400_000;
        let b = SharedBucket::new(rate);
        let t = Instant::now();
        for _ in 0..20 {
            b.throttle(10_000);
        }
        let secs = t.elapsed().as_secs_f64();
        assert!((0.3..1.5).contains(&secs), "took {secs}s");
    }

    #[test]
    fn shared_between_threads() {
        // Two threads share 400 KB/s: 2 x 100 KB should take about 0.4 s in total.
        let b = std::sync::Arc::new(SharedBucket::new(400_000));
        let t = Instant::now();
        let hs: Vec<_> = (0..2)
            .map(|_| {
                let b = b.clone();
                thread::spawn(move || {
                    for _ in 0..10 {
                        b.throttle(10_000);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let secs = t.elapsed().as_secs_f64();
        assert!((0.3..1.5).contains(&secs), "took {secs}s");
    }

    #[test]
    fn chunk_sizes() {
        assert_eq!(chunk_size(&[0, 0]), 128 * 1024);
        assert_eq!(chunk_size(&[0, 1024]), 1024);
        assert_eq!(chunk_size(&[10_000_000, 0]), 32 * 1024);
    }
}
