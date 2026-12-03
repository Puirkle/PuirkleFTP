//! Speed limits: a token bucket shared by every transfer, so the limit is for
//! the whole program no matter how many transfers run at once.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub struct Limiter {
    /// Bytes per second; 0 = unlimited.
    rate: AtomicU64,
    /// (tokens available, last refill)
    state: Mutex<(f64, Instant)>,
}

impl Limiter {
    fn new() -> Self {
        Limiter { rate: AtomicU64::new(0), state: Mutex::new((0.0, Instant::now())) }
    }

    pub fn set_rate(&self, bytes_per_sec: u64) {
        self.rate.store(bytes_per_sec, Ordering::Relaxed);
    }

    /// Account for `n` bytes, sleeping as long as needed to stay under the limit.
    pub fn take(&self, n: u64, cancel: &AtomicBool) {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 {
            return;
        }
        let wait = {
            let Ok(mut st) = self.state.lock() else { return };
            let now = Instant::now();
            let burst = rate as f64 / 4.0;
            st.0 = (st.0 + now.duration_since(st.1).as_secs_f64() * rate as f64).min(burst);
            st.1 = now;
            st.0 -= n as f64;
            if st.0 < 0.0 {
                -st.0 / rate as f64
            } else {
                0.0
            }
        };
        let until = Instant::now() + Duration::from_secs_f64(wait.min(60.0));
        while !cancel.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= until {
                break;
            }
            std::thread::sleep((until - now).min(Duration::from_millis(100)));
        }
    }
}

/// Read size to use for copying: smaller when a limit is on, so throttling is smooth.
pub fn chunk(max: usize) -> usize {
    let r = [download(), upload()]
        .iter()
        .map(|l| l.rate.load(Ordering::Relaxed))
        .filter(|&r| r > 0)
        .min();
    match r {
        Some(r) => ((r / 8) as usize).clamp(4096, max),
        None => max,
    }
}

pub fn download() -> &'static Limiter {
    static L: OnceLock<Limiter> = OnceLock::new();
    L.get_or_init(Limiter::new)
}

pub fn upload() -> &'static Limiter {
    static L: OnceLock<Limiter> = OnceLock::new();
    L.get_or_init(Limiter::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_speed() {
        let l = Limiter::new();
        l.set_rate(200_000);
        let cancel = AtomicBool::new(false);
        let t = Instant::now();
        for _ in 0..10 {
            l.take(40_000, &cancel); // 400 KB at 200 KB/s ≈ 2 s minus the small burst
        }
        let s = t.elapsed().as_secs_f64();
        assert!(s > 1.5 && s < 4.0, "took {s}");
    }
}
