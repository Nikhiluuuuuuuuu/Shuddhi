/// Platform-safe monotonic timer and epoch clock helpers compatible with `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub struct ElapsedTimer {
    started: std::time::Instant,
}

#[cfg(target_arch = "wasm32")]
pub struct ElapsedTimer;

impl ElapsedTimer {
    #[inline]
    pub fn start() -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self {
                started: std::time::Instant::now(),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self
        }
    }

    #[inline]
    pub fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.started.elapsed().as_micros() as u64
        }
        #[cfg(target_arch = "wasm32")]
        {
            0
        }
    }
}

/// Returns current Unix epoch seconds (`0` on standalone `wasm32-unknown-unknown`).
#[inline]
pub fn now_epoch_secs() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}
