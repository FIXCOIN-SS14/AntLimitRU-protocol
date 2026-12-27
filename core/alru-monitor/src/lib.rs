//! Local traffic counters.
//!
//! Counts ALWP bytes (header, payload, tag). TLS, TCP and IP overhead are not
//! included, so an ISP will measure more. This says nothing about billing.

use std::sync::atomic::{AtomicU64, Ordering};

/// Thread-safe byte counters.
#[derive(Debug, Default)]
pub struct Traffic {
    sent: AtomicU64,
    received: AtomicU64,
}

impl Traffic {
    /// Add sent bytes.
    pub fn add_sent(&self, n: usize) {
        self.sent.fetch_add(n as u64, Ordering::Relaxed);
    }
    /// Add received bytes.
    pub fn add_received(&self, n: usize) {
        self.received.fetch_add(n as u64, Ordering::Relaxed);
    }
    /// Total bytes sent.
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }
    /// Total bytes received.
    pub fn received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }
}
