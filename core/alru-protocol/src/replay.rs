/// Number of sequence numbers tracked behind the newest one.
pub const WINDOW_SIZE: u64 = 64;

/// Sliding anti-replay window.
///
/// Call only **after** the packet's tag has been verified, otherwise forged
/// packets can push the window forward and block real traffic.
/// Use one window per session, direction and key epoch.
#[derive(Debug, Default, Clone)]
pub struct ReplayWindow {
    highest: Option<u64>,
    seen: u64,
}

impl ReplayWindow {
    /// Record `seq`; returns `false` if it is a replay or too old.
    pub fn accept(&mut self, seq: u64) -> bool {
        let Some(high) = self.highest else {
            self.highest = Some(seq);
            self.seen = 1;
            return true;
        };
        if seq > high {
            let shift = seq - high;
            self.seen = if shift < WINDOW_SIZE {
                self.seen << shift
            } else {
                0
            };
            self.seen |= 1;
            self.highest = Some(seq);
            return true;
        }
        let age = high - seq;
        if age >= WINDOW_SIZE || self.seen & (1 << age) != 0 {
            return false;
        }
        self.seen |= 1 << age;
        true
    }
}
