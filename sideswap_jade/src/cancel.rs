use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[derive(Debug, thiserror::Error)]
#[error("cancelled")]
pub struct CancelledError;

pub fn is_cancelled_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<CancelledError>())
}

struct CancelState {
    next_seq: AtomicU64,
    cancelled_seq: AtomicU64,
    active_seq: AtomicU64,
}

#[derive(Clone)]
pub struct CancelToken {
    state: Arc<CancelState>,
}

pub struct CancelGuard {
    state: Arc<CancelState>,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        self.state.active_seq.store(0, Ordering::SeqCst);
    }
}

impl CancelToken {
    pub fn new() -> Self {
        Self {
            state: Arc::new(CancelState {
                next_seq: AtomicU64::new(0),
                cancelled_seq: AtomicU64::new(0),
                active_seq: AtomicU64::new(0),
            }),
        }
    }

    pub fn next_request(&self) -> u64 {
        self.state.next_seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn cancel(&self) {
        let current = self.state.next_seq.load(Ordering::SeqCst);
        self.state.cancelled_seq.fetch_max(current, Ordering::SeqCst);
    }

    #[must_use]
    pub fn start(&self, seq: Option<u64>) -> CancelGuard {
        let seq = seq.unwrap_or_else(|| self.next_request());
        self.state.active_seq.store(seq, Ordering::SeqCst);
        CancelGuard {
            state: Arc::clone(&self.state),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        let active = self.state.active_seq.load(Ordering::SeqCst);
        if active == 0 {
            return false;
        }
        self.state.cancelled_seq.load(Ordering::SeqCst) >= active
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}
