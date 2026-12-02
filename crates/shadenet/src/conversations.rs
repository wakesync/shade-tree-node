//! Bounded isolation-key routing for local frontends (#441 Track A).
//!
//! Authenticate the caller **before** acquiring a conversation. Keys are opaque RFC 1929
//! username bytes, not credentials: knowing a key selects that conversation's books. A
//! frontend must use one registry per authenticated principal (or namespace keys itself).
//! This module does not implement SOCKS, authenticate passwords, or classify background
//! traffic. It never silently routes an invalid key or an exhausted registry to a shared book.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::{Budget, Client, Error, IsolatedClient, Tunnel};

/// A failed isolation-key lookup. Errors deliberately contain no caller-provided key.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConversationError {
    #[error("isolation key must contain 1..=255 bytes")]
    InvalidKey,
    #[error("conversation registry is full")]
    Full,
}

/// Maps opaque usernames to isolated book pools while sharing the parent's proof budget.
///
/// Lookup is atomic, including concurrent first use of the same key. At most `capacity`
/// contexts are retained. Idle expiry is lazy, on acquisition or [`Self::prune_idle`]; there
/// is no background task. Dropping the registry releases its books once all leases are gone.
/// Keys are stored only as process-local salted digests, never as usernames or wire metadata.
/// Do not share a registry across mutually untrusted authenticated principals.
pub struct Conversations {
    client: Arc<Client>,
    salt: Zeroizing<[u8; 32]>,
    capacity: usize,
    idle_timeout: Duration,
    entries: Mutex<BTreeMap<[u8; 32], Arc<Entry>>>,
}

struct Entry {
    client: IsolatedClient,
    last_release: Mutex<Instant>,
}

/// A held conversation. Clone to reuse its books for concurrent requests.
///
/// Keep a lease alive for the entire relay lifetime, including after `connect` returns a
/// tunnel. Held leases cannot be expired or evicted. The idle clock starts when the last
/// lease is dropped. A lease is not a credential and must not cross principal boundaries.
#[derive(Clone)]
pub struct Conversation {
    entry: Arc<Entry>,
}

impl Conversations {
    /// Construct a registry without network I/O or proof/ticket spending.
    /// Both capacity and idle timeout must be nonzero; frontends choose their resource bounds.
    pub fn new(
        client: Arc<Client>,
        capacity: usize,
        idle_timeout: Duration,
    ) -> Result<Self, Error> {
        if capacity == 0 || idle_timeout.is_zero() {
            return Err(Error::Config(
                "conversation capacity and idle timeout must be nonzero".into(),
            ));
        }
        let mut salt = Zeroizing::new([0_u8; 32]);
        getrandom::fill(salt.as_mut())
            .map_err(|_| Error::Internal("conversation salt generation failed".into()))?;
        Ok(Self {
            client,
            salt,
            capacity,
            idle_timeout,
            entries: Mutex::new(BTreeMap::new()),
        })
    }

    /// Select a context using the exact username bytes (1..=255 per RFC 1929).
    /// No UTF-8 conversion, trimming or case-folding is performed. This does not open a
    /// book: an unused acquisition spends nothing. Refuse `Full`, never fall back to a
    /// default context or evict an active conversation to make space.
    pub fn acquire(&self, key: &[u8]) -> Result<Conversation, ConversationError> {
        if key.is_empty() || key.len() > 255 {
            return Err(ConversationError::InvalidKey);
        }
        let digest: [u8; 32] = Sha256::new()
            .chain_update(b"shadenet-conversation-v1\0")
            .chain_update(self.salt.as_slice())
            .chain_update(key)
            .finalize()
            .into();
        let mut entries = self.entries.lock().unwrap();
        self.prune(&mut entries);
        if let Some(entry) = entries.get(&digest) {
            return Ok(Conversation {
                entry: Arc::clone(entry),
            });
        }
        if entries.len() >= self.capacity {
            return Err(ConversationError::Full);
        }
        let entry = Arc::new(Entry {
            client: self.client.isolated(),
            last_release: Mutex::new(Instant::now()),
        });
        entries.insert(digest, Arc::clone(&entry));
        Ok(Conversation { entry })
    }

    /// Discard expired, unheld contexts and their unused ticket secrets. Returns the count.
    /// Live leases are never removed, even if they have not sent a request for a long time.
    pub fn prune_idle(&self) -> usize {
        self.prune(&mut self.entries.lock().unwrap())
    }

    fn prune(&self, entries: &mut BTreeMap<[u8; 32], Arc<Entry>>) -> usize {
        let before = entries.len();
        let now = Instant::now();
        entries.retain(|_, entry| {
            Arc::strong_count(entry) > 1
                || now.duration_since(*entry.last_release.lock().unwrap()) < self.idle_timeout
        });
        before - entries.len()
    }
}

impl Conversation {
    /// Open a tunnel using this key's books and the parent's shared proof budget.
    pub async fn connect(&self, target: &str) -> Result<Tunnel, Error> {
        self.entry.client.connect(target).await
    }

    /// Shared proof slots plus this conversation's usable tickets.
    pub fn budget_snapshot(&self) -> Budget {
        self.entry.client.budget_snapshot()
    }

    /// This conversation's live books as `(node, tickets left)`.
    pub fn session_books(&self) -> Vec<(String, usize)> {
        self.entry.client.session_books()
    }

    /// Pre-open a book in this context, without spending a ticket.
    pub async fn preopen_book(&self) -> Result<Option<String>, Error> {
        self.entry.client.preopen_book().await
    }
}

impl Drop for Conversation {
    fn drop(&mut self) {
        // Refresh on every release. The final lease sets the start of the idle interval;
        // until its Arc is dropped, pruning still sees an active lease and retains it.
        *self.entry.last_release.lock().unwrap() = Instant::now();
    }
}
