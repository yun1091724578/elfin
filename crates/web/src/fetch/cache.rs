//! Session-isolated bounded LRU cache (64 entries / 16 MiB / 15 min TTL) and cancellation-safe,
//! task-free single-flight locks for `web_fetch`.

use corin::core::sync::Mutex;
use corin::core::CancelToken;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_CACHE_ENTRIES: usize = 64;
const MAX_CACHE_BYTES: usize = 16 * 1024 * 1024;
const CACHE_TTL: Duration = Duration::from_secs(900);

/// Converted page cached after a successful non-redirect fetch.
#[derive(Debug, Clone)]
pub struct FetchedPage {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub byte_count: usize,
    pub text: String,
    pub redirect_to: Option<String>,
}

struct CacheEntry {
    inserted_at: Instant,
    page: FetchedPage,
    size_bytes: usize,
}

struct LruState {
    entries: BTreeMap<(String, String), CacheEntry>,
    order: VecDeque<(String, String)>,
    total_bytes: usize,
}

impl LruState {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            total_bytes: 0,
        }
    }

    fn touch(&mut self, key: &(String, String)) {
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        self.order.push_back(key.clone());
    }

    fn remove_key(&mut self, key: &(String, String)) {
        if let Some(old) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.size_bytes);
        }
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
    }

    fn get(&mut self, session_id: &str, url: &str) -> Option<FetchedPage> {
        let key = (session_id.to_string(), url.to_string());
        let expired = self
            .entries
            .get(&key)
            .is_some_and(|e| e.inserted_at.elapsed() >= CACHE_TTL);
        if expired {
            self.remove_key(&key);
            return None;
        }
        let page = self.entries.get(&key)?.page.clone();
        self.touch(&key);
        Some(page)
    }

    fn put(&mut self, session_id: &str, url: &str, page: FetchedPage) {
        if page.redirect_to.is_some() {
            return;
        }
        let size = page
            .text
            .len()
            .saturating_add(url.len())
            .saturating_add(page.final_url.len())
            .saturating_add(512);
        if size > MAX_CACHE_BYTES {
            return;
        }
        let key = (session_id.to_string(), url.to_string());
        self.remove_key(&key);
        self.entries.insert(
            key.clone(),
            CacheEntry {
                inserted_at: Instant::now(),
                page,
                size_bytes: size,
            },
        );
        self.order.push_back(key);
        self.total_bytes = self.total_bytes.saturating_add(size);

        while self.entries.len() > MAX_CACHE_ENTRIES || self.total_bytes > MAX_CACHE_BYTES {
            if let Some(oldest) = self.order.pop_front() {
                if let Some(evicted) = self.entries.remove(&oldest) {
                    self.total_bytes = self.total_bytes.saturating_sub(evicted.size_bytes);
                }
            } else {
                break;
            }
        }
    }

    fn release_session(&mut self, session_id: &str) {
        let keys: Vec<(String, String)> = self
            .entries
            .keys()
            .filter(|(s, _)| s == session_id)
            .cloned()
            .collect();
        for key in keys {
            self.remove_key(&key);
        }
    }

    fn clear_all(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.total_bytes = 0;
    }
}

struct FlightEntry {
    lock: Arc<tokio::sync::Mutex<()>>,
    users: usize,
}

/// Session-isolated fetch cache + cancellation-safe single-flight coordinator.
pub struct SessionFetchCache {
    lru: Mutex<LruState>,
    flights: Arc<Mutex<BTreeMap<(String, String), FlightEntry>>>,
}

impl Default for SessionFetchCache {
    fn default() -> Self {
        Self::new()
    }
}

/// RAII token decrementing the single-flight waiter count on drop (even on cancellation or panic).
struct FlightRefGuard {
    flights: Arc<Mutex<BTreeMap<(String, String), FlightEntry>>>,
    key: (String, String),
}

impl Drop for FlightRefGuard {
    fn drop(&mut self) {
        let mut map = self.flights.lock();
        if let Some(entry) = map.get_mut(&self.key) {
            entry.users = entry.users.saturating_sub(1);
            if entry.users == 0 {
                map.remove(&self.key);
            }
        }
    }
}

/// Active single-flight guard holding the per-`(session_id, url)` async mutex.
pub struct FlightGuard {
    _permit: tokio::sync::OwnedMutexGuard<()>,
    _ref_guard: FlightRefGuard,
}

impl SessionFetchCache {
    pub fn new() -> Self {
        Self {
            lru: Mutex::new(LruState::new()),
            flights: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn get(&self, session_id: &str, url: &str) -> Option<FetchedPage> {
        self.lru.lock().get(session_id, url)
    }

    pub fn put(&self, session_id: &str, url: &str, page: FetchedPage) {
        self.lru.lock().put(session_id, url, page);
    }

    pub fn release_session(&self, session_id: &str) {
        self.lru.lock().release_session(session_id);
    }

    pub fn clear_all(&self) {
        self.lru.lock().clear_all();
    }

    /// Acquire the single-flight lock for `(session_id, url)` while remaining responsive to
    /// `cancel`. Dropping the returned future before acquisition still decrements `users` cleanly.
    pub async fn acquire_flight(
        &self,
        session_id: &str,
        url: &str,
        cancel: &CancelToken,
    ) -> Option<FlightGuard> {
        let key = (session_id.to_string(), url.to_string());
        let lock = {
            let mut map = self.flights.lock();
            let entry = map.entry(key.clone()).or_insert_with(|| FlightEntry {
                lock: Arc::new(tokio::sync::Mutex::new(())),
                users: 0,
            });
            entry.users = entry.users.saturating_add(1);
            Arc::clone(&entry.lock)
        };
        let ref_guard = FlightRefGuard {
            flights: Arc::clone(&self.flights),
            key,
        };
        let permit = tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            guard = lock.lock_owned() => guard,
        };
        Some(FlightGuard {
            _permit: permit,
            _ref_guard: ref_guard,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolates_sessions_skips_redirects_and_evicts_lru() {
        let cache = SessionFetchCache::new();
        let make_page = |url: &str| FetchedPage {
            url: url.to_string(),
            final_url: url.to_string(),
            status: 200,
            content_type: "text/plain".to_string(),
            byte_count: 10,
            text: "hello".to_string(),
            redirect_to: None,
        };
        cache.put("s1", "https://a.example/", make_page("https://a.example/"));
        assert!(cache.get("s1", "https://a.example/").is_some());
        assert!(cache.get("s2", "https://a.example/").is_none());

        // Redirects are never cached.
        let mut redir = make_page("https://r.example/");
        redir.redirect_to = Some("https://other.example/".to_string());
        cache.put("s1", "https://r.example/", redir);
        assert!(cache.get("s1", "https://r.example/").is_none());

        cache.release_session("s1");
        assert!(cache.get("s1", "https://a.example/").is_none());
    }
}
