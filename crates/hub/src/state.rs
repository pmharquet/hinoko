use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
};

use hinoko_protocol::LiveEvent;
use sqlx::PgPool;
use tokio::sync::broadcast;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub agent_token: Arc<str>,
    /// Whether the session cookie gets the `Secure` flag (HTTPS only).
    pub secure_cookie: bool,
    /// Password hash checked for unknown usernames, so login timing does not leak them.
    pub dummy_hash: Arc<str>,
    /// Fan-out of live events to connected web clients.
    pub live: broadcast::Sender<LiveEvent>,
    /// Servers with an agent connected right now.
    pub online: Arc<RwLock<HashSet<Uuid>>>,
}

impl AppState {
    pub fn new(db: PgPool, agent_token: String, secure_cookie: bool) -> Self {
        let (live, _) = broadcast::channel(256);
        Self {
            db,
            agent_token: agent_token.into(),
            secure_cookie,
            dummy_hash: crate::auth::hash_password("hinoko-dummy-password")
                .expect("argon2 hashing failed")
                .into(),
            live,
            online: Arc::default(),
        }
    }

    pub fn is_online(&self, id: Uuid) -> bool {
        self.online
            .read()
            .expect("online lock poisoned")
            .contains(&id)
    }

    pub fn set_online(&self, id: Uuid, online: bool) {
        let mut set = self.online.write().expect("online lock poisoned");
        if online {
            set.insert(id);
        } else {
            set.remove(&id);
        }
    }

    /// Sends a live event; having no subscriber is not an error.
    pub fn publish(&self, event: LiveEvent) {
        let _ = self.live.send(event);
    }
}
