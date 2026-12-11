use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
};

use hinoko_protocol::{LiveEvent, ServerSummary};
use sqlx::PgPool;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::vpn::Vpn;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    /// Whether the session cookie gets the `Secure` flag (HTTPS only).
    pub secure_cookie: bool,
    /// Password hash checked for unknown usernames, so login timing does not leak them.
    pub dummy_hash: Arc<str>,
    /// Fan-out of live events to connected web clients.
    pub live: broadcast::Sender<LiveEvent>,
    /// Servers with an agent connected right now.
    pub online: Arc<RwLock<HashSet<Uuid>>>,
    /// The embedded WireGuard interface, when VPN mode is on.
    pub vpn: Option<Arc<Vpn>>,
    /// Wrong passwords on sensitive account actions (password change, deletion).
    pub password_throttle: Arc<crate::auth::PasswordThrottle>,
    /// Failed sign-ins per client address.
    pub sign_in_throttle: Arc<crate::auth::SignInThrottle>,
    /// A reverse proxy in front of the hub sets `X-Forwarded-For`: the client
    /// address is read from it rather than from the TCP peer.
    pub trust_proxy: bool,
}

impl AppState {
    pub fn new(db: PgPool, secure_cookie: bool) -> Self {
        let (live, _) = broadcast::channel(256);
        Self {
            db,
            secure_cookie,
            dummy_hash: crate::auth::hash_password("hinoko-dummy-password")
                .expect("argon2 hashing failed")
                .into(),
            live,
            online: Arc::default(),
            vpn: None,
            password_throttle: Arc::default(),
            sign_in_throttle: Arc::default(),
            trust_proxy: false,
        }
    }

    pub fn with_trust_proxy(mut self, trust_proxy: bool) -> Self {
        self.trust_proxy = trust_proxy;
        self
    }

    pub fn with_vpn(mut self, vpn: Option<Arc<Vpn>>) -> Self {
        self.vpn = vpn;
        self
    }

    /// Adds what the database does not know: the state of the server's tunnel.
    pub fn with_tunnel(&self, mut server: ServerSummary) -> ServerSummary {
        server.tunnel_up = self.vpn.as_ref().and_then(|v| v.tunnel_up(&server.name));
        server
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
