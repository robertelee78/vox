//! **The daemon's one network presence** (ADR-026 D-3, ADR-012 N-41–N-45): one UDP socket, one
//! QUIC endpoint ([`SharedEndpoint`]) and one inbound gate, shared by every node attached.
//!
//! A node attaches ([`NetPresence::attach`]) and gets its view of the endpoint and the connections
//! accepted for it. The presence accepts every inbound attempt under one gate — at most
//! [`HANDSHAKES_IN_FLIGHT`] handshakes and identity exchanges at once, a validated attempt past
//! that waiting a moment for a slot, an unvalidated one sent a Retry — runs the neutral handshake
//! and the identity exchange, and hands the connection to the node the exchange named. A node
//! sees only its own connections, and never one before its `CLAIM` verified (ADR-011
//! requirement 33).
//!
//! A node that detaches drops its [`NodeLink`]: it leaves the exchange (its signer with it), its
//! inbound queue closes, and nothing about the endpoint or any other node's connections changes
//! (D-5). Closing the presence ([`NetPresence::close`]) is the daemon stopping.
//!
//! A node that has the machine to itself (today's `vox daemon` and `vox serve`) runs on a presence
//! of its own, made for it and closed with it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{broadcast, mpsc, watch, Semaphore};

use crate::error::Result;
use crate::hash::Digest32;
use crate::identity::composite::RootSigner;
use crate::nat::multiaddr::{EndpointList, Multiaddr};
use crate::nat::netwatch::{NetChange, NetShape, NetWatch};
use crate::nat::portmap::PortMapping;
use crate::node::circuitstream::CircuitLedger;
use crate::node::nearby::{Entry, Nearby};
use crate::transport::quic::{unix_now_ms, SharedEndpoint, VoxConnection, VoxEndpoint};

/// How many inbound handshakes — the TLS handshake and the identity exchange after it — may run
/// at once (ADR-011 requirement 34): the cap pre-identity connections share.
///
/// Inline, the ceiling was one, which was the defect. Enough that ordinary use never reaches it,
/// small enough that an attacker cannot make a daemon hold unbounded state.
pub const HANDSHAKES_IN_FLIGHT: usize = 64;

/// How many validated attempts may wait for a handshake slot at once; past it, one is refused.
/// Twice the members of a large room (PRD-001), so a whole room redialling a restarted anchor
/// waits rather than being turned away, and still a bound on what a flood can make a node hold.
pub const HANDSHAKES_WAITING: usize = 1024;

/// How long a validated attempt may wait for a handshake slot before it is refused: half of what
/// a dialler gives one attempt (`nat::reachability::PER_ATTEMPT_TIMEOUT`, 10 s), so an attempt
/// given a slot still has a dialler waiting for it.
pub const HANDSHAKE_WAIT: Duration = Duration::from_secs(5);

/// How many accepted connections may wait for a node to take them before more are closed.
const INBOUND_QUEUE: usize = 256;

/// How long the presence's close waits for the closes to leave: the node's stop budget for it.
const CLOSE_FLUSH: Duration = Duration::from_millis(600);

/// One burst of inbound attempts that had to wait for a handshake slot, from the first that
/// waited until none was waiting: what each node says of it (`NodeEvent::HandshakesQueued`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HandshakeBurst {
    /// How many waited in all.
    pub waited: usize,
    /// The most that waited at once.
    pub most_waiting: usize,
    /// The most handshakes seen running at once.
    pub most_running: usize,
    /// How many were refused: no place to wait, or no slot within [`HANDSHAKE_WAIT`].
    pub refused: usize,
    /// The longest any waited.
    pub longest: Duration,
}

/// The burst being counted, with how many wait now.
#[derive(Default)]
struct Burst {
    waiting: usize,
    counted: HandshakeBurst,
}

impl Burst {
    /// A handshake took a slot of `gate`.
    fn ran(&mut self, gate: &Semaphore) {
        if self.waiting > 0 {
            self.counted.most_running = self
                .counted
                .most_running
                .max(HANDSHAKES_IN_FLIGHT - gate.available_permits());
        }
    }

    /// An attempt starts waiting for a slot of `gate`.
    fn enter(&mut self, gate: &Semaphore) {
        self.counted.most_running = self
            .counted
            .most_running
            .max(HANDSHAKES_IN_FLIGHT - gate.available_permits());
        self.waiting += 1;
        self.counted.waited += 1;
        self.counted.most_waiting = self.counted.most_waiting.max(self.waiting);
    }

    /// An attempt stops waiting after `waited`; when it was the last, the burst is over.
    fn leave(&mut self, waited: Duration) -> Option<HandshakeBurst> {
        self.waiting -= 1;
        self.counted.longest = self.counted.longest.max(waited);
        self.over()
    }

    /// When nothing is left waiting, the burst is over: what it came to. A refusal with nothing
    /// waiting is a burst of its own, so no refusal goes unsaid.
    fn over(&mut self) -> Option<HandshakeBurst> {
        (self.waiting == 0).then(|| std::mem::take(&mut self.counted))
    }
}

fn lock_burst(b: &Mutex<Burst>) -> std::sync::MutexGuard<'_, Burst> {
    b.lock().unwrap_or_else(PoisonError::into_inner)
}

/// **The machine's one presence**: the shared endpoint and the gate in front of it, and what the
/// daemon keeps once for every node on it (ADR-026 D-3, ADR-012 N-41–N-45): the addresses the
/// ladder's publish side composed and the gateway mappings behind them, the reflexive addresses
/// peers report, the relay ledger and the nearby group.
pub struct NetPresence {
    shared: Arc<SharedEndpoint>,
    bursts: broadcast::Sender<HandshakeBurst>,
    /// The accept loop, started by the first [`NetPresence::attach`]: before a node is attached
    /// there is nobody to answer for, and an exchange answered then refused the node about to
    /// attach (a restarting anchor turned its own members away with "nothing … answers as" it).
    accept: Mutex<Option<tokio::task::AbortHandle>>,
    /// What every node on this presence advertises (ADR-012 N-46: one ip:port for all), composed
    /// once per presence. `None` until the first discovery has run.
    advertised: watch::Sender<Option<EndpointList>>,
    /// The gateway mappings in force, renewed and retried per address family (N-43).
    mapping: Mutex<Mapping>,
    /// What the last discovery or renewal asked, per family, and what answered (N-54).
    asks: Mutex<crate::nat::reachability::GatewayAsks>,
    /// The gateway races whose candidates may still hold something: deleted at stop (N-57).
    races: Arc<crate::nat::reachability::Races>,
    /// The task that discovers, maps and renews.
    mapper: Mutex<Option<tokio::task::AbortHandle>>,
    /// Wakes the mapper for a discovery now.
    rediscover: Arc<tokio::sync::Notify>,
    /// How many discoveries the presence has run: one at start and one per renewal or
    /// rediscovery, never one per node.
    discoveries: std::sync::atomic::AtomicU64,
    /// What each peer reports as this presence's source address, by (the local node it reported
    /// to, the reporter): one socket, so every node's reporters describe the same address
    /// (ADR-012 rung 3, N-43). Never published.
    observed: Mutex<BTreeMap<(Digest32, Digest32), Multiaddr>>,
    /// The one relay ledger (N-45): the relay caps hold across every node on the presence.
    ledger: Arc<CircuitLedger>,
    /// The nearby group, opened for the first node that wants it (N-44), and what it hears, said
    /// to every node.
    nearby: Mutex<Option<NearbyGroup>>,
    /// Each real change of the machine's network, said to every node once its new routable
    /// addresses are advertised (ADR-012 N-49–N-52).
    changes: broadcast::Sender<Arc<NetChange>>,
    /// The last real change, for `vox status` (N-52).
    last_change: Mutex<Option<NetChange>>,
    /// How many real changes of the machine's network this presence has seen, counted under the
    /// mapping lock: a discovery that spans one is of the network before it, and its result is
    /// not published (N-51).
    generation: watch::Sender<u64>,
    /// Why this machine's network changes are not heard, if they are not (N-49).
    unwatched: Mutex<Option<String>>,
    /// The task that hears the operating system's network events.
    watcher: Mutex<Option<tokio::task::AbortHandle>>,
}

/// What the nearby group heard: where from, and the members it named.
pub type Heard = (IpAddr, Vec<Entry>);

/// The nearby group of a presence: the socket, what it hears, and the task that hears it.
struct NearbyGroup {
    nearby: Arc<Nearby>,
    heard: broadcast::Sender<Heard>,
    task: tokio::task::AbortHandle,
}

/// The gateway mappings of a presence, per address family (V210-75): `false` for the IPv4
/// mapping, `true` for the IPv6 pinhole.
#[derive(Default)]
struct Mapping {
    /// The mappings in force.
    held: Vec<PortMapping>,
    /// When each family's timed lease runs out (unix milliseconds). Until then its mapped address is
    /// still advertised, even while its renewal is failing.
    expires: BTreeMap<bool, u64>,
    /// The wait set after the last discovery that got nothing back for a family whose lease had
    /// run out, doubling from [`MAPPING_RETRY_MS`] to [`MAPPING_RETRY_MAX_MS`].
    retry: BTreeMap<bool, u64>,
    /// When each family's timed lease was granted and for how long, both in milliseconds: the
    /// renewal schedule is fractions of it (N-55).
    granted: BTreeMap<bool, (u64, u64)>,
    /// How many renewals of each family's lease have failed in a row (N-55: retried at 3/4,
    /// then 7/8 of the lifetime).
    failures: BTreeMap<bool, u8>,
}

/// The first wait before a port-mapping renewal that got nothing back is tried again (V210-75),
/// doubling to [`MAPPING_RETRY_MAX_MS`]. A gateway that is restarting, or a request lost on
/// the way, must not end renewal for the life of the presence.
const MAPPING_RETRY_MS: u64 = 15_000;

/// The longest wait between retries of a failed port-mapping renewal.
const MAPPING_RETRY_MAX_MS: u64 = 600_000;

/// The least time between two renewal attempts of one lease: RFC 6887 §11.2.1's 4 s (N-55), plus
/// one, because the schedule was kept in whole seconds and an attempt started late in one second
/// and the next early in another would otherwise have been under 4 s apart.
const RENEW_SPACING_MS: u64 = 5_000;

/// A uniformly random whole number of milliseconds in `lo..=hi`.
fn uniform(lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    let r: [u8; 8] = crate::identity::rng::random_array().unwrap_or([0; 8]);
    lo + u64::from_le_bytes(r) % (hi - lo + 1)
}

/// When a lease of `lifetime` milliseconds granted at `at` is first renewed: a uniformly random point
/// in 1/2–5/8 of it (RFC 6887 §11.2.1, N-55), so clients behind one server do not renew in step.
fn first_renewal(at: u64, lifetime: u64) -> u64 {
    at + uniform(lifetime / 2, lifetime * 5 / 8).max(1)
}

/// When a lease of `lifetime` granted at `at` is tried again after `failures` failed renewals,
/// the last started at `last`: at 3/4 of the lifetime, then 7/8 (N-55), never less than
/// [`RENEW_SPACING_MS`] after the last try. Past 7/8 it is the lease's end, where a discovery
/// asks for a new mapping.
fn retry_renewal(at: u64, lifetime: u64, failures: u8, last: u64) -> u64 {
    let target = match failures {
        1 => at + lifetime * 3 / 4,
        2 => at + lifetime * 7 / 8,
        _ => at + lifetime,
    };
    target.max(last + RENEW_SPACING_MS)
}

/// Whether a mapping is the IPv6 pinhole (`true`) rather than the IPv4 mapping.
fn mapping_is_v6(m: &PortMapping) -> bool {
    m.method == crate::nat::portmap::Method::PcpV6Pinhole
}

impl Mapping {
    /// Take what a discovery or a renewal (started at `started`) was granted, **per address
    /// family** (V210-75), and say when the next renewal or retry is due.
    ///
    /// A family granted again is held anew and renewed at a random point in 1/2–5/8 of its lease
    /// (N-55). A family whose renewal got nothing back is tried again at 3/4 and then 7/8 of the
    /// lease, at least [`RENEW_SPACING_MS`] apart, and its mapping is kept, and still
    /// advertised, until its lease runs out: the gateway most likely still holds it, and a lost
    /// reply is not a withdrawn mapping. Once the lease is over, a discovery asks again after a
    /// backoff of its own. A permanent grant (lifetime zero) is never re-requested; it is deleted
    /// when the presence closes.
    fn take(&mut self, fresh: &[PortMapping], started: u64, now: u64) -> Option<u64> {
        // Every time here is unix milliseconds; a lease's lifetime comes in seconds.
        let mut held = Vec::new();
        let mut due: Option<u64> = None;
        let mut sooner = |at: u64| due = Some(due.map_or(at, |d| d.min(at)));
        for v6 in [false, true] {
            let granted = fresh.iter().find(|m| mapping_is_v6(m) == v6).cloned();
            let had = self.held.iter().find(|m| mapping_is_v6(m) == v6).cloned();
            if let Some(m) = granted {
                let lifetime = u64::from(m.lifetime_secs) * 1_000;
                held.push(m);
                self.retry.remove(&v6);
                self.failures.remove(&v6);
                if lifetime > 0 {
                    self.expires.insert(v6, now + lifetime);
                    self.granted.insert(v6, (now, lifetime));
                    sooner(first_renewal(now, lifetime));
                } else {
                    self.expires.remove(&v6);
                    self.granted.remove(&v6);
                }
                continue;
            }
            if let Some(m) = had.as_ref().filter(|m| m.lifetime_secs == 0) {
                held.push(m.clone());
                continue;
            }
            // A held lease whose renewal failed: kept, and tried again on the RFC's schedule.
            if let (Some(m), Some(&expires), Some(&(at, lifetime))) =
                (had.as_ref(), self.expires.get(&v6), self.granted.get(&v6))
            {
                if now < expires {
                    let failures = self.failures.get(&v6).copied().unwrap_or(0) + 1;
                    self.failures.insert(v6, failures);
                    held.push(m.clone());
                    sooner(retry_renewal(at, lifetime, failures, started).min(expires));
                    continue;
                }
            }
            self.failures.remove(&v6);
            self.granted.remove(&v6);
            if had.is_none() && !self.retry.contains_key(&v6) {
                continue; // never granted: no gateway for this family, nothing to keep alive
            }
            let wait = (self.retry.get(&v6).copied().unwrap_or(0) * 2)
                .clamp(MAPPING_RETRY_MS, MAPPING_RETRY_MAX_MS);
            self.retry.insert(v6, wait);
            let mut at = now + wait;
            match (had, self.expires.get(&v6).copied()) {
                (Some(m), Some(expires)) if now < expires => {
                    held.push(m);
                    at = at.min(expires);
                }
                _ => {
                    self.expires.remove(&v6);
                }
            }
            sooner(at);
        }
        self.held = held;
        due
    }

    /// Let go of the mapping held for one family (`true`: the IPv6 pinhole): its internal address
    /// is gone, so the gateway forwards to nobody, and a new one is asked for the new address
    /// (RFC 6887 §11.5, ADR-012 N-51).
    fn forget(&mut self, v6: bool) {
        self.held.retain(|m| mapping_is_v6(m) != v6);
        self.expires.remove(&v6);
        self.retry.remove(&v6);
        self.granted.remove(&v6);
        self.failures.remove(&v6);
    }

    /// The mappings whose lease has not run out, offered again at a renewal so a family whose
    /// renewal fails is still advertised at its mapped address until the lease ends.
    fn leased(&self, now: u64) -> Vec<PortMapping> {
        self.held
            .iter()
            .filter(|m| {
                m.lifetime_secs == 0
                    || self
                        .expires
                        .get(&mapping_is_v6(m))
                        .is_some_and(|at| now < *at)
            })
            .cloned()
            .collect()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A node's attachment to a [`NetPresence`]: its view of the endpoint, and the connections
/// accepted for it. Dropping the endpoint view takes the node off the exchange.
pub struct NodeLink {
    /// This node's view of the shared endpoint.
    pub endpoint: Arc<VoxEndpoint>,
    /// Connections accepted for this node, after their identity exchange.
    pub inbound: mpsc::Receiver<VoxConnection>,
}

impl NetPresence {
    /// Run the presence on `shared`. Its accept loop starts with the first node attached
    /// ([`Self::attach`]): until then a dial waits to be answered rather than being refused.
    #[must_use]
    pub fn start(shared: Arc<SharedEndpoint>) -> Arc<Self> {
        let (bursts, _) = broadcast::channel(16);
        let presence = Arc::new(Self {
            shared,
            bursts,
            accept: Mutex::new(None),
            advertised: watch::channel(None).0,
            mapping: Mutex::new(Mapping::default()),
            asks: Mutex::new(crate::nat::reachability::GatewayAsks::default()),
            races: Arc::new(crate::nat::reachability::Races::default()),
            mapper: Mutex::new(None),
            rediscover: Arc::new(tokio::sync::Notify::new()),
            discoveries: std::sync::atomic::AtomicU64::new(0),
            observed: Mutex::new(BTreeMap::new()),
            ledger: Arc::new(CircuitLedger::default()),
            nearby: Mutex::new(None),
            changes: broadcast::channel(16).0,
            last_change: Mutex::new(None),
            generation: watch::channel(0).0,
            unwatched: Mutex::new(None),
            watcher: Mutex::new(None),
        });
        let mapper = spawn_mapper(Arc::downgrade(&presence));
        *lock(&presence.mapper) = Some(mapper);
        let watcher = spawn_watcher(Arc::downgrade(&presence));
        *lock(&presence.watcher) = Some(watcher);
        presence
    }

    /// Bind a presence on `addr` **keeping its port** (V210-167, ADR-012 N-42): the port in
    /// `port_file` (else in `fallback`) is bound again, so the address records every node
    /// published stay valid. A first start records the port it was given; if another program
    /// holds the kept port, another is bound for this run, the file keeps the old one, and the
    /// second value says so. A port given explicitly is bound as given and not recorded.
    ///
    /// # Errors
    /// As [`SharedEndpoint::bind`].
    pub fn bind_kept(
        addr: std::net::SocketAddr,
        port_file: &std::path::Path,
        fallback: Option<&std::path::Path>,
    ) -> Result<(Arc<SharedEndpoint>, Option<String>)> {
        if addr.port() != 0 {
            return Ok((SharedEndpoint::bind(addr)?, None));
        }
        let read_port = |f: &std::path::Path| {
            std::fs::read_to_string(f)
                .ok()
                .and_then(|t| t.trim().parse::<u16>().ok())
                .filter(|p| *p != 0)
        };
        let kept = read_port(port_file).or_else(|| fallback.and_then(read_port));
        let Some(port) = kept else {
            let endpoint = SharedEndpoint::bind(addr)?;
            if let Ok(at) = endpoint.local_addr() {
                let _ = crate::node::paths::write_private_file(
                    port_file,
                    format!("{}\n", at.port()).as_bytes(),
                );
            }
            return Ok((endpoint, None));
        };
        let why = match SharedEndpoint::bind(std::net::SocketAddr::new(addr.ip(), port)) {
            Ok(endpoint) => return Ok((endpoint, None)),
            Err(crate::error::Error::LocalBind {
                cause: crate::error::BindCause::InUse,
                ..
            }) => "another program holds it".to_owned(),
            Err(e) => e.to_string(),
        };
        let endpoint = SharedEndpoint::bind(addr)?;
        let now = endpoint
            .local_addr()
            .map_or_else(|_| "another".to_owned(), |a| a.port().to_string());
        Ok((
            endpoint,
            Some(format!(
                "port {port} is not free ({why}), so it listens on port {now} this run"
            )),
        ))
    }

    /// What every node on this presence advertises, as a watch: `None` until the first discovery
    /// has run, then each new composition.
    #[must_use]
    pub fn advertised(&self) -> watch::Receiver<Option<EndpointList>> {
        self.advertised.subscribe()
    }

    /// What every node on this presence advertises now, if a discovery has run.
    #[must_use]
    pub fn advertised_now(&self) -> Option<EndpointList> {
        self.advertised.borrow().clone()
    }

    /// The gateway mappings in force.
    #[must_use]
    pub fn port_mappings(&self) -> Vec<PortMapping> {
        lock(&self.mapping).held.clone()
    }

    /// What the last discovery or renewal asked, per address family, and which candidate
    /// answered on which rung (N-54): what `vox status` names.
    #[must_use]
    pub fn gateway_asks(&self) -> crate::nat::reachability::GatewayAsks {
        lock(&self.asks).clone()
    }

    /// How many discoveries (the ladder's publish side, with its gateway requests) this presence
    /// has run.
    #[must_use]
    pub fn discoveries(&self) -> u64 {
        self.discoveries.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Run the ladder's publish side again now (a node's network changed).
    pub fn rediscover(&self) {
        self.rediscover.notify_one();
    }

    /// Each real change of the machine's network from now on (N-51, N-52), said once its new
    /// routable addresses are advertised.
    #[must_use]
    pub fn changes(&self) -> broadcast::Receiver<Arc<NetChange>> {
        self.changes.subscribe()
    }

    /// The shared path generation. A publication holds its read guard through its synchronous
    /// state change, so a network transition cannot interleave an old result into a newer path.
    #[must_use]
    pub fn network_generation(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// The last real change of the machine's network, if there was one (N-52).
    #[must_use]
    pub fn last_change(&self) -> Option<NetChange> {
        lock(&self.last_change).clone()
    }

    /// Why this machine's network changes are not heard, if they are not (N-49).
    #[must_use]
    pub fn unwatched(&self) -> Option<String> {
        lock(&self.unwatched).clone()
    }

    /// **A real change of the machine's network** (N-51): forget every reflexive address, let go
    /// of a mapping whose internal address is gone, advertise the new routable addresses at once,
    /// say the change to every node, and run the full publish side, with its gateway work, after.
    async fn changed(&self, change: NetChange) {
        let leased = {
            let mut m = lock(&self.mapping);
            // Any discovery running now read the network before this change.
            self.generation
                .send_modify(|generation| *generation = generation.wrapping_add(1));
            self.refresh_observed();
            if change.affected.0 {
                m.forget(false);
            }
            if change.affected.1 {
                m.forget(true);
            }
            m.leased(unix_now_ms())
        };
        *lock(&self.last_change) = Some(change.clone());
        if let Ok(bound) = self.shared.local_addr() {
            let list = crate::nat::reachability::routable_endpoints(bound, &leased).await;
            self.advertised.send_replace(Some(list));
        }
        let _ = self.changes.send(Arc::new(change));
        self.rediscover();
    }

    /// Remember what `reporter`, asked by the local node `local`, said this presence's source
    /// address is.
    pub fn note_observed(&self, local: Digest32, reporter: Digest32, addr: Multiaddr) {
        lock(&self.observed).insert((local, reporter), addr);
    }

    /// Record a response only on the path where its request began.
    pub fn note_observed_at(
        &self,
        generation: u64,
        local: Digest32,
        reporter: Digest32,
        addr: Multiaddr,
    ) {
        let current = self.generation.borrow();
        if *current == generation {
            self.note_observed(local, reporter, addr);
        }
    }

    /// Forget what `reporter` told `local` (its connection is gone).
    pub fn forget_observed(&self, local: &Digest32, reporter: &Digest32) {
        lock(&self.observed).remove(&(*local, *reporter));
    }

    /// The address the reporters agree they see for this presence, if any: the one most report,
    /// counting each reporter once whichever node it told.
    #[must_use]
    pub fn observed_addr(&self) -> Option<Multiaddr> {
        let observed = lock(&self.observed);
        let mut by_reporter: BTreeMap<Digest32, Multiaddr> = BTreeMap::new();
        for ((_, reporter), addr) in observed.iter() {
            by_reporter.insert(*reporter, *addr);
        }
        let mut tally: Vec<(Multiaddr, usize)> = Vec::new();
        for addr in by_reporter.values() {
            match tally.iter_mut().find(|(a, _)| a == addr) {
                Some((_, n)) => *n += 1,
                None => tally.push((*addr, 1)),
            }
        }
        tally.into_iter().max_by_key(|(_, n)| *n).map(|(a, _)| a)
    }

    /// Discard every reflexive address, so the next punch asks again: they are true only of the
    /// network the machine was on when they were asked.
    pub fn refresh_observed(&self) {
        lock(&self.observed).clear();
    }

    /// The one relay ledger of this presence (ADR-012 N-45).
    #[must_use]
    pub fn ledger(&self) -> &Arc<CircuitLedger> {
        &self.ledger
    }

    /// The nearby group (ADR-012 N-44), opened once for the first node that asks, and what it
    /// hears from now on. `None` if the group cannot be opened here.
    pub fn nearby(&self) -> Option<(Arc<Nearby>, broadcast::Receiver<Heard>)> {
        let mut group = lock(&self.nearby);
        if group.is_none() {
            let nearby = Arc::new(Nearby::open().ok()?);
            let (heard, _) = broadcast::channel(64);
            let (hear, tx) = (Arc::clone(&nearby), heard.clone());
            let task = tokio::spawn(async move {
                while let Ok(said) = hear.hear().await {
                    let _ = tx.send(said);
                }
            })
            .abort_handle();
            *group = Some(NearbyGroup {
                nearby,
                heard,
                task,
            });
        }
        group
            .as_ref()
            .map(|g| (Arc::clone(&g.nearby), g.heard.subscribe()))
    }

    /// **A node gone without detaching** — its actor panicked (ADR-026 L-6): take it off the
    /// exchange and close every connection it had, as stopping. Nothing of any other node's is
    /// touched.
    pub fn evict(&self, local: &Digest32) {
        self.shared.evict(local);
    }

    /// Bind a presence on `addr` ([`SharedEndpoint::bind`]).
    ///
    /// # Errors
    /// As [`SharedEndpoint::bind`].
    pub fn bind(addr: std::net::SocketAddr) -> Result<Arc<Self>> {
        Ok(Self::start(SharedEndpoint::bind(addr)?))
    }

    /// **Attach a node**: register it on the endpoint with a fresh instance, and give it its view
    /// and its inbound connections. The first attach starts the accept loop, once the node is
    /// registered, so a dial that arrived while the daemon was starting is answered by it.
    ///
    /// **Only the first node.** A node attached later is refused in its own gap, as one not
    /// attached: waiting for a node that is on disk but not attached would tell a dialler which
    /// nodes this daemon holds (ADR-011 requirement 32, ADR-026 G-1).
    ///
    /// # Errors
    /// As [`SharedEndpoint::register`]: the node is attached here already.
    pub fn attach(&self, signer: Arc<dyn RootSigner + Send + Sync>) -> Result<NodeLink> {
        let (tx, inbound) = mpsc::channel(INBOUND_QUEUE);
        let endpoint = self.shared.register(signer, Some(tx))?;
        lock(&self.accept).get_or_insert_with(|| {
            spawn_accept_loop(Arc::clone(&self.shared), self.bursts.clone())
        });
        Ok(NodeLink {
            endpoint: Arc::new(endpoint),
            inbound,
        })
    }

    /// Register the daemon's separate management role on the shared socket. The caller starts
    /// accepting after initial node attachments, so their identities are not refused mid-start.
    pub fn attach_management(&self, signer: Arc<dyn RootSigner + Send + Sync>) -> Result<NodeLink> {
        let (tx, inbound) = mpsc::channel(INBOUND_QUEUE);
        let endpoint = self.shared.register_management(signer, tx)?;
        Ok(NodeLink {
            endpoint: Arc::new(endpoint),
            inbound,
        })
    }

    /// Accept management connections after startup, including a daemon with no Ready nodes.
    /// A node attachment may already have started this same loop.
    pub fn accept_management(&self) {
        lock(&self.accept).get_or_insert_with(|| {
            spawn_accept_loop(Arc::clone(&self.shared), self.bursts.clone())
        });
    }

    /// The shared endpoint.
    #[must_use]
    pub fn shared(&self) -> &Arc<SharedEndpoint> {
        &self.shared
    }

    /// The handshake bursts the gate reports, for a node to say.
    #[must_use]
    pub fn bursts(&self) -> broadcast::Receiver<HandshakeBurst> {
        self.bursts.subscribe()
    }

    /// **Close the presence** — the daemon stopping: the accept loop ends, the endpoint and every
    /// connection on it close, and the closes are given a moment to leave. Returns, for the
    /// daemon's log, what became of each port mapping it held: deleted (the gateway answered the
    /// deletion with success), refused, or not answered within `UNMAP_PATIENCE` (N-56).
    pub async fn close(&self) -> Vec<String> {
        if let Some(accept) = lock(&self.accept).take() {
            accept.abort();
        }
        if let Some(mapper) = lock(&self.mapper).take() {
            mapper.abort();
        }
        if let Some(g) = lock(&self.nearby).take() {
            g.task.abort();
        }
        if let Some(watcher) = lock(&self.watcher).take() {
            watcher.abort();
        }
        // **Every mapping it holds is deleted** (N-56; N-43: the daemon's stop unmaps, a node's
        // detach never does): timed ones, which would otherwise hold a port on the gateway for
        // the rest of their lifetime, and a UPnP router's permanent one — and what a gateway
        // race may still hold (N-57): a loser's grant not yet deleted, a winner not yet taken,
        // and what a request still unanswered may have made, by its nonce. Best-effort, all at
        // once, and bounded by UNMAP_PATIENCE in all, while the endpoint's closes leave.
        let mut unmaps = tokio::task::JoinSet::new();
        let held = std::mem::take(&mut lock(&self.mapping).held);
        // A held mapping is said by name; what a race may hold is deleted blind, and said only
        // if the gateway answered it.
        let mut asked: Vec<(String, bool)> = Vec::new();
        for m in held {
            let what = m.describe();
            asked.push((what.clone(), true));
            unmaps.spawn(async move { (what, crate::nat::portmap::unmap(&m).await) });
        }
        for m in self.races.to_delete() {
            let what = m.describe();
            asked.push((what.clone(), false));
            unmaps.spawn(async move { (what, crate::nat::portmap::unmap(&m).await) });
        }
        let mut said: Vec<String> = Vec::new();
        let mut done: Vec<String> = Vec::new();
        let unmapped = async {
            let _ = tokio::time::timeout(crate::nat::portmap::UNMAP_PATIENCE, async {
                while let Some(joined) = unmaps.join_next().await {
                    let Ok((what, result)) = joined else { continue };
                    let held = asked.iter().any(|(w, h)| *h && *w == what);
                    match result {
                        Ok(()) => said.push(format!("deleted the port mapping {what}")),
                        Err(e) if held => {
                            said.push(format!("the port mapping {what} was not deleted: {e}"));
                        }
                        Err(_) => {}
                    }
                    done.push(what);
                }
            })
            .await;
        };
        let flushed = async {
            self.shared.close();
            let _ = tokio::time::timeout(CLOSE_FLUSH, self.shared.wait_idle()).await;
        };
        tokio::join!(unmapped, flushed);
        for (what, held) in &asked {
            if *held && !done.contains(what) {
                said.push(format!(
                    "the port mapping {what} was not deleted: the gateway did not answer within {} s",
                    crate::nat::portmap::UNMAP_PATIENCE.as_secs()
                ));
            }
        }
        said
    }
}

impl Drop for NetPresence {
    fn drop(&mut self) {
        if let Some(accept) = lock(&self.accept).take() {
            accept.abort();
        }
        if let Some(mapper) = lock(&self.mapper).take() {
            mapper.abort();
        }
        if let Some(g) = lock(&self.nearby).take() {
            g.task.abort();
        }
        if let Some(watcher) = lock(&self.watcher).take() {
            watcher.abort();
        }
    }
}

/// **The presence's publish side** (ADR-012, N-43): compose what its nodes advertise — routable
/// addresses, a gateway-mapped one when one can be had, loopback — once for the presence, then
/// renew each granted mapping on RFC 6887's schedule (N-55) and retry a family that got nothing back, until
/// the presence goes. A node asking for a discovery ([`NetPresence::rediscover`]) wakes it early.
fn spawn_mapper(presence: std::sync::Weak<NetPresence>) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        loop {
            // Read at each discovery, not carried over: a network change lets go of a mapping
            // whose internal address is gone (`NetPresence::changed`).
            let (bound, wake, leased, races) = {
                let Some(p) = presence.upgrade() else { return };
                let Ok(bound) = p.shared.local_addr() else {
                    return;
                };
                let (leased, generation) = {
                    let m = lock(&p.mapping);
                    (m.leased(unix_now_ms()), *p.generation.borrow())
                };
                (
                    bound,
                    Arc::clone(&p.rediscover),
                    (leased, generation),
                    Arc::clone(&p.races),
                )
            };
            let (leased, generation) = leased;
            // A new presence has local addresses before any router answers. Publish those
            // first, just as `changed` does: waiting for PCP/NAT-PMP and UPnP here left a
            // Ready wildcard-bound node with no address in status or its room records for
            // the entire gateway retry window. Keep unlock independent of gateway work.
            let initial = {
                let Some(p) = presence.upgrade() else { return };
                let initial = p.advertised.borrow().is_none();
                initial
            };
            if initial {
                let list = crate::nat::reachability::routable_endpoints(bound, &leased).await;
                let Some(p) = presence.upgrade() else { return };
                // Route discovery can overlap a network event. The same lock as `changed`
                // fences this first publication; an old path must not replace its successor.
                let _mapping = lock(&p.mapping);
                if *p.generation.borrow() != generation {
                    continue;
                }
                p.advertised.send_if_modified(|current| {
                    if current.is_some() {
                        return false;
                    }
                    *current = Some(list);
                    true
                });
            }
            let started = unix_now_ms();
            #[cfg(target_os = "ios")]
            let (list, granted, asks) = {
                let _ = &races;
                (
                    crate::nat::reachability::routable_endpoints(bound, &leased).await,
                    Vec::<PortMapping>::new(),
                    crate::nat::reachability::GatewayAsks::default(),
                )
            };
            #[cfg(not(target_os = "ios"))]
            let (list, granted, asks) =
                crate::nat::reachability::advertise_endpoints(bound, &leased, &races).await;
            let due = {
                let Some(p) = presence.upgrade() else { return };
                let now = unix_now_ms();
                let mut m = lock(&p.mapping);
                // **A discovery that spanned a network change is of the network before it**: its
                // addresses are the old ones, and publishing them would undo what the change
                // advertised (N-51). Its grants are for the old network too: deleted, and the
                // discovery runs again at once (the change asked for one).
                if *p.generation.borrow() != generation {
                    // A renewal of a mapping still held is that mapping: kept, not deleted.
                    let fresh: Vec<PortMapping> = granted
                        .into_iter()
                        .filter(|g| {
                            !m.held.iter().any(|h| {
                                h.method == g.method && h.server == g.server && h.nonce == g.nonce
                            })
                        })
                        .collect();
                    drop(m);
                    p.races.release_winners();
                    for stale in fresh {
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                crate::nat::portmap::UNMAP_PATIENCE,
                                crate::nat::portmap::unmap(&stale),
                            )
                            .await;
                        });
                    }
                    continue;
                }
                let due = m.take(&granted, started, now);
                // The winners are held now: the races keep only what the stop must delete.
                p.races.release_winners();
                *lock(&p.asks) = asks;
                p.discoveries
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // Published under the mapping lock, which a change takes to count itself: a
                // change either comes after this (and publishes after it) or is seen above.
                p.advertised.send_replace(Some(list));
                due
            };
            match due {
                Some(at) => {
                    let wait = Duration::from_millis(at.saturating_sub(unix_now_ms()).max(1_000));
                    tokio::select! {
                        () = tokio::time::sleep(wait) => {}
                        () = wake.notified() => {}
                    }
                }
                None => wake.notified().await,
            }
        }
    })
    .abort_handle()
}

/// **Hear the machine's network change** (ADR-012 N-49, N-50): coalesce each burst of the
/// operating system's events, read the machine's shape, and act only on a real change.
fn spawn_watcher(presence: std::sync::Weak<NetPresence>) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let mut before = NetShape::now().await;
        let mut retry = Duration::from_secs(1);
        let mut missed_events = false;
        loop {
            if presence.upgrade().is_none() {
                return;
            }
            let mut watch = match NetWatch::open() {
                Ok(watch) => watch,
                Err(why) => {
                    missed_events = true;
                    if let Some(p) = presence.upgrade() {
                        let mut previous = lock(&p.unwatched);
                        if previous.as_ref() != Some(&why) {
                            eprintln!("vox: {why}; retrying network observation");
                        }
                        *previous = Some(why);
                    }
                    if !cfg!(any(target_os = "macos", target_os = "linux")) {
                        return;
                    }
                    tokio::time::sleep(retry).await;
                    retry = (retry * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            // Opening precedes this snapshot, so events concurrent with recovery stay queued.
            let after = NetShape::now().await;
            let events = if missed_events {
                crate::nat::netwatch::NetworkEvents::missed_interval()
            } else {
                Default::default()
            };
            let change = NetChange::between(&before, &after, &events, unix_now_ms());
            before = after.knowing(&before);
            let Some(p) = presence.upgrade() else { return };
            if lock(&p.unwatched).take().is_some() {
                eprintln!("vox: network observation recovered");
            }
            if let Some(change) = change {
                p.changed(change).await;
            }
            drop(p);
            loop {
                let events = match watch.settled().await {
                    Ok(events) => events,
                    Err(error) => {
                        missed_events = true;
                        let why = format!("the network event socket failed: {error}");
                        eprintln!("vox: {why}; reopening network observation");
                        if let Some(p) = presence.upgrade() {
                            *lock(&p.unwatched) = Some(why);
                        }
                        break;
                    }
                };
                retry = Duration::from_secs(1);
                let after = NetShape::now().await;
                let change = NetChange::between(&before, &after, &events, unix_now_ms());
                // Learning a previously unknown route matters even if this sample cannot
                // establish a change. Otherwise every later route-only move stays invisible.
                before = after.knowing(&before);
                let Some(p) = presence.upgrade() else { return };
                if let Some(change) = change {
                    p.changed(change).await;
                }
            }
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(Duration::from_secs(30));
        }
    })
    .abort_handle()
}

/// **The accept loop and its gate**, moved here from the node (it was `actor::spawn_accept_loop`):
/// one per presence, so the cap is the daemon's, not each node's.
///
/// - An attempt that finds a slot runs at once, on a task of its own.
/// - Past [`HANDSHAKES_IN_FLIGHT`], an attempt whose source address is **not yet validated** gets
///   a QUIC Retry, which a spoofed flood cannot answer and a real peer pays one round trip for.
/// - One that **is** validated waits for a slot on a task of its own, up to [`HANDSHAKE_WAIT`],
///   with at most [`HANDSHAKES_WAITING`] waiting; past either it is refused (V210-86, #278).
///
/// Each finished connection goes to the node its exchange named
/// ([`SharedEndpoint::route`]). **Residual, stated rather than implied:** 64 validated attempts
/// that stall still hold every slot for up to their handshake bound (30 s) plus the exchange's
/// (5 s).
fn spawn_accept_loop(
    shared: Arc<SharedEndpoint>,
    bursts: broadcast::Sender<HandshakeBurst>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let gate = Arc::new(Semaphore::new(HANDSHAKES_IN_FLIGHT));
        let queue = Arc::new(Semaphore::new(HANDSHAKES_WAITING));
        let burst = Arc::new(Mutex::new(Burst::default()));
        while let Some(incoming) = shared.accept_incoming().await {
            if let Ok(permit) = Arc::clone(&gate).try_acquire_owned() {
                lock_burst(&burst).ran(&gate);
                spawn_handshake(Arc::clone(&shared), permit, incoming);
                continue;
            }
            if !incoming.remote_address_validated() {
                // `Err` means this attempt is already a retried one; retrying it again would
                // loop, so it is simply dropped.
                let _ = incoming.retry();
                continue;
            }
            let Ok(place) = Arc::clone(&queue).try_acquire_owned() else {
                let over = {
                    let mut b = lock_burst(&burst);
                    b.counted.refused += 1;
                    b.over()
                };
                incoming.refuse();
                if let Some(over) = over {
                    let _ = bursts.send(over);
                }
                continue;
            };
            lock_burst(&burst).enter(&gate);
            let (shared, gate, burst, bursts) = (
                Arc::clone(&shared),
                Arc::clone(&gate),
                Arc::clone(&burst),
                bursts.clone(),
            );
            tokio::spawn(async move {
                let since = std::time::Instant::now();
                let slot = tokio::time::timeout(HANDSHAKE_WAIT, Arc::clone(&gate).acquire_owned())
                    .await
                    .ok()
                    .and_then(std::result::Result::ok);
                drop(place);
                let over = {
                    let mut b = lock_burst(&burst);
                    if slot.is_some() {
                        b.ran(&gate);
                    } else {
                        b.counted.refused += 1;
                    }
                    b.leave(since.elapsed())
                };
                match slot {
                    Some(permit) => spawn_handshake(shared, permit, incoming),
                    None => incoming.refuse(),
                }
                if let Some(over) = over {
                    let _ = bursts.send(over);
                }
            });
        }
        // **An endpoint that ends while the node runs is said** (`MuxSocket::read_failed`): quinn
        // ends it on an I/O error it reports only on its `tracing` output, and the node then went
        // on running unreachable without a word.
        if !*shared.closed().borrow() {
            eprintln!(
                "vox: this node stopped taking connections: its endpoint ended though nothing \
                 closed it, so nobody can reach it until its daemon restarts"
            );
        }
    })
    .abort_handle()
}

/// One inbound handshake and identity exchange on its own task, holding `permit` throughout,
/// then the connection handed to its node.
fn spawn_handshake(
    shared: Arc<SharedEndpoint>,
    permit: tokio::sync::OwnedSemaphorePermit,
    incoming: quinn::Incoming,
) {
    tokio::spawn(async move {
        let _permit = permit;
        if let Ok(conn) = shared.finish_incoming(incoming, unix_now_ms()).await {
            shared.route(conn);
        }
    });
}
