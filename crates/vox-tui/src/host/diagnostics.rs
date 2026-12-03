//! Bounded public-fingerprint observations; never opens a node or reconciles management.
use super::*;
use std::ops::{Deref, DerefMut};
use std::time::Instant;
use vox_core::node::computer::{DiagnosticState, NodeDiagnostic};

/// Existing slot owner plus a volatile mutation epoch. Every mutable table access invalidates
/// an in-flight inventory scan, including attach/detach/rebuild and same-name replacement.
#[derive(Default)]
pub(super) struct SlotTable {
    slots: BTreeMap<NodeName, Slot>,
    epoch: u64,
}
impl Deref for SlotTable {
    type Target = BTreeMap<NodeName, Slot>;
    fn deref(&self) -> &Self::Target {
        &self.slots
    }
}
impl DerefMut for SlotTable {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.epoch = self.epoch.wrapping_add(1);
        &mut self.slots
    }
}

struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Inode identity and change time detect in-place writes and replacements inside stopped node
/// directories; parent-directory mtime alone cannot. Unsupported metadata stays unconfirmed.
fn metadata_signature(path: &std::path::Path, directory: bool) -> Option<Digest32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path).ok()?;
        if metadata.file_type().is_symlink()
            || (directory && !metadata.is_dir())
            || (!directory && !metadata.is_file())
        {
            return None;
        }
        let fields = [
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime() as u64,
            metadata.mtime_nsec() as u64,
            metadata.ctime() as u64,
            metadata.ctime_nsec() as u64,
        ];
        let mut bytes = [0; 56];
        for (field, output) in fields.iter().zip(bytes.chunks_exact_mut(8)) {
            output.copy_from_slice(&field.to_be_bytes());
        }
        Some(vox_core::hash::sha256(&bytes))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, directory);
        None
    }
}

#[derive(Default, PartialEq, Eq)]
struct InventoryStamp {
    entries: usize,
    digest: Digest32,
}

impl InventoryStamp {
    fn add(&mut self, name: &NodeName, paths: &Paths) -> Option<()> {
        let mut e = vox_core::cbor::Encoder::new();
        e.array(4)
            .text(name.as_str())
            .bytes(&metadata_signature(&paths.profile_dir, true)?)
            .bytes(&metadata_signature(&paths.vault_file(), false)?)
            .bytes(&metadata_signature(&paths.fingerprint_file(), false)?);
        let digest = vox_core::hash::sha256(&e.finish());
        // Commutative digest + exact entry count; no read_dir ordering assumption or all-node
        // vector, and retained only for this single bounded request.
        for (sum, byte) in self.digest.iter_mut().zip(digest) {
            *sum ^= byte;
        }
        self.entries += 1;
        Some(())
    }
}

/// Metadata-before → identity scan → metadata-after. Both metadata passes surround the ENTIRE
/// identity scan: moving a target into an already-read directory cannot prove absence.
struct InventoryScan {
    account: Account,
    iterator: std::fs::ReadDir,
    root: Digest32,
    phase: u8,
    visited: usize,
    before: InventoryStamp,
    after: InventoryStamp,
    found: Option<NodeName>,
    cancelled: Arc<AtomicBool>,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl InventoryScan {
    fn start(
        account: Account,
        cancelled: Arc<AtomicBool>,
        slot: tokio::sync::OwnedSemaphorePermit,
    ) -> Option<Self> {
        Some(Self {
            root: metadata_signature(&account.nodes_dir(), true)?,
            iterator: std::fs::read_dir(account.nodes_dir()).ok()?,
            account,
            phase: 0,
            visited: 0,
            before: InventoryStamp::default(),
            after: InventoryStamp::default(),
            found: None,
            cancelled,
            _slot: slot,
        })
    }

    fn batch(mut self, target: Digest32, deadline: Instant) -> Option<(Self, bool)> {
        for _ in 0..32 {
            if self.cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
                return None;
            }
            let Some(entry) = self.iterator.next() else {
                if metadata_signature(&self.account.nodes_dir(), true)? != self.root {
                    return None;
                }
                if self.phase == 2 {
                    return (self.before == self.after).then_some((self, true));
                }
                self.phase += 1;
                self.visited = 0;
                self.iterator = std::fs::read_dir(self.account.nodes_dir()).ok()?;
                return Some((self, false));
            };
            self.visited += 1;
            if self.visited > 4096 {
                return None;
            }
            let entry = entry.ok()?;
            let kind = entry.file_type().ok()?;
            if !kind.is_dir() || kind.is_symlink() {
                return None;
            }
            let name = NodeName::parse(entry.file_name().to_str()?).ok()?;
            let paths = self.account.node_paths_as_they_are(&name);
            match self.phase {
                0 => self.before.add(&name, &paths)?,
                1 => {
                    let fingerprint = paths.shown_fingerprint_bounded(16 * 1024 * 1024)?;
                    if fingerprint == target {
                        if self.found.is_some() {
                            return None;
                        }
                        self.found = Some(name);
                    }
                }
                2 => self.after.add(&name, &paths)?,
                _ => unreachable!("three bounded inventory phases"),
            }
        }
        Some((self, false))
    }
}

impl Router {
    pub(crate) fn register_node_diagnostics(&self) {
        let weak = Arc::downgrade(&self.inner);
        // Blocking batches retain their permit even after their caller times out.
        let scans = Arc::new(tokio::sync::Semaphore::new(2));
        let registered = self.inner.defaults.computer.register_node_diagnostics(Arc::new(move |target, deadline| {
            let weak = weak.clone();
            let scans = Arc::clone(&scans);
            Box::pin(async move {
                let Ok(scan_slot) = scans.try_acquire_owned() else { return NodeDiagnostic::Unconfirmed; };
                let Some(inner) = weak.upgrade() else { return NodeDiagnostic::Unconfirmed; };
                if inner.stopping.load(Ordering::Acquire) { return NodeDiagnostic::Unconfirmed; }
                let cancellation = Cancel(Arc::new(AtomicBool::new(false)));
                let cancelled = Arc::clone(&cancellation.0);
                let account = inner.account.clone();
                let epoch = {
                    let slots = lock(&inner.slots);
                    let mut observed = None;
                    for slot in slots.values() {
                        if let Slot::Attached(attached) = slot {
                            if attached.fingerprint == Some(target) {
                                if observed.is_some() { return NodeDiagnostic::Unconfirmed; }
                                observed = Some(attached.generation);
                            }
                        }
                    }
                    if let Some(generation) = observed {
                        return NodeDiagnostic::Observed { state: DiagnosticState::Attached, generation };
                    }
                    slots.epoch
                };
                // Do not retain the host owner through filesystem waits.
                drop(inner);
                let start = tokio::task::spawn_blocking(move ||
                    InventoryScan::start(account, cancelled, scan_slot)).await;
                let Ok(Some(mut scan)) = start else { return NodeDiagnostic::Unconfirmed; };
                loop {
                    if Instant::now() >= deadline { return NodeDiagnostic::Unconfirmed; }
                    let batch = tokio::task::spawn_blocking(move || scan.batch(target, deadline)).await;
                    let Ok(Some((next, complete))) = batch else { return NodeDiagnostic::Unconfirmed; };
                    scan = next;
                    if !complete { tokio::task::yield_now().await; continue; }
                    if Instant::now() >= deadline { return NodeDiagnostic::Unconfirmed; }
                    let found = scan.found;
                    let Some(inner) = weak.upgrade() else { return NodeDiagnostic::Unconfirmed; };
                    if inner.stopping.load(Ordering::Acquire) { return NodeDiagnostic::Unconfirmed; }
                    let slots = lock(&inner.slots);
                    if slots.epoch != epoch { return NodeDiagnostic::Unconfirmed; }
                    let Some(name) = found else {
                        // A live identity absent from valid public metadata is not proof of absence.
                        if slots.values().any(|slot| matches!(slot, Slot::Attached(a) if a.fingerprint == Some(target))) {
                            return NodeDiagnostic::Unconfirmed;
                        }
                        return NodeDiagnostic::UnknownAtThisComputer;
                    };
                    let (state, generation) = match slots.get(&name) {
                        Some(Slot::Attached(attached)) if attached.fingerprint == Some(target) => (DiagnosticState::Attached, attached.generation),
                        Some(Slot::Attached(_)) => return NodeDiagnostic::Unconfirmed,
                        Some(Slot::Attaching(_)) => (DiagnosticState::Attaching, epoch),
                        Some(Slot::Detaching(_)) => (DiagnosticState::Detaching, epoch),
                        None if lock(&inner.starting).contains(&name) => (DiagnosticState::Attaching, epoch),
                        None => (DiagnosticState::Detached, epoch),
                    };
                    return NodeDiagnostic::Observed { state, generation };
                }
            })
        }));
        assert!(registered, "node diagnostics provider registered once");
    }
}
