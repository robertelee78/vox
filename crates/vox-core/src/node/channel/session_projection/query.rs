//! Compact Session selection and bounded text reads. Every query answers from the fold the
//! node has published (ADR-037 R4) and revalidates the selected room incarnation, the
//! published inputs and the drive authority it answered for. A fold behind its inputs, or an
//! author whose control effects are not yet current, is said in the answer's [`Revision`],
//! never a refusal of the room; only an absence that the published fold cannot prove is
//! refused as refreshing.

use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::cbor::Decoder;
use crate::error::{Error, Result};
use crate::hash::{sha256_concat, Digest32};
use crate::node::store::Store;

use super::super::ChannelState;
use super::record::{Descriptor, Field, Key};
use super::source::EnvelopeInput;
use super::storage::{Read, Tree};

const CHANGED: &str = crate::node::ipc::SESSIONS_CHANGED;
const REFRESHING: &str = "the room is refreshing saved Sessions; retry";
const PAGE_ROWS: usize = 64;
const TEXT_BYTES: usize = 32 * 1024;

fn opening_fingerprint(read: &Read<'_>, author: &Digest32) -> Result<Option<Digest32>> {
    if !read.header.ready
        || read.header.published.is_none()
        || read
            .find(Tree::Counts, &super::storage::OPENING_FINGERPRINT_MARKER)?
            .is_none()
    {
        return Ok(None);
    }
    let mut hash = Sha256::new();
    hash.update(b"vox/session-opening-fingerprint/v1");
    hash.update(author);
    for lane in 0..4 {
        let value = read
            .find(
                Tree::Counts,
                &super::storage::opening_lane_key(author, lane),
            )?
            .unwrap_or(0);
        hash.update(value.to_be_bytes());
    }
    Ok(Some(hash.finalize().into()))
}
/// What an answer was made from. A continuation naming another basis is told CHANGED and
/// re-reads: the basis changes when the fold publishes new inputs, when the drive authority
/// it answered for changes, and when an author it could not answer becomes current. A row
/// read after its page (its text, validity and summary) is told CHANGED only when its room,
/// the drive authority or its member changed, or that row changed: no longer retained, its
/// author no longer a member or gone, ended unlike listed, or its own text no longer the one
/// the page listed. A fold publishing other Sessions in between leaves the row as listed, and
/// refusing it refused every page read while thousands of Sessions fold (ADR-037 R4).
#[derive(Clone)]
pub(crate) struct Revision {
    incarnation: Arc<std::sync::atomic::AtomicU64>,
    /// The inputs the published fold was built from; `None` before any fold has published.
    published: Option<(u64, u64, u64)>,
    /// The known, refreshing and metadata-visible Drive authors, bound into one hash.
    drive: Digest32,
    member: Option<Digest32>,
    refreshing: Vec<Digest32>,
    provisional: bool,
}

impl Revision {
    /// The authors whose Session control effects are not yet current here, sorted. A known
    /// authorized author's last metadata may remain listed while its content is fetching
    /// (ADR-056 D-4); callers must not treat that row as current content.
    pub fn refreshing(&self) -> &[Digest32] {
        &self.refreshing
    }

    /// Whether this answer came from a fold behind the room's current Session inputs, from
    /// no published fold at all, or during a saved-Session upgrade, restore or import: the
    /// rows are what was last published, and a later listing may show more.
    pub fn provisional(&self) -> bool {
        self.provisional
    }
}

/// One hash over the drive authors an answer was made for and the ones it could not answer
/// for yet. Both lists are sorted by the caller; the length separates them.
pub(super) fn drive_basis(known: &[Digest32], refreshing: &[Digest32]) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(b"vox/session-drive-basis/v1");
    hash.update((known.len() as u64).to_be_bytes());
    for author in known {
        hash.update(author);
    }
    for author in refreshing {
        hash.update(author);
    }
    hash.finalize().into()
}

#[derive(Clone, Copy)]
pub(crate) enum FieldKind {
    Name,
    Harness,
    Cwd,
}

/// A field's compact length/hash. The referenced value is never copied into a
/// listing or a daemon snapshot, regardless of its legal multipart size.
#[derive(Clone, Copy)]
pub(crate) struct Text {
    pub bytes: u64,
    pub hash: Digest32,
}

#[derive(Clone)]
pub(crate) struct Row {
    pub node: Digest32,
    pub id: String,
    pub name: Option<Text>,
    pub harness: Option<Text>,
    pub cwd: Option<Text>,
    pub open: bool,
    pub opened_millis: u64,
    pub ended_millis: Option<u64>,
    pub opening: Digest32,
    pub ended: Option<Digest32>,
    pub can_drive: bool,
}

impl Row {
    fn new(row: Descriptor, can_drive: bool) -> Self {
        let text = |field: Field| Text {
            bytes: field.bytes,
            hash: field.hash,
        };
        Self {
            node: row.node,
            id: row.id,
            name: row.name.map(text),
            harness: row.harness.map(text),
            cwd: row.cwd.map(text),
            open: row.ended.is_none(),
            opened_millis: row.position.created,
            ended_millis: row.ended.map(|end| end.position.created),
            opening: row.opening.position.hash,
            ended: row.ended.map(|end| end.position.hash),
            can_drive,
        }
    }
}

pub(crate) struct TextPage {
    pub bytes: Vec<u8>,
    pub next: Option<u64>,
}

#[derive(Clone)]
pub(crate) enum Query {
    SelectionRevision,
    Waiting,
    Pending {
        after: Option<crate::node::sessions::PendingCursor>,
    },
    Summary {
        opening: Digest32,
        revision: Revision,
    },
    Lifecycle {
        before: Option<crate::node::sessions::LifecycleCursor>,
        not_before: Option<u64>,
        limit: usize,
    },
    HasOpen {
        node: Digest32,
    },
    Join {
        node: Digest32,
    },
    Page {
        open_only: bool,
        after: Option<Digest32>,
        revision: Option<Revision>,
        limit: usize,
    },
    /// The listed row (`opening`, and its end as listed: `None` while it was open) is still
    /// that row: retained, its author still a member who has not left, ended as listed.
    Validate {
        opening: Digest32,
        ended: Option<Digest32>,
        revision: Revision,
    },
    Lookup {
        node: Digest32,
        id: String,
    },
    Exact {
        node: Digest32,
        id: String,
    },
    /// Select a whole id without walking other Sessions. Only currently visible authors
    /// participate in ambiguity; hidden identifiers are indistinguishable from unknown ones.
    SelectExact {
        node: Option<Digest32>,
        id: String,
    },
    /// One exact opening, including its end, for bounded receipt retention.
    Opening {
        node: Digest32,
        opening: Digest32,
    },
    Text {
        opening: Digest32,
        field: FieldKind,
        /// The field as the page listed it; another text under the opening is CHANGED.
        listed: Text,
        after: Option<u64>,
        revision: Revision,
    },
}

pub(crate) enum Reply {
    SelectionRevision(Digest32),
    /// The waiting count, and whether it is catching up (ADR-056 D-4): then it is what the
    /// view held, not the room's count.
    Waiting {
        waiting: u64,
        catching_up: bool,
    },
    Pending {
        targets: Vec<crate::node::sessions::PendingTarget>,
        next: Option<crate::node::sessions::PendingCursor>,
        /// What is indexed so far: a request missing from it is not proven answered.
        catching_up: bool,
    },
    Summary {
        summary: crate::node::ipc::SessionSummary,
        /// The Session's activity is catching up: the entries are counted, the waiting
        /// requests are what the activity index held.
        catching_up: bool,
    },
    Lifecycle {
        rows: Vec<(Row, crate::node::sessions::LifecycleCursor)>,
        older: bool,
        revision: Revision,
    },
    HasOpen(bool),
    Page {
        rows: Vec<Row>,
        more: bool,
        revision: Revision,
    },
    Valid,
    Lookup(Option<Row>),
    Text(TextPage),
}

pub(crate) enum Failure {
    Storage(Error),
    Request(&'static str),
}
impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self::Storage(e)
    }
}
type Answer<T> = std::result::Result<T, Failure>;

fn hash_key(hash: &Digest32) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(hash);
    key
}

pub(super) fn lifecycle_key(author: &Digest32, at: u64, id: u64, ended: bool) -> Key {
    let mut key = hash_key(author);
    key[32..40].copy_from_slice(&at.to_be_bytes());
    key[40..48].copy_from_slice(&id.to_be_bytes());
    key[48] = u8::from(ended);
    key
}

fn previous_lifecycle(
    read: &Read<'_>,
    authors: &[Digest32],
    before: Option<(u64, u64, bool)>,
) -> Result<Option<(Key, u64)>> {
    let mut selected: Option<(Key, u64)> = None;
    for author in authors {
        let bound = before.map_or_else(
            || {
                let mut key = [255; 64];
                key[..32].copy_from_slice(author);
                key
            },
            |(time, id, ended)| lifecycle_key(author, time, id, ended),
        );
        if let Some((key, id)) = read.previous(Tree::Lifecycle, Some(bound))? {
            if key[..32] == author[..]
                && selected
                    .as_ref()
                    .is_none_or(|(old, _)| key[32..] > old[32..])
            {
                selected = Some((key, id));
            }
        }
    }
    Ok(selected)
}

fn descriptor(read: &Read<'_>, id: u64) -> Result<Descriptor> {
    let bytes = read.descriptor(id)?;
    let mut d = Decoder::new(&bytes);
    let row = Descriptor::read(&mut d)?;
    d.finish()?;
    Ok(row)
}

fn live_descriptor(read: &Read<'_>, id: u64) -> Result<Option<Descriptor>> {
    let mut row = descriptor(read, id)?;
    if !read.retained(row.opening)? {
        return Ok(None);
    }
    let mut checked = (row.opening, true);
    // A later opening can remain current after an older name/harness field expires.
    // Keep the Session and the fields that remain available, not a dangling text locator.
    for field in [&mut row.name, &mut row.harness, &mut row.cwd] {
        if let Some(saved) = field {
            let source = saved.envelope.first;
            if checked.0 != source {
                checked = (source, read.retained(source)?);
            }
            if !checked.1 {
                *field = None;
            }
        }
    }
    Ok(Some(row))
}

/// Resolve a locator only through an authorized author's index before reading its descriptor.
/// A guessed opening from a hidden author has the same result as an unknown opening.
fn visible_opening(
    read: &Read<'_>,
    opening: &Digest32,
    authors: &[Digest32],
) -> Result<Option<u64>> {
    let Some(id) = read.find(Tree::OpeningHash, &hash_key(opening))? else {
        return Ok(None);
    };
    for author in authors {
        let mut key = hash_key(author);
        key[32..40].copy_from_slice(&id.to_be_bytes());
        if read.find(Tree::AuthorOpenings, &key)? == Some(id) {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

fn next(
    read: &Read<'_>,
    authors: &[Digest32],
    mut after: u64,
    open_only: bool,
    retired_remaining: &mut usize,
) -> Answer<Option<(u64, Descriptor)>> {
    if read.header.locality {
        let mut cursor = if after == 0 {
            None
        } else {
            Some(descriptor(read, after)?.position.key())
        };
        loop {
            let mut candidate = None;
            for author in authors {
                let root = read
                    .find(
                        if open_only {
                            Tree::ChronOpenSessions
                        } else {
                            Tree::ChronOpenings
                        },
                        &hash_key(author),
                    )?
                    .unwrap_or(0);
                if let Some((position, id)) = read.nested_next(root, cursor)? {
                    if candidate.is_none_or(|(old, _)| position < old) {
                        candidate = Some((position, id));
                    }
                }
            }
            let Some((position, id)) = candidate else {
                return Ok(None);
            };
            if let Some(row) = live_descriptor(read, id)? {
                return Ok(Some((id, row)));
            }
            *retired_remaining = retired_remaining.saturating_sub(1);
            if *retired_remaining == 0 {
                return Err(Failure::Request(REFRESHING));
            }
            cursor = Some(position);
        }
    }
    loop {
        let mut next = None;
        // Choose the minimum using only locators. Metadata/body validation belongs to that
        // one selected row, not every competing author's head for every emitted row.
        for author in authors {
            let mut key = hash_key(author);
            key[32..40].copy_from_slice(&after.to_be_bytes());
            if let Some((found, id)) = read.next(
                if open_only {
                    Tree::OpenSessions
                } else {
                    Tree::AuthorOpenings
                },
                Some(key),
            )? {
                if found[..32] == author[..] && next.is_none_or(|old| id < old) {
                    next = Some(id);
                }
            }
        }
        let Some(id) = next else { return Ok(None) };
        if let Some(row) = live_descriptor(read, id)? {
            return Ok(Some((id, row)));
        }
        *retired_remaining = retired_remaining.saturating_sub(1);
        if *retired_remaining == 0 {
            return Err(Failure::Request(REFRESHING));
        }
        after = id;
    }
}

impl ChannelState {
    /// Resolve current Drive authority against the same committed roots as the answer.
    /// Current in-memory revocations remain authoritative; storage never escapes the pin.
    pub(in crate::node::channel) fn drive_from_known_view(
        &self,
        view: &super::super::entry_store::RenderView<'_>,
    ) -> Result<(Vec<Digest32>, Vec<Digest32>)> {
        if self.is_member_removed_in(view.read_index(), &self.me())? {
            // Removal revokes live Session authority; it is not a failed store read.
            return Ok((Vec::new(), Vec::new()));
        }
        let me = self.me();
        let held: std::collections::BTreeSet<Digest32> = self
            .drive
            .receivers
            .keys()
            .map(|(author, _)| *author)
            .collect();
        let mut known = std::collections::BTreeSet::new();
        let mut refreshing = std::collections::BTreeSet::new();
        for author in held {
            if author == me {
                continue;
            }
            if let Some(policy) = super::private_controls::read(
                view.snapshot(),
                &self.sek,
                &self.channel_id,
                super::private_controls::Slot::Current {
                    author,
                    recipient: me,
                },
            )? {
                let author_removed = self.is_member_removed_in(view.read_index(), &author)?;
                if !author_removed
                    && policy.control.current_holder(&me, |peer| {
                        (self.is_member(peer) && !self.has_left(peer))
                            .then(|| self.admission(peer).0)
                    })
                {
                    known.insert(author);
                }
                continue;
            }
            if !self.current_session_control_ready_in(view.read_index(), &author)? {
                refreshing.insert(author);
                continue;
            }
            match self.drive_kept_in(view, &author)? {
                Some(true) => {
                    known.insert(author);
                }
                Some(false) => {}
                None => {
                    refreshing.insert(author);
                }
            }
        }
        known.insert(me);
        Ok((
            known.into_iter().collect(),
            refreshing.into_iter().collect(),
        ))
    }

    /// Metadata visibility retains only a positive current or last-decided Drive answer.
    /// Unknown facts never grant visibility; a known withdrawal wins during refresh.
    fn visible_session_authors<'a>(
        &self,
        view: &super::super::entry_store::RenderView<'_>,
        authors: &'a [Digest32],
        refreshing: &[Digest32],
    ) -> Result<std::borrow::Cow<'a, [Digest32]>> {
        let member = |author: &Digest32| self.is_member(author) && !self.has_left(author);
        let mut visible = std::borrow::Cow::Borrowed(authors);
        for author in refreshing {
            if member(author) && self.drive_kept_in(view, author)? == Some(true) {
                visible.to_mut().push(*author);
            }
        }
        if authors.iter().any(|author| !member(author)) {
            visible.to_mut().retain(member);
        }
        if let std::borrow::Cow::Owned(visible) = &mut visible {
            visible.sort_unstable();
        }
        Ok(visible)
    }

    /// Whether this node drives `author`'s Sessions by the control facts committed here; none
    /// while those facts are refreshing. For an author whose newer controls have not arrived,
    /// it is the answer last decided, which a listing shows (ADR-056 D-4): never an unknown
    /// shown as a no. Admission decides only by [`Self::drive_from_known_view`].
    fn drive_kept_in(
        &self,
        view: &super::super::entry_store::RenderView<'_>,
        author: &Digest32,
    ) -> Result<Option<bool>> {
        let me = self.me();
        if let Some(policy) = super::private_controls::read(
            view.snapshot(),
            &self.sek,
            &self.channel_id,
            super::private_controls::Slot::Current {
                author: *author,
                recipient: me,
            },
        )? {
            let removed = self.is_member_removed_in(view.read_index(), author)?
                || self.is_member_removed_in(view.read_index(), &me)?;
            let holder = !removed
                && policy.control.current_holder(&me, |peer| {
                    (self.is_member(peer) && !self.has_left(peer)).then(|| self.admission(peer).0)
                });
            return Ok(Some(holder));
        }
        let announced = self.floor_author(view.transaction(), author)?.announced;
        let newest = match announced {
            Some(generation) => Some(generation),
            None => match self.legacy_drive_generation_in(view.snapshot(), author) {
                Ok(generation) => generation,
                Err(Error::StreamRefused("Session control facts are refreshing")) => {
                    return Ok(None)
                }
                Err(error) => return Err(error),
            },
        };
        // This node drives the author's Sessions while the author has not changed its key
        // away from it (ADR-029 CL-3, SC-2b): it holds the newest generation, or the author's
        // signed floor names it at that generation (committed before the release is sent),
        // so keeping drive while another member loses it is never shown lost and regained.
        // A key-package still to be opened says nothing by itself: it may carry a
        // generation the author has since changed away from this node.
        Ok(Some(match newest {
            None => true,
            Some(generation) => {
                self.drive.receivers.contains_key(&(*author, generation))
                    || super::floor_index::newest_names(
                        view.snapshot(),
                        &self.sek,
                        &self.channel_id,
                        (author, &self.me()),
                        generation,
                    )?
            }
        }))
    }

    /// An opaque change token, including private-only inputs and room reincarnation.
    /// It carries no Session body, metadata string, or all-Session array.
    pub(crate) fn sessions_revision(&self, store: &Store) -> Result<Digest32> {
        if let Some(resource) = self.history_read_resource() {
            return resource.with_snapshot(|_, view, _| self.sessions_revision_view(view));
        }
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        self.sessions_revision_view(&view)
    }

    fn sessions_revision_view(
        &self,
        view: &super::super::entry_store::RenderView<'_>,
    ) -> Result<Digest32> {
        let read = Read::existing(view.snapshot(), &self.sek, &self.channel_id)?;
        let private = read.as_ref().map_or(0, |r| r.header.private_generation);
        let activity = read.as_ref().map_or(0, |r| r.header.activity_generation);
        let published = read
            .as_ref()
            .and_then(|r| r.header.published)
            .unwrap_or_default();
        let mut h = Sha256::new();
        h.update(b"vox/session-display/v1");
        h.update(view.history_instance());
        h.update(view.session_revision().to_be_bytes());
        h.update(private.to_be_bytes());
        h.update(activity.to_be_bytes());
        // Completing bounded repair changes what the next query can return even
        // without another incoming row. Publish that transition to every client.
        if let Some(read) = &read {
            h.update(read.header.publication.to_be_bytes());
            h.update([u8::from(read.header.activity.caught_up())]);
            h.update(read.header.activity.applied.to_be_bytes());
            h.update(read.header.activity.invalidated.to_be_bytes());
            h.update([u8::from(read.header.activity.waiting.ready)]);
            h.update(read.header.activity.waiting.root.to_be_bytes());
            h.update(read.header.activity.waiting.metadata.to_be_bytes());
        }

        h.update(self.legacy_sessions.display_revision().to_be_bytes());
        h.update(published.0.to_be_bytes());
        h.update(published.1.to_be_bytes());
        // An author becoming current, a fold publishing for the first time and a saved-Session
        // upgrade ending each change what a listing can show (ADR-037 R4): wake every client.
        let (known, refreshing) = self.drive_from_known_view(view)?;
        h.update(drive_basis(&known, &refreshing));
        h.update(drive_basis(
            &self.visible_session_authors(view, &known, &refreshing)?,
            &[],
        ));
        h.update([u8::from(read.as_ref().is_some_and(|r| r.header.ready))]);
        h.update([u8::from(self.needs_session_upgrade())]);
        Ok(h.finalize().into())
    }

    /// The published retained opening set for one author, independent of activity,
    /// rebuild allocation and publication identity. Exactly five fixed tree lookups.
    pub(crate) fn author_opening_fingerprint(
        &self,
        store: &Store,
        author: &Digest32,
    ) -> Result<Option<Digest32>> {
        let fingerprint = |view: &super::super::entry_store::RenderView<'_>| {
            let Some(read) = Read::existing(view.snapshot(), &self.sek, &self.channel_id)? else {
                return Ok(None);
            };
            opening_fingerprint(&read, author)
        };
        if let Some(resource) = self.history_read_resource() {
            return resource.with_snapshot(|_, view, _| fingerprint(view));
        }
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        fingerprint(&view)
    }

    /// A constant-size overflow baseline over the bounded author roster, from one snapshot.
    pub(in crate::node::channel) fn private_opening_basis(
        &self,
        store: &Store,
    ) -> Result<Option<Digest32>> {
        let basis = |view: &super::super::entry_store::RenderView<'_>| {
            let Some(read) = Read::existing(view.snapshot(), &self.sek, &self.channel_id)? else {
                return Ok(None);
            };
            let mut hash = Sha256::new();
            hash.update(b"vox/private-refetch-opening-basis/v1");
            for author in self.authors.keys() {
                let Some(fingerprint) = opening_fingerprint(&read, author)? else {
                    return Ok(None);
                };
                hash.update(author);
                hash.update(fingerprint);
            }
            Ok(Some(hash.finalize().into()))
        };
        if let Some(resource) = self.history_read_resource() {
            return resource.with_snapshot(|_, view, _| basis(view));
        }
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        basis(&view)
    }

    pub(crate) fn session_query(
        &mut self,
        store: &Store,
        query: Query,
        max_bytes: usize,
        now: u64,
    ) -> std::result::Result<Reply, String> {
        self.session_query_typed(store, query, max_bytes, now)
            .map_err(|failure| match failure {
                Failure::Request(reason) => reason.into(),
                Failure::Storage(error) => error.to_string(),
            })
    }

    pub(crate) fn session_query_typed(
        &mut self,
        store: &Store,
        query: Query,
        max_bytes: usize,
        now: u64,
    ) -> Answer<Reply> {
        let now = self
            .observe_retention_now(store, now)
            .map_err(Failure::Storage)?;
        let resource = self.history_read_resource();
        if self.poisoned.get()
            && !resource
                .as_ref()
                .is_some_and(|read| read.has_pending_snapshot())
        {
            return Err(Failure::Storage(self.save_failure()));
        }
        let result = match resource {
            Some(resource) => resource
                .with_snapshot_at(now, |_, view, _, at| {
                    Ok(self.session_query_view(view, query, max_bytes, at))
                })
                .map_err(Failure::Storage)
                .and_then(|answer| answer),
            None => self
                .entries
                .render_view(store, &self.sek, &self.channel_id)
                .map_err(Failure::Storage)
                .and_then(|view| self.session_query_view(&view, query, max_bytes, now)),
        };
        if let Err(Failure::Storage(error)) = &result {
            if !matches!(error, Error::StreamRefused(super::super::history::CHANGED)) {
                self.poison(error);
            }
        }
        result
    }

    fn session_query_view<'a>(
        &'a self,
        view: &'a super::super::entry_store::RenderView<'a>,
        query: Query,
        max_bytes: usize,
        now: u64,
    ) -> Answer<Reply> {
        let (authors, refreshing) = self.drive_from_known_view(view)?;
        let visible = self.visible_session_authors(view, &authors, &refreshing)?;
        let me = self.me();
        let read = Read::existing(view.snapshot(), &self.sek, &self.channel_id)?
            .map(|read| read.with_sources(self, view, now));
        let public = view.session_revision();
        let published = read.as_ref().and_then(|read| {
            read.header
                .published
                .map(|(public, private)| (public, private, read.header.publication))
        });
        let dirty = read
            .as_ref()
            .map(|read| read.next(Tree::MetadataDirty, None))
            .transpose()?
            .flatten()
            .is_some();
        // The published fold is the answer. It is provisional while the fold is behind
        // the room's inputs or has never published, and while a saved-Session upgrade,
        // restore, import or pending render runs: rows may still be added. What was
        // last published is shown and said to be provisional, and the next publication
        // changes the basis so every page re-reads. Expiry only ever removes rows and
        // applies per row where bodies are read; it makes no absence unproven.
        let provisional = read.as_ref().is_none_or(|read| {
            !read.header.ready
                || read.header.published != Some((public, read.header.private_generation))
        }) || dirty
            || self.needs_session_upgrade();
        if matches!(&query, Query::SelectionRevision) {
            let mut hash = Sha256::new();
            hash.update(b"vox/session-selection/v1");
            hash.update(view.history_instance());
            hash.update(public.to_be_bytes());
            hash.update(
                read.as_ref()
                    .map_or(0, |r| r.header.private_generation)
                    .to_be_bytes(),
            );
            hash.update(self.legacy_sessions.display_revision().to_be_bytes());
            hash.update([u8::from(published.is_some())]);
            if let Some((public, private, publication)) = published {
                hash.update(public.to_be_bytes());
                hash.update(private.to_be_bytes());
                hash.update(publication.to_be_bytes());
            }
            hash.update(drive_basis(&authors, &refreshing));
            hash.update(drive_basis(&visible, &[]));
            hash.update([u8::from(read.as_ref().is_some_and(|r| r.header.ready))]);
            hash.update([u8::from(self.needs_session_upgrade())]);
            hash.update(self.effective_retention().to_be_bytes());
            hash.update(self.effective_step_retention().to_be_bytes());
            let members = self.members();
            hash.update((members.len() as u64).to_be_bytes());
            for member in members {
                hash.update(member);
            }
            return Ok(Reply::SelectionRevision(hash.finalize().into()));
        }
        let revision = Revision {
            incarnation: self.gen.clone(),
            published,
            drive: sha256_concat(&[
                &drive_basis(&authors, &refreshing),
                &drive_basis(&visible, &[]),
            ]),
            member: None,
            refreshing: refreshing.clone(),
            provisional,
        };
        // A row read after its page: its room, the drive authority and its member.
        let still = |previous: &Revision| -> Answer<()> {
            if !Arc::ptr_eq(&previous.incarnation, &revision.incarnation)
                || previous.drive != revision.drive
                || previous.member.is_some_and(|node| !self.is_member(&node))
            {
                return Err(Failure::Request(CHANGED));
            }
            Ok(())
        };
        // A continuing page: also the fold its earlier pages were selected from.
        let check = |previous: &Revision| -> Answer<()> {
            still(previous)?;
            if previous.published != revision.published {
                return Err(Failure::Request(CHANGED));
            }
            Ok(())
        };
        // A held author's refreshing permission is waiting, not a negative answer (D-4).
        // This is author-scoped and identical for every id, before any hidden lookup.
        let target = match &query {
            Query::HasOpen { node }
            | Query::Lookup { node, .. }
            | Query::Exact { node, .. }
            | Query::Opening { node, .. }
            | Query::SelectExact {
                node: Some(node), ..
            } => Some(node),
            _ => None,
        };
        if let Some(node) = target {
            if self.is_member(node)
                && refreshing.contains(node)
                && self.drive_kept_in(view, node)? != Some(false)
            {
                #[cfg(feature = "authority-candidate")]
                if view.read_index().has_current_witness(node)?
                    && view
                        .read_index()
                        .current_session_sources(node, super::super::current::wall())?
                        .is_none()
                {
                    // Missing verified permission history is not bounded projection work.
                    return Err(Failure::Request(
                        "Session access is waiting for verified permission history; answer at the originating computer",
                    ));
                }
                return Err(Failure::Request(REFRESHING));
            }
        }
        // Authorize before any identifier lookup. Neither a retained descriptor nor a
        // provisional fold may distinguish a hidden id from an unknown id.
        match &query {
            Query::HasOpen { node } if !visible.contains(node) => {
                return Ok(Reply::HasOpen(false));
            }
            Query::Lookup { node, .. } if !visible.contains(node) => {
                return Ok(Reply::Lookup(None));
            }
            Query::Exact { node, .. }
            | Query::Opening { node, .. }
            | Query::SelectExact {
                node: Some(node), ..
            } if !visible.contains(node) => {
                return Ok(Reply::Page {
                    rows: Vec::new(),
                    more: false,
                    revision,
                });
            }
            _ => {}
        }
        // A provisional fold proves no absence: a Session it does not hold may be among
        // the unfolded inputs, and "none" would let an idempotent opening post twice.
        let proven = |found: bool| -> Answer<()> {
            if !found && provisional {
                return Err(Failure::Request(REFRESHING));
            }
            Ok(())
        };
        let Some(read) = read else {
            // No fold has run here yet: nothing is known, and every answer says so.
            return match query {
                Query::SelectionRevision => unreachable!("selection revision answered above"),
                Query::Waiting => Ok(Reply::Waiting {
                    waiting: 0,
                    catching_up: true,
                }),
                Query::Pending { .. } => Ok(Reply::Pending {
                    targets: Vec::new(),
                    next: None,
                    catching_up: true,
                }),
                Query::Lifecycle { .. } => Ok(Reply::Lifecycle {
                    rows: Vec::new(),
                    older: false,
                    revision,
                }),
                Query::SelectExact { .. } => Ok(Reply::Page {
                    rows: Vec::new(),
                    more: false,
                    revision,
                }),
                Query::Page {
                    revision: previous, ..
                } => {
                    if let Some(previous) = &previous {
                        check(previous)?;
                    }
                    Ok(Reply::Page {
                        rows: Vec::new(),
                        more: false,
                        revision,
                    })
                }
                Query::Join { node } => {
                    if node != me
                        && self.is_member(&node)
                        && (authors.contains(&node) || refreshing.contains(&node))
                    {
                        return Err(Failure::Request(REFRESHING));
                    }
                    Ok(Reply::Page {
                        rows: Vec::new(),
                        more: false,
                        revision: Revision {
                            member: Some(node),
                            ..revision
                        },
                    })
                }
                Query::HasOpen { node } if node == me => Ok(Reply::HasOpen(false)),
                Query::HasOpen { .. }
                | Query::Exact { .. }
                | Query::Lookup { .. }
                | Query::Opening { .. } => Err(Failure::Request(REFRESHING)),
                Query::Summary { .. } | Query::Text { .. } | Query::Validate { .. } => {
                    Err(Failure::Request(CHANGED))
                }
            };
        };
        let mut retired_remaining = PAGE_ROWS;
        match query {
            Query::SelectionRevision => unreachable!("selection revision answered above"),
            Query::Summary {
                opening,
                revision: previous,
            } => {
                still(&previous)?;
                let descriptor_id =
                    visible_opening(&read, &opening, &authors)?.ok_or(Failure::Request(CHANGED))?;
                let row =
                    live_descriptor(&read, descriptor_id)?.ok_or(Failure::Request(CHANGED))?;
                if !authors.contains(&row.node) {
                    return Err(Failure::Request(CHANGED));
                }
                let mut entries = 0u64;
                let mut newest: Option<(u64, Digest32)> = None;
                for author in &authors {
                    let group = super::activity_index::group(&row.id, author);
                    entries = entries
                        .checked_add(
                            read.find(Tree::ActivityCounts, &hash_key(&group))?
                                .unwrap_or(0),
                        )
                        .ok_or(Error::MalformedAtRest("Session entry count exhausted"))?;
                    let mut bound = [255; 64];
                    bound[..32].copy_from_slice(&group);
                    if let Some((key, id)) = read.previous(Tree::ActivityRaw, Some(bound))? {
                        if key[..32] == group && newest.is_none_or(|(old, _)| id > old) {
                            let fact = super::activity_index::fact(&read, id)?;
                            if fact.author != *author || fact.session != row.id {
                                return Err(Error::MalformedAtRest("Session newest binding").into());
                            }
                            newest = Some((id, fact.hash));
                        }
                    }
                }
                let waiting = if row.ended.is_none() {
                    read.activity_find(
                        super::activity_state::ActivityTree::PendingCount,
                        &hash_key(&super::activity_index::group(&row.id, &row.node)),
                    )?
                    .unwrap_or(0)
                } else {
                    0
                };
                Ok(Reply::Summary {
                    summary: crate::node::ipc::SessionSummary {
                        entries,
                        newest: newest.map(|(_, hash)| hash),
                        waiting: u32::try_from(waiting).unwrap_or(u32::MAX),
                    },
                    catching_up: !read.header.activity.caught_up(),
                })
            }
            Query::Pending { after } => {
                use super::activity_index::{arrival_key, fact_if};
                use super::activity_state::ActivityTree;
                let stamp = self.sessions_revision_view(view)?;
                if after.is_some_and(|c| c.revision != stamp) {
                    return Err(Failure::Request(CHANGED));
                }
                let mut cursor = after.map(|c| c.after);
                let mut targets = Vec::new();
                let mut complete = false;
                for _ in 0..256 {
                    if targets.len() == 64 {
                        break;
                    }
                    let Some((key, id)) =
                        read.activity_next(ActivityTree::RoomPending, cursor.map(arrival_key))?
                    else {
                        complete = true;
                        break;
                    };
                    if key != arrival_key(id) {
                        return Err(Error::MalformedAtRest("Session pending cursor binding").into());
                    }
                    cursor = Some(id);
                    // A row of a view that is behind whose fact is gone (ADR-056 D-4).
                    let Some(f) = fact_if(&read, id)? else {
                        continue;
                    };
                    if !authors.contains(&f.author) {
                        continue;
                    }
                    let reference = f
                        .outcome_reference()
                        .ok_or(Error::MalformedAtRest("Session pending request reference"))?;
                    // The stored-rank form left a resolved request listed until cleanup.
                    if read
                        .activity_find(
                            ActivityTree::Resolutions,
                            &hash_key(&super::activity_fold::authored_reference(&f, &reference)),
                        )?
                        .is_some()
                    {
                        continue;
                    }
                    let group = sha256_concat(&[
                        b"vox/session-projection/id/v1",
                        &f.author,
                        f.session.as_bytes(),
                    ]);
                    let Some(row_id) = read.find(Tree::Groups, &hash_key(&group))? else {
                        continue;
                    };
                    let Some(row) = live_descriptor(&read, row_id)? else {
                        continue;
                    };
                    if row.node != f.author || row.id != f.session {
                        return Err(
                            Error::MalformedAtRest("Session pending opening binding").into()
                        );
                    }
                    if row.ended.is_some() {
                        continue;
                    }
                    targets.push(crate::node::sessions::PendingTarget {
                        node: f.author,
                        id: f.session,
                        opening: row.opening.position.hash,
                        entry: f.hash,
                    });
                }
                Ok(Reply::Pending {
                    targets,
                    next: if complete {
                        None
                    } else {
                        cursor.map(|after| crate::node::sessions::PendingCursor {
                            revision: stamp,
                            after,
                        })
                    },
                    // A Session ended or opened whose metadata is not published yet makes the
                    // list behind too, as does an author whose controls are refreshing: its
                    // requests are withheld until it is decidable.
                    catching_up: !read.header.activity.caught_up()
                        || provisional
                        || !refreshing.is_empty(),
                })
            }
            Query::Waiting => {
                // The published waiting root answers. While the activity index or the count
                // is catching up the answer says so (ADR-056 D-4); its end changes the room's
                // Session revision, so the count is read again then.
                // An author whose controls are refreshing is not counted yet, so the count is
                // behind until it is.
                let waiting = &read.header.activity.waiting;
                let catching_up = !read.header.activity.caught_up()
                    || provisional
                    || !refreshing.is_empty()
                    || !waiting.ready
                    || waiting.metadata != read.root(Tree::Groups)?;
                let mut total = 0u64;
                for author in &authors {
                    total = total
                        .checked_add(
                            read.waiting_find(waiting.root, &hash_key(author))?
                                .unwrap_or(0),
                        )
                        .ok_or(Error::MalformedAtRest("Session waiting total exhausted"))?;
                }
                Ok(Reply::Waiting {
                    waiting: total,
                    catching_up,
                })
            }
            Query::Lifecycle {
                before,
                not_before,
                limit,
            } => {
                let mut cursor = match before {
                    None => None,
                    Some(cursor) => {
                        let id = visible_opening(&read, &cursor.opening, &authors)?
                            .ok_or(Failure::Request(CHANGED))?;
                        let row = live_descriptor(&read, id)?.ok_or(Failure::Request(CHANGED))?;
                        let time = if cursor.ended {
                            row.ended.map(|e| e.position.created)
                        } else {
                            Some(row.position.created)
                        };
                        if !authors.contains(&row.node) || time != Some(cursor.at_millis) {
                            return Err(Failure::Request(CHANGED));
                        }
                        Some((cursor.at_millis, id, cursor.ended))
                    }
                };
                let mut rows = Vec::new();
                let mut bytes = 0u64;
                let mut older = false;
                while let Some((key, id)) = previous_lifecycle(&read, &authors, cursor)? {
                    let time = u64::from_be_bytes(
                        key[32..40]
                            .try_into()
                            .map_err(|_| Error::MalformedAtRest("Session lifecycle time"))?,
                    );
                    if not_before.is_some_and(|lower| time < lower) {
                        break;
                    }
                    let row = descriptor(&read, id)?;
                    let ended = key[48] == 1;
                    if key[48] > 1 || key != lifecycle_key(&row.node, time, id, ended) {
                        return Err(
                            Error::MalformedAtRest("Session lifecycle index binding").into()
                        );
                    }
                    let cost = 256u64
                        .saturating_add(row.name.map_or(0, |f| f.bytes))
                        .saturating_add(row.harness.map_or(0, |f| f.bytes))
                        .saturating_add(row.cwd.map_or(0, |f| f.bytes));
                    if !rows.is_empty()
                        && (rows.len() >= limit.clamp(1, PAGE_ROWS)
                            || bytes.saturating_add(cost) > max_bytes as u64)
                    {
                        older = true;
                        break;
                    }
                    cursor = Some((time, id, ended));
                    let Some(row) = live_descriptor(&read, id)? else {
                        retired_remaining = retired_remaining.saturating_sub(1);
                        if retired_remaining == 0 {
                            return Err(Failure::Request(REFRESHING));
                        }
                        continue;
                    };
                    bytes = bytes.saturating_add(cost);
                    cursor = Some((time, id, ended));
                    let cursor = crate::node::sessions::LifecycleCursor {
                        at_millis: time,
                        opening: row.opening.position.hash,
                        ended,
                    };
                    rows.push((Row::new(row, true), cursor));
                }
                rows.reverse();
                Ok(Reply::Lifecycle {
                    rows,
                    older,
                    revision,
                })
            }
            Query::HasOpen { node } => {
                // This node's own Sessions are its own durable facts (ADR-037 R5): they
                // are answered while other authors' controls refresh, and a provisional
                // fold does not turn its own "none" into a retry.
                let open = next(&read, &[node], 0, true, &mut retired_remaining)?.is_some();
                if node != me {
                    proven(open)?;
                }
                Ok(Reply::HasOpen(open))
            }
            Query::Join { node } => {
                // One deterministic current opening, directly from the existing author
                // index. Read-only members get the same empty answer as no opening; a
                // member whose controls are refreshing, or whose opening a provisional
                // fold does not hold yet, is told to retry rather than "none".
                let row = if (authors.contains(&node) || node == me) && self.is_member(&node) {
                    next(&read, &[node], 0, true, &mut retired_remaining)?.map(|(_, row)| row)
                } else {
                    None
                };
                // The node's own opening is its own durable fact (ADR-037 R5): its harness
                // hook, a one-shot command, was turned away with "refreshing saved
                // Sessions" while another member's join folded, and no Session ever
                // opened; a member with drive then never read it.
                if self.is_member(&node) && node != me {
                    if refreshing.contains(&node) {
                        return Err(Failure::Request(REFRESHING));
                    }
                    if authors.contains(&node) {
                        proven(row.is_some())?;
                    }
                }
                if row.as_ref().is_some_and(|row| {
                    256u64
                        .saturating_add(row.name.map_or(0, |f| f.bytes))
                        .saturating_add(row.harness.map_or(0, |f| f.bytes))
                        .saturating_add(row.cwd.map_or(0, |f| f.bytes))
                        > max_bytes as u64
                }) {
                    return Err(Failure::Request("Session join metadata exceeds one page"));
                }
                Ok(Reply::Page {
                    rows: row.map(|row| Row::new(row, true)).into_iter().collect(),
                    more: false,
                    revision: Revision {
                        member: Some(node),
                        ..revision
                    },
                })
            }
            Query::Page {
                open_only,
                after,
                revision: previous,
                limit,
            } => {
                if let Some(previous) = &previous {
                    check(previous)?;
                }
                // Current per-author permission also gates retained and legacy descriptors.
                // Known-authorized waiting rows stay visible; withdrawal hides them immediately.
                let mut cursor = match after {
                    None => 0,
                    Some(hash) => {
                        visible_opening(&read, &hash, &visible)?.ok_or(Failure::Request(CHANGED))?
                    }
                };
                let mut rows = Vec::new();
                let mut bytes = 0u64;
                let mut candidate =
                    next(&read, &visible, cursor, open_only, &mut retired_remaining)?;
                while let Some((id, row)) = candidate {
                    let cost = 256u64
                        .saturating_add(row.name.map_or(0, |f| f.bytes))
                        .saturating_add(row.harness.map_or(0, |f| f.bytes))
                        .saturating_add(row.cwd.map_or(0, |f| f.bytes));
                    if !rows.is_empty()
                        && (rows.len() >= limit.clamp(1, PAGE_ROWS)
                            || bytes.saturating_add(cost) > max_bytes as u64)
                    {
                        return Ok(Reply::Page {
                            rows,
                            more: true,
                            revision,
                        });
                    }
                    bytes = bytes.saturating_add(cost);
                    cursor = id;
                    rows.push(Row::new(row, true));
                    candidate = next(&read, &visible, cursor, open_only, &mut retired_remaining)?;
                }
                Ok(Reply::Page {
                    rows,
                    more: false,
                    revision,
                })
            }
            Query::Validate {
                opening,
                ended,
                revision: previous,
            } => {
                still(&previous)?;
                let id =
                    visible_opening(&read, &opening, &visible)?.ok_or(Failure::Request(CHANGED))?;
                let row = live_descriptor(&read, id)?.ok_or(Failure::Request(CHANGED))?;
                if !visible.contains(&row.node) || row.ended.map(|end| end.position.hash) != ended {
                    return Err(Failure::Request(CHANGED));
                }
                Ok(Reply::Valid)
            }
            Query::SelectExact { node, id } => {
                let mut selected = None;
                for member in visible
                    .iter()
                    .filter(|member| node.is_none_or(|node| node == **member))
                {
                    let group =
                        sha256_concat(&[b"vox/session-projection/id/v1", member, id.as_bytes()]);
                    let Some(row_id) = read.find(Tree::Groups, &hash_key(&group))? else {
                        continue;
                    };
                    let Some(row) = live_descriptor(&read, row_id)? else {
                        continue;
                    };
                    if row.node != *member || row.id != id {
                        return Err(Error::MalformedAtRest("Session selection binding").into());
                    }
                    if selected.is_some() {
                        return Err(Failure::Request(crate::node::sessions::EXACT_ID_AMBIGUOUS));
                    }
                    selected = Some(row);
                }
                // A miss may still be a prefix or name. Preserve the page's uncertainty
                // instead of proving absence before that existing search has run.
                Ok(Reply::Page {
                    rows: selected
                        .map(|row| Row::new(row, true))
                        .into_iter()
                        .collect(),
                    more: false,
                    revision,
                })
            }
            Query::Exact { node, id } => {
                let group = sha256_concat(&[b"vox/session-projection/id/v1", &node, id.as_bytes()]);
                let row = read
                    .find(Tree::Groups, &hash_key(&group))?
                    .map(|id| live_descriptor(&read, id))
                    .transpose()?
                    .flatten()
                    .map(|row| Row::new(row, true));
                proven(row.is_some())?;
                Ok(Reply::Page {
                    rows: row.into_iter().collect(),
                    more: false,
                    revision,
                })
            }
            Query::Opening { node, opening } => {
                let row = visible_opening(&read, &opening, &[node])?
                    .map(|id| descriptor(&read, id))
                    .transpose()?;
                let row = match row {
                    Some(row) if row.node == node && read.retained(row.opening)? => {
                        Some(Row::new(row, true))
                    }
                    _ => None,
                };
                proven(row.is_some())?;
                Ok(Reply::Page {
                    rows: row.into_iter().collect(),
                    more: false,
                    revision,
                })
            }
            Query::Lookup { node, id } => {
                let group = sha256_concat(&[b"vox/session-projection/id/v1", &node, id.as_bytes()]);
                let row = read
                    .find(Tree::Groups, &hash_key(&group))?
                    .map(|id| live_descriptor(&read, id))
                    .transpose()?
                    .flatten()
                    .map(|row| Row::new(row, true));
                proven(row.is_some())?;
                Ok(Reply::Lookup(row))
            }
            Query::Text {
                opening,
                field,
                listed,
                after,
                revision: previous,
            } => {
                still(&previous)?;
                let id =
                    visible_opening(&read, &opening, &visible)?.ok_or(Failure::Request(CHANGED))?;
                let row = descriptor(&read, id)?;
                if !read.retained(row.opening)? {
                    return Err(Failure::Request(CHANGED));
                }
                if !visible.contains(&row.node) {
                    return Err(Failure::Request(CHANGED));
                }
                let field = match field {
                    FieldKind::Name => row.name,
                    FieldKind::Harness => row.harness,
                    FieldKind::Cwd => row.cwd,
                };
                let Some(field) =
                    field.filter(|f| f.bytes == listed.bytes && f.hash == listed.hash)
                else {
                    return Err(Failure::Request(CHANGED));
                };
                if !read.retained(field.envelope.first)? {
                    return Err(Failure::Request(CHANGED));
                }
                let mut input = EnvelopeInput::new(&read, field.envelope);
                let page =
                    super::text::page(&mut input, field, after, max_bytes.clamp(4, TEXT_BYTES));
                if input.retired() {
                    return Err(Failure::Request(CHANGED));
                }
                let page = page?;
                Ok(Reply::Text(TextPage {
                    bytes: page.bytes,
                    next: page.next,
                }))
            }
        }
    }
}
