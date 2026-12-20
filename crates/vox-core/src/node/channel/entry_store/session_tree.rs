//! Session locator pages reuse the room's sealed page codec and COW mutation.
//! The Session owner commits roots and the shared allocator with its own header/data;
//! this adapter owns neither a store, keys, directory, nor publication lifecycle.

use super::*;

pub(crate) type Key = [u8; 64];
#[cfg(feature = "authority-candidate")]
pub(crate) type RecordChanges = BTreeMap<Key, (Option<u64>, Option<u64>)>;

/// What a counted branch keeps beside each child link (ADR-056 D-1.1): how many members are
/// under it and the sum of their byte weights. A member's weight is its leaf value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Weight {
    pub(crate) count: u64,
    pub(crate) bytes: u64,
}
impl Weight {
    fn add(&mut self, other: Self) -> Result<()> {
        self.count = self
            .count
            .checked_add(other.count)
            .ok_or(invalid("counted tree count overflow"))?;
        self.bytes = self
            .bytes
            .checked_add(other.bytes)
            .ok_or(invalid("counted tree bytes overflow"))?;
        Ok(())
    }
    fn member(value: Value) -> Result<Self> {
        match value {
            Value::Number(bytes) => Ok(Self { count: 1, bytes }),
            _ => Err(invalid("counted member value")),
        }
    }
    /// What lies in `[from, to)`, when `self` lies before `to` and `before` lies before `from`.
    pub(crate) fn less(self, before: Self) -> Result<Self> {
        Ok(Self {
            count: self
                .count
                .checked_sub(before.count)
                .ok_or(invalid("counted tree range"))?,
            bytes: self
                .bytes
                .checked_sub(before.bytes)
                .ok_or(invalid("counted tree range"))?,
        })
    }
}
impl Page {
    fn counted_weight(&self) -> Result<Weight> {
        let mut out = Weight::default();
        match self {
            Self::Leaf(rows) => {
                for (_, value) in rows {
                    out.add(Weight::member(*value)?)?;
                }
            }
            Self::Counted(rows) => {
                for (_, _, weight) in rows {
                    out.add(*weight)?;
                }
            }
            Self::Branch(_) | Self::Ranked(_) => return Err(invalid("uncounted page")),
        }
        Ok(out)
    }
}

/// Owned current page shape for incremental candidate publication. Old page IDs
/// are comparison labels only: a reclaimed old page is never reopened.
#[cfg(feature = "authority-candidate")]
#[derive(Default)]
pub(crate) struct CurrentTree {
    root: u64,
    pages: BTreeMap<u64, CurrentPage>,
}
#[cfg(feature = "authority-candidate")]
enum CurrentPage {
    Branch(Vec<u64>),
    Leaf(Vec<(Key, u64)>),
}
#[cfg(feature = "authority-candidate")]
#[derive(Default)]
pub(crate) struct CurrentChanges {
    target: Option<u64>,
    pending: Vec<u64>,
    retired: Vec<u64>,
    kept: std::collections::BTreeSet<u64>,
    fresh: BTreeMap<u64, CurrentPage>,
    removed: BTreeMap<u64, CurrentPage>,
    changes: RecordChanges,
    removing: bool,
}
#[cfg(feature = "authority-candidate")]
impl CurrentTree {
    pub(crate) fn cancel(&mut self, work: &mut CurrentChanges) {
        self.pages.append(&mut work.removed);
        *work = CurrentChanges::default();
    }

    /// At most `pages` current/owned pages per turn. No read transaction or
    /// reference to a reclaimable page survives this call.
    pub(crate) fn advance(
        &mut self,
        read: &Read<'_>,
        target: u64,
        work: &mut CurrentChanges,
        pages: usize,
    ) -> Result<Option<RecordChanges>> {
        if work.target != Some(target) && !work.removing {
            *work = CurrentChanges::default();
            work.target = Some(target);
            if target != 0 {
                work.pending.push(target);
            }
            if self.root != 0 {
                work.retired.push(self.root);
            }
        }
        for _ in 0..pages.max(1) {
            if !work.removing {
                if let Some(id) = work.pending.pop() {
                    if self.pages.contains_key(&id) {
                        work.kept.insert(id);
                        continue;
                    }
                    let page = match read.source.page(read.sek, read.room, id)? {
                        Page::Leaf(rows) => {
                            let rows = rows.into_iter().map(number).collect::<Result<Vec<_>>>()?;
                            for (key, value) in &rows {
                                work.changes.entry(*key).or_default().1 = Some(*value);
                            }
                            CurrentPage::Leaf(rows)
                        }
                        Page::Branch(rows) => {
                            let children: Vec<_> =
                                rows.into_iter().map(|(_, child)| child).collect();
                            work.pending.extend(children.iter().copied());
                            CurrentPage::Branch(children)
                        }
                        _ => return Err(invalid("governance current tree page kind")),
                    };
                    work.fresh.insert(id, page);
                    continue;
                }
                work.removing = true;
            }
            if let Some(id) = work.retired.pop() {
                if work.kept.contains(&id) {
                    continue;
                }
                if let Some(page) = self.pages.remove(&id) {
                    match &page {
                        CurrentPage::Branch(children) => {
                            work.retired.extend(children.iter().copied())
                        }
                        CurrentPage::Leaf(rows) => {
                            for (key, value) in rows {
                                work.changes.entry(*key).or_default().0 = Some(*value);
                            }
                        }
                    }
                    work.removed.insert(id, page);
                }
                continue;
            }
            self.pages.append(&mut work.fresh);
            self.root = work.target.unwrap_or(target);
            let changes = std::mem::take(&mut work.changes);
            *work = CurrentChanges::default();
            return Ok(Some(changes));
        }
        Ok(None)
    }
}

pub(crate) struct Read<'a> {
    source: Source<'a>,
    sek: &'a Sek,
    room: &'a Digest32,
}
impl<'a> Read<'a> {
    pub(crate) fn snapshot(
        snapshot: &'a Snapshot,
        sek: &'a Sek,
        room: &'a Digest32,
        kind: SegmentKind,
    ) -> Self {
        Self {
            source: Source::OtherSnapshot(snapshot, kind),
            sek,
            room,
        }
    }
    pub(crate) fn batch(
        batch: &'a Batch<'a>,
        sek: &'a Sek,
        room: &'a Digest32,
        kind: SegmentKind,
    ) -> Self {
        Self {
            source: Source::OtherBatch(batch, kind),
            sek,
            room,
        }
    }
    pub(crate) fn find(&self, root: u64, key: &Key) -> Result<Option<u64>> {
        self.source.number(self.sek, self.room, root, key)
    }
    /// The first key at or beyond an exact prefix, without walking preceding pages.
    pub(crate) fn first_at_or_after(&self, root: u64, key: Key) -> Result<Option<(Key, u64)>> {
        self.source
            .first(self.sek, self.room, root, &key, 0)?
            .map(number)
            .transpose()
    }
    pub(crate) fn first_after(&self, root: u64, after: Option<Key>) -> Result<Option<(Key, u64)>> {
        let key = match after {
            None => [0; 64],
            Some(key) => match dag_facts::successor(key) {
                Some(key) => key,
                None => return Ok(None),
            },
        };
        self.source
            .first(self.sek, self.room, root, &key, 0)?
            .map(number)
            .transpose()
    }
    pub(crate) fn last_before(&self, root: u64, before: Option<Key>) -> Result<Option<(Key, u64)>> {
        let key = match before {
            None => [u8::MAX; 64],
            Some(key) => match dag_facts::predecessor(key) {
                Some(key) => key,
                None => return Ok(None),
            },
        };
        self.source
            .last(self.sek, self.room, root, &key, 0)?
            .map(number)
            .transpose()
    }
    /// What the members of a counted tree keyed before `bound` weigh, summed down one path.
    pub(crate) fn weight_before(&self, mut root: u64, bound: &Key) -> Result<Weight> {
        let mut out = Weight::default();
        for _ in 0..MAX_DEPTH {
            if root == 0 {
                return Ok(out);
            }
            match self.source.page(self.sek, self.room, root)? {
                Page::Leaf(rows) => {
                    for (key, value) in rows {
                        if key >= *bound {
                            break;
                        }
                        out.add(Weight::member(value)?)?;
                    }
                    return Ok(out);
                }
                Page::Counted(rows) => {
                    root = 0;
                    for (max, child, weight) in rows {
                        if max < *bound {
                            out.add(weight)?;
                        } else {
                            root = child;
                            break;
                        }
                    }
                }
                Page::Branch(_) | Page::Ranked(_) => return Err(invalid("uncounted page")),
            }
        }
        Err(invalid("counted tree depth"))
    }
}
fn number((key, value): (Key, Value)) -> Result<(Key, u64)> {
    match value {
        Value::Number(id) => Ok((key, id)),
        _ => Err(invalid("session locator value")),
    }
}

pub(crate) struct Write<'a, 's> {
    inner: super::Write<'a, 's>,
}
impl<'a, 's> Write<'a, 's> {
    pub(crate) fn new(
        batch: &'a mut Batch<'s>,
        sek: &'a Sek,
        room: &'a Digest32,
        kind: SegmentKind,
        next_page: u64,
    ) -> Result<Self> {
        if next_page == 0 {
            return Err(invalid("session allocator is zero"));
        }
        Ok(Self {
            inner: super::Write {
                kind,
                batch,
                sek,
                channel: room,
                directory: Directory {
                    next_page,
                    phase: Phase::Idle,
                    ..Directory::default()
                },
                destination: None,
                opened: None,
            },
        })
    }
    pub(crate) fn set(&mut self, root: u64, key: Key, value: Option<u64>) -> Result<u64> {
        self.inner.change_value(root, key, value.map(Value::Number))
    }
    /// [`Self::set`] for a counted tree: every page rewritten on the path carries its
    /// children's weights. Removing an absent member writes nothing.
    pub(crate) fn set_counted(&mut self, root: u64, key: Key, value: Option<u64>) -> Result<u64> {
        if value.is_none()
            && Source::OtherBatch(self.inner.batch, self.inner.kind)
                .find_value(self.inner.sek, self.inner.channel, root, &key)?
                .is_none()
        {
            return Ok(root);
        }
        let mut parts = self
            .inner
            .replace_counted(root, key, value.map(Value::Number), 0)?;
        while parts.len() > 1 {
            let mut next = Vec::new();
            self.inner
                .put_split_counted(Page::Counted(parts), &mut next)?;
            parts = next;
        }
        Ok(parts.first().map_or(0, |(_, id, _)| *id))
    }
    /// Frees a whole retired tree; see `entry_store::Write::drop_tree`.
    pub(crate) fn drop(&mut self, root: u64) -> Result<()> {
        self.inner.drop_tree(root, 0)
    }
    pub(crate) fn next_page(&self) -> u64 {
        self.inner.directory.next_page
    }
}

impl super::Write<'_, '_> {
    fn put_split_counted(&mut self, page: Page, parts: &mut Vec<(Key, u64, Weight)>) -> Result<()> {
        let bytes = page.bytes();
        if page_fits_write(&page, bytes.len()) {
            let weight = page.counted_weight()?;
            let (key, id) = self.put_encoded_page(&page, &bytes)?;
            parts.push((key, id, weight));
            return Ok(());
        }
        drop(bytes);
        let (left, right) = page.split()?;
        self.put_split_counted(left, parts)?;
        self.put_split_counted(right, parts)
    }
    fn replace_counted(
        &mut self,
        root: u64,
        key: Key,
        value: Option<Value>,
        depth: usize,
    ) -> Result<Vec<(Key, u64, Weight)>> {
        if depth >= MAX_DEPTH {
            return Err(invalid("counted tree depth"));
        }
        let old = if root == 0 {
            Page::Leaf(Vec::new())
        } else {
            Source::OtherBatch(self.batch, self.kind).page(self.sek, self.channel, root)?
        };
        let mut parts = Vec::with_capacity(2);
        match old {
            Page::Leaf(mut rows) => {
                match (rows.binary_search_by_key(&key, |r| r.0), value) {
                    (Ok(at), Some(value)) => rows[at].1 = value,
                    (Ok(at), None) => {
                        rows.remove(at);
                    }
                    (Err(at), Some(value)) => rows.insert(at, (key, value)),
                    (Err(_), None) => {
                        return if root == 0 {
                            Ok(Vec::new())
                        } else {
                            let page = Page::Leaf(rows);
                            Ok(vec![(page.max()?, root, page.counted_weight()?)])
                        };
                    }
                }
                if !rows.is_empty() {
                    self.put_split_counted(Page::Leaf(rows), &mut parts)?;
                }
            }
            Page::Counted(mut rows) => {
                let at = rows
                    .iter()
                    .position(|r| r.0 >= key)
                    .unwrap_or(rows.len() - 1);
                let children = self.replace_counted(rows[at].1, key, value, depth + 1)?;
                rows.splice(at..=at, children);
                if !rows.is_empty() {
                    self.put_split_counted(Page::Counted(rows), &mut parts)?;
                }
            }
            Page::Branch(_) | Page::Ranked(_) => return Err(invalid("uncounted page")),
        }
        if root != 0 {
            self.retire(root)?;
        }
        Ok(parts)
    }
}
