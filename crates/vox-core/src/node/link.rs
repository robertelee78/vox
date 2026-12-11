//! The `vox://` invite link (ADR-016 §"Invite link"), the rendezvous half of
//! ADR-005's magnet-link design.
//!
//! ```text
//! vox://<channelID-base32>?a=<anchor-fingerprint-base32>&b=<multiaddr>[&b=<multiaddr>…][&a=…&b=…][&m=<member-fingerprint-base32>…][&r=<responder-fingerprint-base32>]
//! ```
//!
//! It carries **only** what is needed to find the swarm: the channelID, one or more
//! places to reach the room — the inviting host itself and any anchors it uses, each
//! its identity fingerprint followed by the multiaddrs it is reached at (the `a=` key
//! names each, host or anchor) — and optionally a pin of the responder's identity
//! fingerprint. An anchor is needed only to bridge hosts that cannot otherwise reach
//! each other (ADR-012); a link from a host with none names only the host.
//!
//! ## A member is marked a member
//! An `a=` entry is a place to reach the room: an anchor, or a member at its address (the
//! inviting host, or another member whose address the room keeps, V210-167). Each `m=` names an
//! `a=` entry that is a **member** of the room (V030-51), so a joiner never keeps a member as an
//! anchor — dialled direct only, passed over by the sync — before it has admitted that member's
//! record. An `m=` that names no `a=` entry is refused.
//!
//! ## Anchors are named, not just addressed
//! ADR-011 pins the expected identity on every dial; there is no "connect to whoever
//! answers". So an anchor in a link is a [`BootstrapNode`] — fingerprint *and*
//! endpoints — exactly the entry a node keeps in its configured bootstrap set, and
//! the joiner dials it as that identity. A `b=` therefore always follows the `a=` it
//! belongs to, and a link with an address that belongs to no anchor is refused.
//!
//! ## The passphrase is never in the link
//! That is the load-bearing property (ADR-016, ADR-005's separation): the joining
//! client collects the channel passphrase through its masked prompt and it travels
//! out of band, so a leaked link is a leaked *rendezvous*, not a leaked channel — it
//! lets the holder find and dial the anchors and read the board, nothing more.
//! Reading the board is already open to any authenticated peer that knows the
//! channelID (ADR-012), so the link grants no authority the board does not. A
//! [`InviteLink`] therefore has no field for a secret, and there is nowhere to put
//! one.
//!
//! ## Encoding choices
//! The channelID and the responder fingerprint are 32-byte digests rendered in
//! lowercase unpadded **RFC 4648 base32** (52 characters): case-insensitive on
//! input, so a link survives being spoken, re-typed or lower-cased by a chat
//! client, and with no `+`/`/` that would need percent-encoding. Multiaddrs use the
//! exact ADR-012 text form ([`Multiaddr::parse`] round-trips
//! [`Multiaddr`]'s `Display`), whose characters
//! are all legal in a URL query.
//!
//! Parsing is strict: the scheme must match exactly, an unknown query key, a
//! duplicate `r`, a `b=` before any `a=`, an anchor with no `b=`, more than
//! [`MAX_LINK_ANCHORS`] anchors or [`MAX_ENDPOINTS`] addresses for one, or any
//! malformed component is [`Error::MalformedLink`] — a link is untrusted input from
//! a chat message, so nothing about it is guessed.

use crate::error::{Error, Result};
use crate::hash::{Digest32, DIGEST_LEN};
use crate::nat::bootstrap::BootstrapNode;
use crate::nat::multiaddr::{EndpointList, Multiaddr, MAX_ENDPOINTS};

/// The most anchors one link names. A link is pasted into a chat message; a handful
/// of introducers is what it needs, and a longer one is not a link.
pub const MAX_LINK_ANCHORS: usize = 4;

/// Select exactly the routes a link carries, in dial order (ADR-032 AN-10/AN-11).
/// Room creation previews and minted links share this selection; it never changes the
/// room's complete signed anchor set. This node's current route survives the cap.
#[must_use]
pub fn preview_routes(
    room: &crate::nat::bootstrap::BootstrapSet,
    node: Digest32,
    endpoints: Option<EndpointList>,
) -> (Vec<BootstrapNode>, usize) {
    let direct = endpoints.and_then(|eps| BootstrapNode::new(node, eps).ok());
    let selected = room.nodes().iter().filter(|a| a.id != node);
    let count = selected.clone().count();
    let mut routes: Vec<_> = selected
        .take(MAX_LINK_ANCHORS - usize::from(direct.is_some()))
        .cloned()
        .collect();
    let omitted = count - routes.len();
    routes.extend(direct);
    (routes, omitted)
}

/// The URL scheme, including the separator.
pub const LINK_SCHEME: &str = "vox://";

/// The base32 alphabet (RFC 4648, lowercased).
const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Length of a 32-byte digest in unpadded base32.
/// Characters in the base32 rendering of a 32-byte digest — how every `vox`
/// verb identifies a room, a member or an entry, and the same 52 characters that
/// begin an invite link.
pub const B32_DIGEST_LEN: usize = 52;

/// Encode a 32-byte digest as lowercase unpadded base32 (the link's, and the CLI's,
/// rendering of a fingerprint).
#[must_use]
pub fn b32_encode(bytes: &Digest32) -> String {
    let mut out = String::with_capacity(B32_DIGEST_LEN);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for b in bytes {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1F) as usize;
            out.push(char::from(B32[idx]));
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1F) as usize;
        out.push(char::from(B32[idx]));
    }
    out
}

/// Decode lowercase-or-uppercase unpadded base32 into a 32-byte digest.
/// Decode a fingerprint rendered by [`b32_encode`] (case-insensitive, canonical
/// trailing bits required); `ctx` names the field for the error.
pub fn b32_decode(text: &str, ctx: &'static str) -> Result<Digest32> {
    if text.len() != B32_DIGEST_LEN {
        return Err(Error::MalformedLink(ctx));
    }
    let mut out = [0u8; DIGEST_LEN];
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut n = 0usize;
    for c in text.bytes() {
        let lower = c.to_ascii_lowercase();
        let val = B32
            .iter()
            .position(|a| *a == lower)
            .ok_or(Error::MalformedLink(ctx))? as u32;
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let byte = ((acc >> bits) & 0xFF) as u8;
            *out.get_mut(n).ok_or(Error::MalformedLink(ctx))? = byte;
            n += 1;
        }
    }
    if n != DIGEST_LEN {
        return Err(Error::MalformedLink(ctx));
    }
    // The 52nd character contributes 4 leftover bits, which must be zero — else two
    // distinct texts would decode to one digest.
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        return Err(Error::MalformedLink(ctx));
    }
    Ok(out)
}

/// Read a whole fingerprint typed or pasted by a person (ADR-031 PC-2).
/// Reading separators are ignored, as in the app's comparison field. Wire IDs,
/// cursors and pairing codes keep their own strict grammar via [`b32_decode`].
///
/// # Errors
/// Not exactly one canonical 32-byte fingerprint after removing separators.
pub fn fingerprint_input(text: &str, ctx: &'static str) -> Result<Digest32> {
    let mut bare = String::with_capacity(B32_DIGEST_LEN);
    for c in text.chars() {
        if c.is_whitespace() || matches!(c, '-' | '·') {
            continue;
        }
        if !c.is_ascii() || bare.len() == B32_DIGEST_LEN {
            return Err(Error::MalformedLink(ctx));
        }
        bare.push(c);
    }
    b32_decode(&bare, ctx)
}

/// Parse one anchor as a command line or configuration names it:
/// `<fingerprint-base32>@<multiaddr>` — the identity the node is pinned to when
/// dialled, and one address to dial. The same fingerprint given more than once
/// merges into one node with several addresses (`BootstrapSet::add` keeps the first;
/// callers that want the merge use [`merge_anchor_spec`]).
pub fn parse_anchor_spec(text: &str) -> Result<BootstrapNode> {
    let (id, addr) = text.split_once('@').ok_or(Error::MalformedAnchor(
        "expected <fingerprint>@<host:port>, or @ followed by a multiaddr",
    ))?;
    // The fingerprint parser reports a malformed *link*. Restate this as an anchor
    // error so a person knows which input to fix.
    let id = fingerprint_input(id, "").map_err(|_| {
        Error::MalformedAnchor("the part before @ is not a 52-character fingerprint")
    })?;
    let addrs = parse_anchor_addrs(addr.trim())?;
    BootstrapNode::new(id, EndpointList::new(addrs)?)
        .map_err(|_| Error::MalformedAnchor("the part before @ is not a fingerprint"))
}

/// The address half of an anchor spec: a multiaddr, or **a host and port**.
///
/// A person configuring an anchor has a machine in mind, and that machine usually
/// has a name. Requiring `/ip4/216.243.48.3/udp/4433` makes them look up an address
/// they already have a name for, and re-issue it to every client when it moves —
/// which for a home connection is whenever the ISP decides.
///
/// So `host:port` and `/dns4/host/udp/port` are accepted and **resolved here**,
/// at the moment the spec is read. Deliberately not a new `Multiaddr` variant: a
/// multiaddr is the wire form inside an ADR-016 invite link and must round-trip
/// exactly, and a name is a convenience of configuration, not a thing to put on the
/// wire. Resolving at parse keeps links byte-identical and keeps the dialler
/// working in addresses.
///
/// A name with several records yields **several endpoints**, which is what the
/// ladder wants anyway — it tries them in order.
///
/// # Errors
/// [`Error::MalformedAnchor`] if the text is neither a multiaddr nor `host:port`, or
/// if a name resolves to nothing.
pub fn parse_anchor_addrs(text: &str) -> Result<Vec<Multiaddr>> {
    if text.starts_with('/') {
        // `/dns4/<name>/udp/<port>` — the multiaddr spelling of a name.
        let parts: Vec<&str> = text.split('/').collect();
        if let ["", kind @ ("dns4" | "dns6" | "dns"), host, "udp", port] = parts.as_slice() {
            let want6 = *kind == "dns6";
            return resolve_host(host, port, Some(want6));
        }
        return Multiaddr::parse(text)
            .map(|a| vec![a])
            .map_err(|_| Error::MalformedAnchor("the address after @ is not a multiaddr"));
    }
    // `host:port`, the form a person types. An IPv6 literal must be bracketed, as
    // everywhere else, and `rsplit_once` keeps that working.
    let (host, port) = text.rsplit_once(':').ok_or(Error::MalformedAnchor(
        "expected host:port or a multiaddr after @",
    ))?;
    resolve_host(host.trim_matches(['[', ']']), port, None)
}

/// Resolve `host:port` to every address it names, newest-style first.
fn resolve_host(host: &str, port: &str, want6: Option<bool>) -> Result<Vec<Multiaddr>> {
    use std::net::ToSocketAddrs as _;
    let port: u16 = port
        .parse()
        .map_err(|_| Error::MalformedAnchor("the port is not a number"))?;
    let resolved: Vec<std::net::SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| Error::MalformedAnchor("that host does not resolve"))?
        .collect();
    // `/dns4/` on an IPv6-only iPhone network: DNS64 answers the name's IPv4 with the IPv6
    // address that reaches it (ADR-057 IO-4), and nothing else. Filtered to IPv4, the anchor was
    // refused as a name that "resolved to no address" on exactly the network that needs it.
    let only_dns64 = cfg!(target_os = "ios")
        && want6 == Some(false)
        && !resolved.iter().any(std::net::SocketAddr::is_ipv4);
    let mut out: Vec<Multiaddr> = resolved
        .into_iter()
        .filter(|a| match want6 {
            Some(true) => a.is_ipv6(),
            Some(false) => a.is_ipv4() || only_dns64,
            None => true,
        })
        .map(Multiaddr::from)
        .collect();
    // IPv6 first, matching ADR-012's ladder: direct v6 needs no translation.
    out.sort_by_key(|a| u8::from(matches!(a, Multiaddr::Ip4(_))));
    out.dedup();
    if out.is_empty() {
        return Err(Error::MalformedAnchor("that host resolved to no address"));
    }
    Ok(out)
}

/// Merge every anchor spec in a profile's [`anchors file`](crate::node::paths::Paths::anchors_file)
/// into `set` (ADR-017 decision 7, M17.4).
///
/// One `<fingerprint>@<multiaddr>` per line. Blank lines and `#` comments are skipped, so the file
/// can explain itself. A missing file is **not** an error — most profiles have none, and a node on
/// the same machine as its own anchor gets its spec written there by `vox node`.
///
/// A line that cannot be used is **skipped and named** (V210-75): the others are merged, and
/// what comes back is one sentence per skipped line, with its number and why, for the caller to
/// say. Silently ignoring one would mean a person fixes a typo they cannot see and wonders why
/// their anchor is unreachable; ADR-017's whole complaint about `--anchor` was that reachability
/// failures are hard to attribute. Failing the whole file was worse the other way: one host that
/// did not resolve took every anchor with it, and the error named neither the line nor the reason.
///
/// **A file that cannot be read is skipped and named the same way** (V210-107): not UTF-8, not
/// readable, or a directory. It was an [`Error::Path`] that said "profile path read: anchors
/// file" — neither which file nor why — and every verb, `vox id` included, refused on it: the
/// anchors-file refusal V210-107 removed for unusable lines, back by another door. An anchor only
/// bridges hosts that cannot otherwise reach each other (ADR-012), so a file nobody can read
/// costs at most that bridge, and the verb carries on to whoever it can reach directly.
///
/// A host is resolved here, which blocks: an async caller runs this on a blocking thread.
///
/// # Errors
/// None today; the `Result` is kept for the callers' `?`.
pub fn merge_anchors_file(
    set: &mut crate::nat::bootstrap::BootstrapSet,
    path: &std::path::Path,
) -> Result<Vec<String>> {
    let (inputs, mut skipped) = anchor_file_inputs(path);
    for (label, spec) in inputs {
        if let Err(error) = merge_anchor_spec(set, &spec) {
            skipped.push(format!("{label} is skipped: {error}"));
        }
    }
    Ok(skipped)
}

fn anchor_file_inputs(path: &std::path::Path) -> (Vec<(String, String)>, Vec<String>) {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), Vec::new()),
        Err(e) => {
            let why = if e.kind() == std::io::ErrorKind::InvalidData {
                "it is not text (UTF-8)".to_owned()
            } else {
                format!("it cannot be read: {e}")
            };
            return (
                Vec::new(),
                vec![format!("{} is skipped whole: {why}", path.display())],
            );
        }
    };
    let mut inputs = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // The line number is the whole point: a person edits this file by hand.
        inputs.push((
            format!("{} line {}", path.display(), i + 1),
            line.to_owned(),
        ));
    }
    (inputs, Vec::new())
}

/// Read this data root's manual anchors, independently of the node requesting them.
/// Legacy inputs are projected as one machine list until the upgrade consolidates them.
/// Invalid inputs are reported and skipped, preserving directly reachable peers.
///
/// # Errors
/// As [`merge_anchors_file`]. Host-name resolution blocks; async callers use a blocking task.
pub fn merge_machine_anchors(
    set: &mut crate::nat::bootstrap::BootstrapSet,
    account: &crate::node::paths::Account,
) -> Result<Vec<String>> {
    let (inputs, mut skipped) = machine_anchor_inputs(account);
    for (label, spec) in inputs {
        if let Err(error) = merge_anchor_spec(set, &spec) {
            skipped.push(format!("{label} is skipped: {error}"));
        }
    }
    Ok(skipped)
}

/// Read manual inputs without resolving hostnames. The daemon can publish numeric candidates
/// immediately and resolve names separately, keeping a slow resolver off its writer lock.
/// Each input retains its diagnostic source label; unreadable files are named and skipped.
pub fn machine_anchor_inputs(
    account: &crate::node::paths::Account,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut inputs = Vec::new();
    let mut skipped = Vec::new();
    for file in account.anchor_input_files() {
        if file == account.anchors_file()
            && std::fs::symlink_metadata(&file).is_ok()
            && matches!(std::fs::metadata(&file), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            skipped.push(format!(
                "{} is skipped whole: its symlink target does not exist",
                file.display()
            ));
            continue;
        }
        let (file_inputs, file_skipped) = anchor_file_inputs(&file);
        inputs.extend(file_inputs);
        skipped.extend(file_skipped);
    }
    (inputs, skipped)
}

/// Write one manual change without discarding any other input, including comments or lines
/// the refresh cannot currently resolve. Unreadable input refuses the write unchanged. Once
/// created, the existing canonical machine file is the sole durable manual source. Returned
/// command-line inputs retain their daemon-only lifetime; removing also removes a matching
/// transient input, but an unrelated input is never made durable by this change.
///
/// # Errors
/// An unreadable input, a missing manual fingerprint on remove, or an atomic write failure.
pub fn change_manual_anchor(
    account: &crate::node::paths::Account,
    extra: &[String],
    add: Option<&str>,
    remove: Option<Digest32>,
) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for file in account.anchor_input_files() {
        match std::fs::read_to_string(&file) {
            Ok(text) => lines.extend(text.lines().map(str::to_owned)),
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && std::fs::symlink_metadata(&file).is_err() => {}
            Err(error) => {
                return Err(Error::Path {
                    op: "change manual anchors",
                    detail: format!("{}: {error}", file.display()),
                })
            }
        }
    }
    let mut remaining = extra.to_vec();
    if let Some(id) = remove {
        let before = lines.len();
        let keep = |line: &String| {
            line.trim()
                .split_once('@')
                .and_then(|(fp, _)| fingerprint_input(fp, "anchor fingerprint").ok())
                != Some(id)
        };
        lines.retain(keep);
        remaining.retain(keep);
        if lines.len() == before && remaining.len() == extra.len() {
            return Err(Error::Profile(
                "this anchor was not added by hand; a room's anchors are changed by its admin",
            ));
        }
    }
    if let Some(spec) = add {
        let (fp, address) = spec.split_once('@').ok_or(Error::MalformedAnchor(
            "expected <fingerprint>@<host:port>, or @ followed by a multiaddr",
        ))?;
        // A pasted fingerprint may wrap across lines. Save its bare form so the
        // next reload still reads one complete anchor, preserving the address input.
        let spec = format!(
            "{}@{}",
            b32_encode(&fingerprint_input(fp, "anchor fingerprint")?),
            address.trim()
        );
        if !lines.iter().any(|line| line.trim() == spec.as_str()) {
            lines.push(spec);
        }
    }
    crate::node::paths::write_private_file(
        &account.anchors_file(),
        format!("{}\n", lines.join("\n")).as_bytes(),
    )?;
    Ok(remaining)
}

/// Add an anchor spec to a set, merging its address into an anchor already named.
pub fn merge_anchor_spec(set: &mut crate::nat::bootstrap::BootstrapSet, text: &str) -> Result<()> {
    let node = parse_anchor_spec(text)?;
    match set.get(&node.id).cloned() {
        Some(existing) => {
            let mut addrs: Vec<Multiaddr> = existing.endpoints.addrs().to_vec();
            for a in node.endpoints.addrs() {
                if !addrs.contains(a) {
                    addrs.push(*a);
                }
            }
            let merged = BootstrapNode::new(existing.id, EndpointList::new(addrs)?)?;
            let mut rebuilt = crate::nat::bootstrap::BootstrapSet::new();
            for n in set.nodes() {
                rebuilt.add(if n.id == merged.id {
                    merged.clone()
                } else {
                    n.clone()
                })?;
            }
            *set = rebuilt;
            Ok(())
        }
        None => set.add(node),
    }
}

/// Render an anchor the way [`parse_anchor_spec`] reads it, one line per address.
#[must_use]
pub fn anchor_specs(node: &BootstrapNode) -> Vec<String> {
    node.endpoints
        .addrs()
        .iter()
        .map(|a| format!("{}@{a}", b32_encode(&node.id)))
        .collect()
}

/// A parsed `vox://` invite link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteLink {
    /// The channelID (ADR-005: `SHA-256(genesis)`), which the joiner checks the
    /// fetched genesis against.
    pub channel_id: Digest32,
    /// Where to reach the room (at least one entry): the inviting host itself and any
    /// anchors it uses, in preference order, each with the identity the joiner pins when
    /// it dials. The field keeps its wire name, `a=`.
    pub anchors: Vec<BootstrapNode>,
    /// An optional pin of the responder's identity fingerprint. When present the
    /// joiner joins through that member specifically; otherwise through any member
    /// the board names.
    pub responder: Option<Digest32>,
    /// The entries of [`Self::anchors`] that are members of the room, not anchors (`m=`,
    /// V030-51).
    pub members: Vec<Digest32>,
}

impl InviteLink {
    /// Build a link. At least one entry is required — a link with none names nowhere
    /// to reach the room — and at most [`MAX_LINK_ANCHORS`]; a duplicate identity is
    /// refused.
    pub fn new(
        channel_id: Digest32,
        anchors: Vec<BootstrapNode>,
        responder: Option<Digest32>,
        members: Vec<Digest32>,
    ) -> Result<Self> {
        if anchors.is_empty() {
            return Err(Error::MalformedLink(
                "the link names nowhere to reach the room",
            ));
        }
        if anchors.len() > MAX_LINK_ANCHORS {
            return Err(Error::MalformedLink("anchor count"));
        }
        for (i, a) in anchors.iter().enumerate() {
            if anchors[..i].iter().any(|b| b.id == a.id) {
                return Err(Error::MalformedLink("duplicate anchor"));
            }
        }
        if members.iter().any(|m| !anchors.iter().any(|a| a.id == *m)) {
            return Err(Error::MalformedLink(
                "a member it marks (m=) has no address in it (a=, b=)",
            ));
        }
        Ok(Self {
            channel_id,
            anchors,
            responder,
            members,
        })
    }

    /// Whether the entry `id` is marked a member of the room (`m=`), not an anchor.
    #[must_use]
    pub fn names_member(&self, id: &Digest32) -> bool {
        self.members.contains(id)
    }

    /// Render the link.
    #[must_use]
    pub fn to_url(&self) -> String {
        let mut out = String::with_capacity(160);
        out.push_str(LINK_SCHEME);
        out.push_str(&b32_encode(&self.channel_id));
        let mut sep = '?';
        for anchor in &self.anchors {
            out.push(sep);
            sep = '&';
            out.push_str("a=");
            out.push_str(&b32_encode(&anchor.id));
            for addr in anchor.endpoints.addrs() {
                out.push('&');
                out.push_str("b=");
                out.push_str(&addr.to_string());
            }
        }
        for m in &self.members {
            out.push(sep);
            sep = '&';
            out.push_str("m=");
            out.push_str(&b32_encode(m));
        }
        if let Some(r) = &self.responder {
            out.push(sep);
            out.push_str("r=");
            out.push_str(&b32_encode(r));
        }
        out
    }

    /// Parse a link (strict — see the module docs).
    pub fn parse(text: &str) -> Result<Self> {
        let rest = text
            .strip_prefix(LINK_SCHEME)
            .ok_or(Error::MalformedLink("scheme"))?;
        let (id_part, query) = match rest.split_once('?') {
            Some((id, q)) => (id, Some(q)),
            None => (rest, None),
        };
        let channel_id = b32_decode(id_part, "room link room id")?;
        // Anchors are built as they are read: an `a=` opens one, the `b=`s that
        // follow belong to it.
        let mut anchors: Vec<BootstrapNode> = Vec::new();
        let mut current: Option<(Digest32, Vec<Multiaddr>)> = None;
        let mut responder = None;
        let mut members: Vec<Digest32> = Vec::new();
        let close = |current: Option<(Digest32, Vec<Multiaddr>)>,
                     anchors: &mut Vec<BootstrapNode>|
         -> Result<()> {
            if let Some((id, addrs)) = current {
                let endpoints = EndpointList::new(addrs)
                    .map_err(|_| Error::MalformedLink("anchor addresses"))?;
                let node = BootstrapNode::new(id, endpoints)
                    .map_err(|_| Error::MalformedLink("anchor has no address"))?;
                anchors.push(node);
            }
            Ok(())
        };
        for field in query.unwrap_or("").split('&').filter(|f| !f.is_empty()) {
            let (key, value) = field.split_once('=').ok_or(Error::MalformedLink("field"))?;
            match key {
                "a" => {
                    close(current.take(), &mut anchors)?;
                    if anchors.len() >= MAX_LINK_ANCHORS {
                        return Err(Error::MalformedLink("anchor count"));
                    }
                    let id = b32_decode(value, "room link anchor")?;
                    if anchors.iter().any(|a| a.id == id) {
                        return Err(Error::MalformedLink("duplicate anchor"));
                    }
                    current = Some((id, Vec::new()));
                }
                "b" => {
                    let Some((_, addrs)) = current.as_mut() else {
                        return Err(Error::MalformedLink("address before anchor"));
                    };
                    if addrs.len() >= MAX_ENDPOINTS {
                        return Err(Error::MalformedLink("anchor addresses"));
                    }
                    addrs.push(
                        Multiaddr::parse(value)
                            .map_err(|_| Error::MalformedLink("anchor address"))?,
                    );
                }
                "m" => {
                    let id = b32_decode(value, "room link member")?;
                    if members.contains(&id) {
                        return Err(Error::MalformedLink("duplicate member"));
                    }
                    if members.len() >= MAX_LINK_ANCHORS {
                        return Err(Error::MalformedLink("member count"));
                    }
                    members.push(id);
                }
                "r" => {
                    if responder.is_some() {
                        return Err(Error::MalformedLink("duplicate responder"));
                    }
                    responder = Some(b32_decode(value, "room link responder")?);
                }
                // An unknown key is refused rather than ignored: a future field
                // must not be silently dropped by an older client, and a link with
                // a smuggled extra parameter is not this link.
                _ => return Err(Error::MalformedLink("unknown field")),
            }
        }
        close(current.take(), &mut anchors)?;
        if anchors.is_empty() {
            return Err(Error::MalformedLink(
                "the link names nowhere to reach the room",
            ));
        }
        if members.iter().any(|m| !anchors.iter().any(|a| a.id == *m)) {
            return Err(Error::MalformedLink(
                "a member it marks (m=) has no address in it (a=, b=)",
            ));
        }
        Ok(Self {
            channel_id,
            anchors,
            responder,
            members,
        })
    }
}

impl std::fmt::Display for InviteLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_url())
    }
}

/// A copied identity is `name <fingerprint>`. Its name is an editable user-supplied hint,
/// never authenticated remote metadata or an identity selector on its own (#796).
pub fn copied_identity(text: &str) -> Result<(Digest32, Option<String>)> {
    let text = text.trim();
    if let Some((name, tail)) = text.rsplit_once(" <") {
        if let Some(fp) = tail.strip_suffix('>') {
            if crate::node::presentation::safe_name(name) {
                return Ok((fingerprint_input(fp, "fingerprint")?, Some(name.to_owned())));
            }
        }
        return Err(Error::MalformedBundle("copied identity"));
    }
    Ok((fingerprint_input(text, "fingerprint")?, None))
}
