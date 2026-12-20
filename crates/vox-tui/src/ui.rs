//! The ratatui view (ADR-015 §"Navigation & input", §"Accessibility").
//!
//! A pure render: [`render`] draws the current [`ViewModel`] + [`UiState`] into a
//! ratatui [`Frame`]. The binary only ever draws to the **alternate screen**, so
//! decrypted text rendered here never enters the terminal's primary buffer /
//! scrollback (ADR-015 at-rest screen claim). Because rendering is a pure function
//! of state into a `Frame`, it is covered by `TestBackend` render-snapshot tests.
//!
//! ## Accessibility (ADR-015, ADR-028 E-6, L-3, L-4, L-8)
//! State is **never** signalled by colour alone: trust renders as a glyph, a weight and words,
//! reachability as a glyph and a word, a warning as `▲` or `✕` and its words, so each survives
//! `NO_COLOR`, monochrome terminals and screen readers. The accent marks only the focused pane and
//! what is live; it never marks trust, a warning or decoration.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;
use vox_core::hash::Digest32;

use crate::state::{
    session_rows, showing_session, Focus, Mode, Prompt, PromptKind, Screen, SessionRow, Showing,
    UiState,
};
use crate::theme;
use crate::viewmodel::{
    ChannelView, ImageState, MemberView, MessageView, NoticeView, Reachability, SyncStatus, Trust,
    ViewModel,
};

/// The honest non-leaking marker for an entry not decryptable to you (ADR-015).
pub const UNDECRYPTABLE_MARKER: &str = "[locked — not shared with you]";

/// Prefixed to a message that arrived after the rows below it were already shown — a member
/// who was offline, or a sync that caught up (ADR-023 decision 1). It sits in its true place in
/// history; without the marker it would go unseen above what the reader already read.
pub const LATE_MARKER: &str = "[late] ";
/// What begins the line under a message this node sent that names who has read it (ADR-028 R-6).
pub const READ_BY: &str = "read by ";
/// What leads the list of who pulled a share whole (ADR-028 F-7).
pub const PULLED_BY: &str = "pulled by ";
/// What marks a room's retention in its header (ADR-028 R-7).
pub const RETENTION: &str = "⏱";

/// The mark before the message selected in the timeline (ADR-028 R-9, #485).
pub const SELECTED_MARKER: &str = "▶ ";

/// The mark before a reply's quote of the message it answers, on the row above it.
pub const QUOTE_MARKER: &str = "  ┆ ";

/// The mark before an image a message shares, when it is named rather than drawn (ADR-028 F-11).
pub const IMAGE_MARKER: &str = "\u{25a3} image ";

/// What is said of an image a message shares until this node's copy is verified (ADR-028 F-11).
pub const IMAGE_UNVERIFIED: &str = "drawn once it is pulled and verified";

/// Where a member stands with you, in words: who reads whom, and what is still to do (ADR-028
/// R-5, #481), the states `vox room join` names ([`crate::ident::Reading`]). Nothing for yourself.
#[must_use]
pub fn trust_label(t: Trust) -> Option<&'static str> {
    match t {
        Trust::You => None,
        Trust::Trusted {
            trusts_you: true,
            reads_you: true,
        } => Some("trusted both ways"),
        Trust::Trusted {
            trusts_you: true,
            reads_you: false,
        } => Some("trusted both ways · cannot read you yet"),
        Trust::Trusted {
            trusts_you: false, ..
        } => Some("waiting for the other side"),
        // A member untrusted after it took your key still holds it: said first.
        Trust::NotTrusted { reads_you: true } => Some("not in keyring · still reads you"),
        Trust::NotTrusted { reads_you: false } => Some("not in keyring: trust to read each other"),
        Trust::NotKnown => Some("keyring not known yet"),
    }
}

/// A member's trust glyph and the style of its name (ADR-028 L-4): in text.primary bold, `⇄` for a
/// node in your keyring that trusts you too and `→` for one that does not (yet); `·` in
/// text.secondary for one not in your keyring; `?` in text.secondary while the keyring is not
/// known; nothing for yourself.
fn trust_mark(t: Trust) -> (&'static str, Style) {
    let ascii = theme::ascii();
    match t {
        Trust::You => ("", theme::fg(theme::TEXT_PRIMARY)),
        Trust::Trusted { trusts_you, .. } => (
            match (ascii, trusts_you) {
                (true, true) => "<> ",
                (true, false) => "-> ",
                (false, true) => "⇄ ",
                (false, false) => "→ ",
            },
            theme::strong(theme::TEXT_PRIMARY),
        ),
        Trust::NotTrusted { .. } => (
            if ascii { ". " } else { "· " },
            theme::fg(theme::TEXT_SECONDARY),
        ),
        Trust::NotKnown => ("? ", theme::fg(theme::TEXT_SECONDARY)),
    }
}

/// A warning's glyph: `▲` for what needs attention, `✕` for danger (ADR-028 L-2), `!` where the
/// terminal takes ASCII alone.
fn warn_glyph(danger: bool) -> &'static str {
    match (theme::ascii(), danger) {
        (true, _) => "!",
        (false, true) => "✕",
        (false, false) => "▲",
    }
}

/// A reachability glyph + word, and its style: a room whose members are connected is live, so it
/// alone takes the accent (ADR-028 L-3).
fn reachability_label(r: Reachability) -> (&'static str, Style) {
    match r {
        Reachability::Online => ("● online", theme::fg(theme::ACCENT)),
        Reachability::NeedsPeerOrNode => {
            ("◐ needs peer/node online", theme::fg(theme::TEXT_SECONDARY))
        }
        Reachability::Offline => ("○ offline", theme::fg(theme::TEXT_SECONDARY)),
    }
}

fn sync_label(s: SyncStatus) -> String {
    match s {
        SyncStatus::Idle => "idle — no peer connected".to_owned(),
        SyncStatus::Connected(1) => "connected to 1 peer".to_owned(),
        SyncStatus::Connected(n) => format!("connected to {n} peers"),
    }
}

/// Render the whole UI for the current state. The timeline's scroll is clamped to what it drew,
/// so scrolling up past the oldest line leaves nothing to scroll back through.
pub fn render(frame: &mut Frame, vm: &ViewModel, ui: &mut UiState) {
    // Only a room drawn in this frame has messages on screen.
    ui.on_screen.clear();
    let area = frame.area();
    // The whole screen is drawn on the theme's base, not the terminal's own background (ADR-028
    // L-2); with no colour (NO_COLOR, a dumb terminal) this draws nothing.
    frame.render_widget(Block::default().style(theme::base()), area);
    let hint = hint_text(ui, vm);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(1),
            Constraint::Length(1),
            Constraint::Length(hint_rows(&hint, area.width)),
        ])
        .split(area);

    // The window's regions (ADR-028 W-1, #511): the sidebar beside the room, its timeline and its
    // inspector; the tunnels view, the keyring view (#472) and the decision record (ADR-028 D-3)
    // have the window to themselves.
    if ui.screen == Screen::Tunnels {
        render_tunnels(frame, chunks[0], vm, ui);
    } else if ui.screen == Screen::Keyring {
        render_keyring(frame, chunks[0], vm);
    } else if ui.screen == Screen::Decisions {
        render_decisions(frame, chunks[0], vm);
    } else if ui.screen == Screen::Serve {
        render_serve(frame, chunks[0], vm, ui);
    } else {
        let regions = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Length(sidebar_cols(chunks[0].width)),
                Constraint::Min(1),
            ])
            .split(chunks[0]);
        render_sidebar(frame, regions[0], vm, ui);
        if ui.screen == Screen::Channel {
            render_channel(frame, regions[1], vm, ui);
        } else if let Some(offer) = ui.offer(vm) {
            render_offer(frame, regions[1], offer);
        } else {
            let text = failed_room_said(vm, ui).unwrap_or_else(|| {
                "No room open — Enter opens the room selected in the sidebar".to_owned()
            });
            let p = Paragraph::new(text)
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL));
            frame.render_widget(p, regions[1]);
        }
    }
    render_status_bar(frame, chunks[1], vm);
    frame.render_widget(Paragraph::new(hint).wrap(Wrap { trim: false }), chunks[2]);

    match ui.mode {
        Mode::CommandPalette(ref buf) => render_palette(frame, area, buf),
        Mode::Prompt(ref p) => render_prompt(frame, area, p),
        Mode::AttentionReport { scroll } => {
            let selected =
                crate::state::showing_session(ui, vm).filter(|s| s.can_drive && s.ended.is_none());
            let page = selected.and_then(|_| vm.active.as_ref()?.session_attention.as_ref());
            let mut lines = vec!["Private room attention · r Refresh first page · n Next page · ↑/↓ scroll · Esc close".to_owned()];
            if let Some(selected) = selected {
                lines.push(selected.label.clone());
            }
            match page {
                None => lines.push("Current attention is not available for this selection; open a readable Session with drive access.".into()),
                Some(page) => {
                    if page.loading { lines.push("Reading current attention; state is not yet known.".into()); }
                    if let Some(error) = &page.error { lines.push(format!("Current state unknown: {error}")); }
                    if page.preparing { lines.push("Thread audience is still being checked".into()); }
                    lines.extend(page.lines.iter().cloned());
                    if !page.loading && page.error.is_none() {
                        if page.more { lines.push("More observations: n Next page".into()); }
                        else if !page.preparing && !page.lines.is_empty() { lines.push("No continuation in this observed page.".into()); }
                    }
                    if page.later { lines.push("Later page · r returns to first".into()); }
                }
            }
            lines.push("Delivery does not promise a reply. This is one private page, not a room-wide response count.".into());
            frame.render_widget(ratatui::widgets::Clear, area);
            frame.render_widget(
                Paragraph::new(lines.join("\n"))
                    .wrap(Wrap { trim: false })
                    .scroll((scroll, 0))
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title(" Selected Session attention "),
                    ),
                area,
            );
        }
        Mode::PauseReport {
            ref nodes,
            selected,
            scroll,
        } => {
            let title = format!(
                " Room pause/resume result {}/{} · ←/→ target · ↑/↓ scroll · Esc close ",
                selected.saturating_add(1),
                nodes.len()
            );
            let text = nodes
                .get(selected)
                .map_or("No nodes were selected", String::as_str);
            frame.render_widget(ratatui::widgets::Clear, area);
            frame.render_widget(
                Paragraph::new(text)
                    .wrap(Wrap { trim: false })
                    .scroll((scroll, 0))
                    .block(Block::default().borders(Borders::ALL).title(title)),
                area,
            );
        }
        Mode::Normal => {}
    }
}

/// The masked onboarding/attach prompt: the current field's label and its
/// **masked** value (one `•` per character for secret fields), never the text.
fn render_prompt(frame: &mut Frame, area: Rect, p: &Prompt) {
    // A note gets the rows it wraps onto at this width, under the field.
    let note_rows = p.kind.note().map_or(0, |n| {
        u16::try_from(
            n.chars()
                .count()
                .div_ceil(usize::from(area.width.saturating_sub(2).max(1))),
        )
        .unwrap_or(u16::MAX)
    });
    // The trust prompt shows the node's fingerprint, grouped, beside its art (ADR-028 K-5), so
    // the person compares it by eye as well as by what they paste.
    let card: Vec<String> = match (p.kind, p.target) {
        (PromptKind::Trust | PromptKind::AcceptOffer, Some(fp)) => {
            let mut c = vec!["this node:".to_owned()];
            c.extend(vox_text::fingerprint::card(
                &vox_core::node::link::b32_encode(&fp),
            ));
            c
        }
        _ => Vec::new(),
    };
    let card_rows = u16::try_from(card.len()).unwrap_or(u16::MAX);
    let h = 5u16
        .saturating_add(note_rows)
        .saturating_add(card_rows)
        .min(area.height);
    let y = area.height.saturating_sub(h);
    let overlay = Rect::new(area.x, y, area.width, h);
    let step = format!("{}/{}", p.step + 1, p.kind.fields().len());
    let mut body: Vec<Line> = card.into_iter().map(Line::from).collect();
    body.push(Line::from(format!(
        "{} ({step}): {}",
        p.label(),
        p.display()
    )));
    if let Some(note) = p.kind.note() {
        body.push(Line::from(note));
    }
    body.push(Line::from("Enter: next/submit · Esc: cancel"));
    let widget = Paragraph::new(body)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(p.kind.title()));
    frame.render_widget(widget, overlay);
}

/// The sidebar's width for a window `width` columns wide: 30 % of it, at least 28 columns and at
/// most 48, where a room row with its unread levels and its reachability fits; the timeline keeps
/// the most room.
fn sidebar_cols(width: u16) -> u16 {
    (width * 30 / 100).clamp(28, 48)
}

/// The inspector's width beside a room: 48 columns, where a member named by its trust glyph and
/// 26-character fingerprint, and the longest trust label under it, fit; half the room's
/// area where that is less.
fn inspector_cols(width: u16) -> u16 {
    48.min(width / 2)
}

/// **The sidebar** (ADR-028 W-1, W-2, #511): the node this TUI acts as and whether it is attached;
/// the rooms, grouped by what they need from the person, each group with its count; and every node
/// on this machine, attached or detached. Beside an open room as beside the list; it holds the
/// focus (L-3) and names its keys only while the list is the pane in use.
fn render_sidebar(frame: &mut Frame, area: Rect, vm: &ViewModel, ui: &UiState) {
    let mut items: Vec<ListItem> = vec![ListItem::new(format!(
        "node {} · {}",
        vm.node,
        if vm.attached {
            "Ready"
        } else {
            vm.machine_nodes
                .iter()
                .find(|(name, _)| *name == vm.node)
                .and_then(|(_, status)| status.as_deref())
                .unwrap_or("…")
        }
    ))];
    // **A trust offer waits under needs you** (ADR-028 K-15, K-18), before the rooms there.
    let needs_you = vox_agentcomms::attention::RoomGroup::NeedsYou;
    // **So does a repo with no room** (ADR-029 RB-5): Vox asks the person, not only the agent, with
    // the commands that answer it at a terminal.
    let headed = !vm.offers.is_empty() || !vm.room_asks.is_empty();
    if headed {
        let n = vm.offers.len()
            + vm.room_asks.len()
            + vm.channels.iter().filter(|c| c.group == needs_you).count();
        items.push(
            ListItem::new(format!("{} ({n})", needs_you.label()))
                .style(Style::default().add_modifier(Modifier::BOLD)),
        );
        for o in &vm.offers {
            let marker = if ui.selected_offer == Some(o.member) {
                "▶ "
            } else {
                "  "
            };
            let fp = vox_text::fingerprint::grouped(&vox_core::node::link::b32_encode(&o.member));
            let short: String = fp.chars().take(9).collect();
            let why = if o.why.contains(&vox_core::node::api::OfferWhy::TrustsYou) {
                "trusts you"
            } else {
                "joined"
            };
            let presented = crate::ident::alias_of(&vm.presented, &o.member).unwrap_or_default();
            items.push(ListItem::new(vec![
                Line::from(format!("{marker}offer: {short}… {presented}")),
                Line::from(format!("    not in keyring · {why}")),
            ]));
        }
        for a in &vm.room_asks {
            let mut lines = vec![Line::from(format!("  {}", a.sentence))];
            for (what, cmd) in &a.answers {
                lines.push(Line::from(Span::styled(
                    format!("    {what}: {cmd}"),
                    Style::default().add_modifier(Modifier::DIM),
                )));
            }
            items.push(ListItem::new(Text::from(lines)));
        }
    }
    let mut group = None;
    for (i, c) in vm.channels.iter().enumerate() {
        if group != Some(c.group) {
            group = Some(c.group);
            // Needs you is headed already, with its offers.
            if c.group != needs_you || !headed {
                let n = vm.channels.iter().filter(|o| o.group == c.group).count();
                let label = if c.group == vox_agentcomms::attention::RoomGroup::Quiet
                    && vm
                        .channels
                        .iter()
                        .any(|room| room.group == c.group && room.older_messages_not_loaded)
                {
                    "quiet or unknown"
                } else {
                    c.group.label()
                };
                items.push(
                    ListItem::new(format!("{label} ({n})"))
                        .style(Style::default().add_modifier(Modifier::BOLD)),
                );
            }
        }
        let marker = if i == ui.selected_channel && ui.selected_offer.is_none() {
            "▶ "
        } else {
            "  "
        };
        // The three unread levels (ADR-028 R-8, #484): to this node first.
        let levels: Vec<String> = [
            (c.to_you > 0).then(|| format!("to you {}", c.to_you)),
            (c.waiting > 0 || c.waiting_catching_up).then(|| {
                if c.waiting_catching_up {
                    format!("waiting {}, catching up", c.waiting)
                } else {
                    format!("waiting {}", c.waiting)
                }
            }),
            (c.unread > 0).then(|| format!("{} new", c.unread)),
            (c.coordination > 0).then(|| format!("{} coordination", c.coordination)),
            c.older_messages_not_loaded
                .then(|| "older messages not loaded; unread and asks unknown".to_owned()),
        ]
        .into_iter()
        .flatten()
        .collect();
        let unread = if levels.is_empty() {
            String::new()
        } else {
            format!(" ({})", levels.join(" · "))
        };
        // In words, never a padlock (ADR-028 L-8).
        let closed = if c.open_failure.is_some() {
            " (failed)"
        } else if c.preparing {
            " (preparing history)"
        } else if c.open {
            ""
        } else {
            " (closed)"
        };
        let attention = if c.waiting > 0 || (c.to_you > 0 && c.urgent > 0) {
            " @!"
        } else if c.to_you > 0 {
            " @"
        } else {
            ""
        };
        let (reach, reach_style) = reachability_label(c.reachability);
        let mut spans = vec![
            Span::raw(format!("{marker}{}{attention}{closed}{unread}  [", c.name)),
            Span::styled(reach, reach_style),
            Span::raw("]"),
        ];
        if let Some(reason) = &c.open_failure {
            spans.push(Span::raw(format!(" — {reason}")));
        }
        items.push(ListItem::new(Line::from(spans)));
    }
    if !vm.machine_nodes.is_empty() {
        items.push(
            ListItem::new("nodes on this machine")
                .style(Style::default().add_modifier(Modifier::BOLD)),
        );
        for (name, status) in &vm.machine_nodes {
            items.push(ListItem::new(format!(
                "  {name}  {}",
                status.as_deref().unwrap_or("…")
            )));
        }
    }
    let listing = ui.screen == Screen::ChannelList;
    let title = if listing {
        "Rooms (Enter: open · : command)"
    } else {
        "Rooms"
    };
    let block = Block::default().borders(Borders::ALL).title(title);
    let list = List::new(items).block(if listing { focus_block(block) } else { block });
    frame.render_widget(list, area);
}

/// **The offer selected** (ADR-028 K-15 – K-18): the node's fingerprint grouped with its art, what
/// is said of it (why it is offered, and which of the nodes in the keyring trust it, K-7), the
/// rooms, and the two things to do with it. Accepting asks no fingerprint comparison (K-16).
fn render_offer(frame: &mut Frame, area: Rect, o: &vox_core::node::api::Offer) {
    let mut lines: Vec<Line> =
        vox_text::fingerprint::card(&vox_core::node::link::b32_encode(&o.member))
            .into_iter()
            .map(Line::from)
            .collect();
    lines.push(Line::from(""));
    // Word for word what the app says of it (ADR-028 CL-1).
    lines.push(Line::from(o.said.clone()));
    let rooms: Vec<&str> = o.rooms.iter().map(|r| r.name.as_str()).collect();
    lines.push(Line::from(format!("In: {}", rooms.join(", "))));
    lines.push(Line::from(""));
    lines.push(Line::from(
        "It is not in your keyring. Trusting it lets it read what you write in every room you share, \
         now and later; you are asked for a name, and for read or read + drive.",
    ));
    lines.push(Line::from(
        "Dismissing it is yours alone: it is not told, and stays out of your keyring.",
    ));
    let p = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(focus_block(
            Block::default()
                .borders(Borders::ALL)
                .title("Trust offer (Enter: trust · x: dismiss)"),
        ));
    frame.render_widget(p, area);
}

/// The live tunnels, one per line with its number, member, service and how long it has been
/// still, then those that ended for a reason, with that reason (V030-11).
fn render_tunnels(frame: &mut Frame, area: Rect, vm: &ViewModel, ui: &UiState) {
    let now_ms = vox_core::transport::quic::unix_now_ms();
    let ago = |t_ms: u64| {
        let s = now_ms.saturating_sub(t_ms) / 1_000;
        if s < 120 {
            format!("{s}s")
        } else if s < 7200 {
            format!("{}m", s / 60)
        } else {
            format!("{}h", s / 3600)
        }
    };
    let short = |p: &vox_core::hash::Digest32| -> String {
        vox_core::node::link::b32_encode(p)
            .chars()
            .take(12)
            .collect()
    };
    let mut items: Vec<ListItem> = vm
        .tunnels
        .iter()
        .map(|t| {
            let marker = if ui.selected_tunnel == Some(t.id) {
                "▶ "
            } else {
                "  "
            };
            let way = if t.outbound { "to" } else { "from" };
            ListItem::new(format!(
                "{marker}tunnel {} {way} {} for {}: open {}, last moved {} ago",
                t.id,
                short(&t.peer),
                t.service,
                ago(t.opened),
                ago(t.last_moved)
            ))
        })
        .collect();
    if items.is_empty() {
        items.push(ListItem::new("  no tunnel is open"));
    }
    for t in vm.closed_tunnels.iter().rev() {
        let way = if t.outbound { "to" } else { "from" };
        items.push(ListItem::new(format!(
            "  tunnel {} {way} {} for {} was {} {} ago",
            t.id,
            short(&t.peer),
            t.service,
            t.why,
            ago(t.closed)
        )));
    }
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Tunnels (x: close the selected one · Esc: back)"),
    );
    frame.render_widget(list, area);
}

/// What this node decided, newest first, one line each (ADR-028 D-3): when, what, about whom (this
/// node's name for them, else their fingerprint's start), what was asked and why.
fn render_decisions(frame: &mut Frame, area: Rect, vm: &ViewModel) {
    let now_ms = vox_core::transport::quic::unix_now_ms();
    let ago = |at_ms: u64| {
        let s = now_ms.saturating_sub(at_ms) / 1_000;
        if s < 120 {
            format!("{s}s")
        } else if s < 7_200 {
            format!("{}m", s / 60)
        } else if s < 172_800 {
            format!("{}h", s / 3_600)
        } else {
            format!("{}d", s / 86_400)
        }
    };
    let mut items: Vec<ListItem> = vm
        .decisions
        .iter()
        .map(|e| {
            let short: String = e.by.chars().take(12).collect();
            let who = e
                .alias
                .as_ref()
                .map_or_else(|| short.clone(), |a| format!("{a} ({short})"));
            ListItem::new(format!(
                "  {:>4} ago  {} {who}: {} — {}",
                ago(e.at_ms),
                e.decided,
                e.asked,
                e.why
            ))
        })
        .collect();
    if items.is_empty() {
        items.push(ListItem::new(
            "  this node has decided nothing in the last 14 days",
        ));
    }
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Decisions (newest first · kept 14 days · Esc: back)"),
    );
    frame.render_widget(list, area);
}

/// Sharing a service listening on this machine into the room (ADR-028 S-4), as `vox serve` with
/// no name does: what listens here, then, for the one picked, what is said before it is shared.
fn render_serve(frame: &mut Frame, area: Rect, vm: &ViewModel, ui: &UiState) {
    if let Some(p) = vm.serve_preview.as_ref() {
        let lines: Vec<Line> = p
            .lines
            .iter()
            .map(|l| Line::from(format!("  {l}")))
            .chain(std::iter::once(Line::from("")))
            .chain(std::iter::once(Line::from(
                "  Enter: share it in this room · Esc: back to the list",
            )))
            .collect();
        let w = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(pane_block("Share a service", true, area.width));
        frame.render_widget(w, area);
        return;
    }
    let mut items: Vec<ListItem> = vm
        .listening
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let marker = if i == ui.selected_listening {
                "▶ "
            } else {
                "  "
            };
            ListItem::new(format!("{marker}{}", l.line))
        })
        .collect();
    if items.is_empty() {
        items.push(ListItem::new(
            "  nothing listening on this machine can be seen from here",
        ));
    }
    items.push(ListItem::new(format!(
        "  {}",
        crate::tunnel_cli::MAY_BE_MISSING
    )));
    let list = List::new(items).block(pane_block(
        "Services listening on this machine (Enter: preview · Esc: back)",
        true,
        area.width,
    ));
    frame.render_widget(list, area);
}

/// The reason the room selected in the sidebar did not reopen and, below it, what reopens it, as
/// `vox room list` says it.
fn failed_room_said(vm: &ViewModel, ui: &UiState) -> Option<String> {
    let reason = ui
        .selected_room
        .and_then(|id| vm.channels.iter().find(|c| c.channel_id == id))
        .and_then(|c| c.open_failure.as_deref())?;
    Some(match crate::room_cli::reopen_advice(reason, &vm.node) {
        Some(advice) => format!("{reason}\n\n{advice}"),
        None => reason.to_owned(),
    })
}

fn render_channel(frame: &mut Frame, area: Rect, vm: &ViewModel, ui: &mut UiState) {
    let Some(channel) = vm.active.as_ref() else {
        let text = failed_room_said(vm, ui).unwrap_or_else(|| "No room open".to_owned());
        let p = Paragraph::new(text)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL));
        frame.render_widget(p, area);
        return;
    };

    let regions = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(1)])
        .split(area);
    render_tabs(frame, regions[0], channel, ui);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Min(1),
            Constraint::Length(inspector_cols(area.width)),
        ])
        .split(regions[1]);

    // A Session has a composer only for a driver: typing into one is driving (ADR-029 DR-1,
    // CL-3).
    let session = showing_session(ui, vm);
    let in_session = matches!(ui.showing, Showing::Session(..));
    let composing = !in_session || session.is_some_and(|x| x.can_drive);
    let body = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(1),
            Constraint::Length(if composing { 3 } else { 0 }),
        ])
        .split(cols[0]);

    // General and tag pages are selected by the daemon before their page budget. Session
    // activity stays separate; lifecycle notices never enter General (ADR-033 LY-4).
    let timeline = crate::state::room_messages(channel, &ui.showing);
    let (notices, shown) = match &ui.showing {
        Showing::Tag(tag) => (
            Vec::new(),
            format!(
                " — tagged {} (:general for the room)",
                vox_agentcomms::envelope::shown(tag, vox_agentcomms::envelope::SHOWN_NAME)
            ),
        ),
        Showing::General => (
            channel.notices.clone(),
            if channel.room_older > 0 && channel.older_messages_not_loaded {
                format!(
                    " — {} saved older · older messages not loaded · ↑ at top to load",
                    channel.room_older
                )
            } else if channel.room_older > 0 {
                format!(" — {} older · ↑ at top to load", channel.room_older)
            } else if channel.older_messages_not_loaded {
                " — older messages not loaded · ↑ at top to request".to_owned()
            } else {
                String::new()
            },
        ),
        Showing::Session(..) => {
            let mut notices = Vec::new();
            if let Some(x) = session {
                notices.push(NoticeView {
                    timestamp: x.opened,
                    after: None,
                    text: format!("{} opened", x.label),
                });
                if let Some(at) = x.ended {
                    notices.push(NoticeView {
                        timestamp: at,
                        after: None,
                        text: format!("{} ended", x.label),
                    });
                }
                if !x.can_drive {
                    notices.push(NoticeView {
                        timestamp: u64::MAX,
                        after: None,
                        text: format!(
                            "Only members {} trusts with drive see inside this Session.",
                            x.node_alias
                        ),
                    });
                }
            }
            let shown = session.map_or_else(
                || " — a Session this room no longer lists".to_owned(),
                |x| {
                    format!(
                        " — {}{}",
                        x.label,
                        if x.ended.is_some() {
                            " · ended"
                        } else {
                            " · open"
                        }
                    )
                },
            );
            (notices, shown)
        }
    };
    // **A Session's name and id are its node's claim** (ADR-029 MD-3): over another node's
    // Session, a line says so beside the node, as this node knows it. This node's own needs none.
    let claim = session
        .filter(|x| x.node_alias != crate::ident::YOU)
        .map(|x| format!("{} — name and id as {} says", x.label, x.node_alias));
    let area = match &claim {
        Some(line) => {
            let split = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(1), Constraint::Min(1)])
                .split(body[0]);
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    line.clone(),
                    Style::default().add_modifier(Modifier::DIM),
                ))),
                split[0],
            );
            split[1]
        }
        None => body[0],
    };
    // This private action is visible only inside the exact selected drive-authorized Session.
    let area = if session.is_some_and(|s| s.can_drive && s.ended.is_none()) {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(2), Constraint::Min(1)])
            .split(area);
        let status = match channel.session_attention.as_ref() {
            Some(page) if page.loading => "Reading attention; current state unknown".to_owned(),
            Some(page) if page.error.is_some() => {
                "Attention state unknown · refresh in :attention".to_owned()
            }
            Some(page) if page.preparing => "Thread audience is still being checked".to_owned(),
            Some(page) => page
                .lines
                .first()
                .cloned()
                .unwrap_or_else(|| "Attention not yet observed".into()),
            None => "Attention not yet observed".into(),
        };
        frame.render_widget(
            Paragraph::new(format!(
                "Private room attention · :attention opens Refresh / Next\n{status}"
            ))
            .wrap(Wrap { trim: false }),
            split[0],
        );
        split[1]
    } else {
        area
    };
    let area = if matches!(ui.showing, Showing::Session(..)) {
        let status = channel.session_gap.as_ref().map(|gap| &gap.status);
        let mut words = status.map_or_else(
            || vox_core::node::api::SessionGapStatus::UnknownCoverage.note(),
            vox_core::node::api::SessionGapStatus::note,
        );
        if let Some((action, selector)) =
            status.and_then(vox_core::node::api::SessionGapStatus::action)
        {
            words.push_str(&format!(
                "\n:{action} · saved selector {}",
                vox_core::node::api::session_gap_selector(selector)
            ));
        }
        let height = ((words.chars().count() as u16 / area.width.max(1)) + 2)
            .min(area.height.saturating_sub(1));
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(height), Constraint::Min(1)])
            .split(area);
        frame.render_widget(Paragraph::new(words).wrap(Wrap { trim: false }), split[0]);
        split[1]
    } else {
        area
    };
    // Inside a Session, for a member with drive: its activity, a line each (SC-1).
    let inside = session.filter(|x| x.can_drive || !channel.session_lines.is_empty());
    if let Some(x) = inside {
        render_session(
            frame,
            area,
            (&channel.session_lines, channel.session_older),
            (ui.selected_session_line, ui.details_open),
            &format!(
                "Timeline — {}{}",
                x.label,
                if x.ended.is_some() {
                    " · ended"
                } else {
                    " · open"
                }
            ),
            focused(ui, Focus::Timeline),
        );
    } else {
        (ui.timeline_scroll, ui.on_screen, ui.timeline_at_top) = render_timeline(
            frame,
            area,
            &channel.held_back,
            timeline,
            (
                &notices,
                channel,
                &shown,
                matches!(ui.showing, Showing::General),
            ),
            Selection {
                scroll: ui.timeline_scroll,
                selected: ui.selected_message,
                reveal: std::mem::take(&mut ui.reveal_selected),
                focus: focused(ui, Focus::Timeline),
            },
            &mut ui.images.borrow_mut(),
        );
    }
    // Whom the next message is to, and whether it is urgent (ADR-028 W-4), by this node's names.
    let mut about = Vec::new();
    if !ui.to.is_empty() {
        let names: Vec<String> = ui
            .to
            .iter()
            .map(|id| {
                channel.members.iter().find(|m| m.id == *id).map_or_else(
                    || vox_core::node::link::b32_encode(id),
                    |m| m.nickname.clone(),
                )
            })
            .collect();
        about.push(format!("To: {}", names.join(", ")));
    }
    if ui.urgent {
        about.push("urgent".to_owned());
    }
    // What a reply answers, named in its composer's title until it is sent (ADR-028 R-9).
    let replying = ui.replying.map(|re| {
        channel
            .timeline
            .iter()
            .find(|m| m.entry_hash == re)
            .map_or_else(
                || "a message".to_owned(),
                |m| {
                    let words = m.body.as_deref().unwrap_or(UNDECRYPTABLE_MARKER);
                    let first: String = words
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .chars()
                        .take(40)
                        .collect();
                    format!("{}: {first}", m.author_nick)
                },
            )
    });
    // In a Session, the composer is to the session (DR-1.2).
    if let Some(x) = session.filter(|_| in_session) {
        about = vec![format!("to {}", x.label)];
    }
    if composing {
        render_composer(
            frame,
            body[1],
            &ui.composer,
            replying.as_deref(),
            &about.join(" · "),
            focused(ui, Focus::Composer),
        );
    }
    // Members above, and under them what is shared in the room (V030-25), when anything is.
    let shared_focus = focused(ui, Focus::Shared);
    // The pane's inner width: the command under the selected service is printed in full there,
    // wrapped, since it is longer than a line (ADR-028 S-3).
    let inner = usize::from(cols[1].width.saturating_sub(2)).max(20);
    let shared_lines = shared_lines(&channel.shared, ui.selected_share, shared_focus, inner);
    let side = if channel.shared.is_empty() && !channel.shared_more {
        vec![cols[1]]
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(3),
                Constraint::Length(
                    u16::try_from(shared_lines.len().saturating_add(2)).unwrap_or(u16::MAX),
                ),
            ])
            .split(cols[1])
            .to_vec()
    };
    render_members(
        frame,
        side[0],
        &channel.members,
        ui.selected_member,
        focused(ui, Focus::Members),
    );
    if let Some(area) = side.get(1) {
        let items: Vec<ListItem> = shared_lines.into_iter().map(ListItem::new).collect();
        frame.render_widget(
            List::new(items).block(pane_block(
                if channel.shared_more {
                    "Shared · n: next · r: first"
                } else {
                    "Shared · r: first"
                },
                shared_focus,
                area.width,
            )),
            *area,
        );
    }
    if ui.ended_open {
        render_ended_menu(frame, regions[1], channel, ui);
    }
}

/// **A Session, read from inside** (ADR-029 SC-1): a line per activity, the newest at the bottom;
/// the selected line marked `▶`, and under it, while open, its Details: each part labelled, its
/// text indented. The window keeps the selected line in view.
fn render_session(
    frame: &mut Frame,
    area: Rect,
    (lines, older): (&[crate::viewmodel::SessionLineView], u64),
    (selected, details): (Option<usize>, bool),
    title: &str,
    focus: bool,
) {
    let width = usize::from(area.width.saturating_sub(2)).max(1);
    let height = usize::from(area.height.saturating_sub(2));
    let mut rows: Vec<Line> = Vec::new();
    // What is older than the page shown, and how to see it (ADR-034 FR-4).
    if older > 0 {
        rows.push(Line::from(Span::styled(
            format!(
                "· {older} older {} not shown: Up past the first line loads the page before it",
                if older == 1 { "entry" } else { "entries" }
            ),
            Style::default().add_modifier(Modifier::DIM | Modifier::ITALIC),
        )));
    }
    let mut at = None;
    for (i, l) in lines.iter().enumerate() {
        let chosen = selected == Some(i);
        if chosen {
            at = Some(rows.len());
        }
        let mark = if chosen { "▶ " } else { "  " };
        rows.extend(wrap(Line::from(format!("{mark}{}", l.text)), width));
        if chosen && details {
            for (label, body) in &l.details {
                rows.extend(wrap(
                    Line::from(Span::styled(
                        format!("    {label}:"),
                        Style::default().add_modifier(Modifier::DIM),
                    )),
                    width,
                ));
                for part in body.lines() {
                    rows.extend(wrap(Line::from(format!("      {part}")), width));
                }
            }
        }
    }
    if lines.is_empty() {
        rows.push(Line::from(Span::styled(
            "· nothing from this Session yet",
            Style::default().add_modifier(Modifier::DIM | Modifier::ITALIC),
        )));
    }
    // The newest at the bottom, unless that would hide the selected line.
    let mut end = rows.len();
    if let Some(top) = at {
        if top + height < end {
            end = (top + height).max(height.min(rows.len()));
        }
    }
    let start = end.saturating_sub(height);
    let shown: Vec<Line> = rows[start..end].to_vec();
    frame.render_widget(
        Paragraph::new(shown).block(pane_block(title, focus, area.width)),
        area,
    );
}

fn tab_label(x: &crate::viewmodel::SessionView, ui: &UiState) -> (String, bool) {
    // Keep alias first. The name disambiguates same-node Sessions without collecting
    // every live metadata page merely to count that node's Sessions.
    let name = x.name.as_deref().filter(|name| !name.is_empty());
    let label = name.map_or_else(
        || x.label.clone(),
        |name| format!("{} · {name}", x.node_alias),
    );
    (
        format!(
            "{}{}",
            if x.waiting { "@! " } else { "" },
            vox_agentcomms::envelope::shown(&label, 48)
        ),
        ui.showing == Showing::Session(x.node, x.id.clone()),
    )
}

/// The room's tab row is independent of history: one bounded live page and explicit paging.
fn render_tabs(frame: &mut Frame, area: Rect, channel: &ChannelView, ui: &UiState) {
    let rows = session_rows(channel, false);
    let labels: Vec<(String, bool)> = rows
        .iter()
        .map(|row| match row {
            SessionRow::General => ("General".into(), ui.showing == Showing::General),
            SessionRow::Session(i) => tab_label(&channel.sessions[*i], ui),
            SessionRow::Selected => channel
                .selected_session
                .as_ref()
                .map(|x| tab_label(x, ui))
                .unwrap_or_default(),
            SessionRow::Ended => ("Ended…".into(), ui.ended_open),
            SessionRow::First => ("First tabs".into(), false),
            SessionRow::Next => ("More tabs →".into(), false),
            SessionRow::History(_) => (String::new(), false),
        })
        .collect();
    let focused = focused(ui, Focus::Tabs);
    let selected = if focused && !ui.ended_open {
        ui.selected_session_row.min(labels.len().saturating_sub(1))
    } else {
        labels.iter().position(|(_, on)| *on).unwrap_or(0)
    };
    let width = usize::from(area.width.saturating_sub(4));
    let cost = |i: usize| Line::from(labels[i].0.as_str()).width() + 5;
    let mut first = 0;
    while first < selected && (first..=selected).map(cost).sum::<usize>() > width {
        first += 1;
    }
    let mut spans = Vec::new();
    let mut used = 0;
    if first > 0 {
        spans.push(Span::raw("‹ "));
        used += 2;
    }
    for (i, (label, on)) in labels.iter().enumerate().skip(first) {
        let text = format!("{}{}", if *on { "▸ " } else { "" }, label);
        let len = Line::from(text.as_str()).width() + if i > first { 3 } else { 0 };
        if used + len > width && i > first {
            spans.push(Span::raw(" ›"));
            break;
        }
        if i > first {
            spans.push(Span::raw(" │ "));
        }
        let style = if focused && !ui.ended_open && selected == i {
            Style::default().add_modifier(Modifier::REVERSED)
        } else if *on {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        spans.push(Span::styled(text, style));
        used += len;
    }
    let title = format!(
        "{} · {} members · Tabs",
        channel.name,
        channel.members.len()
    );
    frame.render_widget(
        Paragraph::new(Line::from(spans)).block(pane_block(&title, focused, area.width)),
        area,
    );
}

/// A requested history page, never a permanent vertical Session list. Empty pages still expose
/// Next because the authoritative history may contain live rows between ended Sessions.
fn render_ended_menu(frame: &mut Frame, area: Rect, channel: &ChannelView, ui: &UiState) {
    let rows = session_rows(channel, true);
    let items: Vec<ListItem> = rows
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let text = match row {
                SessionRow::History(at) => format!("{} · ended", channel.ended_sessions[*at].label),
                SessionRow::Ended => "Back to tabs · Esc".into(),
                SessionRow::First => "First history page".into(),
                SessionRow::Next => "Next history page →".into(),
                _ => String::new(),
            };
            ListItem::new(format!(
                "{}{}",
                if i == ui.selected_session_row {
                    "▶ "
                } else {
                    "  "
                },
                text
            ))
        })
        .collect();
    let height = u16::try_from(items.len().saturating_add(2))
        .unwrap_or(u16::MAX)
        .min(area.height);
    let menu = Rect::new(area.x, area.y, area.width.min(80), height);
    let mut selection =
        ratatui::widgets::ListState::default().with_selected(Some(ui.selected_session_row));
    frame.render_widget(ratatui::widgets::Clear, menu);
    frame.render_stateful_widget(
        List::new(items).block(pane_block("Ended · history page", true, menu.width)),
        menu,
        &mut selection,
    );
}

/// The Shared pane's lines (ADR-028 S-3): each service, and under the one selected while the pane
/// has focus, what reaching it needs, each fact ✓ or missing with its fix, and, in full, the
/// command `y` copies.
fn shared_lines(
    shared: &[crate::viewmodel::SharedView],
    selected: usize,
    focus: bool,
    width: usize,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for (i, s) in shared.iter().enumerate() {
        let here = focus && i == selected.min(shared.len().saturating_sub(1));
        lines.push(Line::from(format!(
            "{}{}",
            if here { "▶ " } else { "  " },
            s.line
        )));
        if here {
            for r in &s.ready {
                // A terminal that cannot show ✓ is told the same in letters.
                let r = if theme::ascii() {
                    r.replacen("✓ ", "ok: ", 1)
                } else {
                    r.clone()
                };
                lines.push(Line::from(format!("    {r}")));
            }
            if let Some(hint) = &s.browser_hint {
                lines.extend(wrap(Line::from(format!("    {hint}")), width));
            }
            lines.push(Line::from("    y copies:"));
            let chars: Vec<char> = s.copy.chars().collect();
            for chunk in chars.chunks(width.saturating_sub(6).max(10)) {
                lines.push(Line::from(format!(
                    "      {}",
                    chunk.iter().collect::<String>()
                )));
            }
        }
    }
    lines
}

fn focused(ui: &UiState, pane: Focus) -> bool {
    ui.screen == Screen::Channel && ui.focus == pane && matches!(ui.mode, Mode::Normal)
}

/// Where the timeline is: scrolled `scroll` lines up from its newest, and the message selected,
/// which `reveal` says to scroll into view on this draw; and whether it has the focus.
struct Selection {
    scroll: usize,
    selected: Option<Digest32>,
    reveal: bool,
    focus: bool,
}

fn render_timeline<'a>(
    frame: &mut Frame,
    area: Rect,
    held_back: &[String],
    timeline: impl DoubleEndedIterator<Item = &'a MessageView> + Clone,
    // What happened to the room, its retention, and what is shown beyond the room's own
    // conversation (" — <a Session's label>"), for the header.
    (room_notices, channel, showing, general): (&[NoticeView], &ChannelView, &str, bool),
    at: Selection,
    images: &mut crate::images::Images,
) -> (usize, Vec<Digest32>, bool) {
    let retention = &channel.retention;
    let thread = channel.expanded_thread.as_ref().filter(|_| general);
    let indented: std::collections::HashSet<_> = thread
        .into_iter()
        .flat_map(|t| t.replies.iter().map(|r| r.entry_hash))
        .collect();
    let Selection {
        mut scroll,
        selected,
        reveal,
        focus,
    } = at;
    // Who this room holds back for equivocating comes first, one line each (V210-66).
    let notices = held_back.iter().map(|n| {
        Line::from(Span::styled(
            format!("{} {n}", warn_glyph(true)),
            theme::strong(theme::DANGER),
        ))
    });
    // What happened to the room, one line each among the messages by time (ADR-028 E-5): `ann
    // renamed the room to family`. Never a message: no author, nothing to reply to.
    let notice_line = |n: &NoticeView| {
        Line::from(Span::styled(
            format!("· {}", n.text),
            Style::default().add_modifier(Modifier::DIM | Modifier::ITALIC),
        ))
    };
    // Each notice goes right after the message it follows in the room's order (`after`, #562): its
    // time claims whole seconds, so by time a change made just after a post drew above it. One
    // whose message is not in the timeline goes by time.
    let anchored = |n: &NoticeView| {
        n.after
            .is_some_and(|h| timeline.clone().any(|m| m.entry_hash == h))
    };
    let mut said = room_notices
        .iter()
        .filter(|n| !anchored(n))
        .rev()
        .peekable();
    // The pane shows its newest lines, `scroll` lines up from the end (V210-82): drawn from the
    // top, a room that outgrew the pane hid every new message below its bottom edge. The lines
    // are wrapped here, not by the widget, so the count the window is taken from is the count
    // drawn. Built newest first and only as far back as the window reaches (V210-120): every
    // frame built a line for every message the room had ever held, so a long room cost each
    // frame its history.
    let width = usize::from(area.width.saturating_sub(2)).max(1);
    let height = usize::from(area.height.saturating_sub(2));
    let want = height.saturating_add(scroll);
    let mut rows: Vec<Line> = Vec::new();
    // Which message each row belongs to, so the frame can say which messages it showed.
    let mut owners: Vec<Option<Digest32>> = Vec::new();
    // The rows kept for an image drawn over them, by which image (ADR-028 F-11).
    let mut pics: Vec<Option<usize>> = Vec::new();
    let mut drawn: Vec<(Digest32, std::sync::Arc<image::DynamicImage>)> = Vec::new();
    let mut push = |rows: &mut Vec<Line<'static>>,
                    owner: Option<Digest32>,
                    pic: Option<usize>,
                    l: Line<'static>| {
        let indent = if owner.is_some_and(|h| indented.contains(&h)) {
            4
        } else {
            0
        };
        for mut row in wrap(l, width.saturating_sub(indent).max(1))
            .into_iter()
            .rev()
        {
            if indent > 0 {
                row.spans.insert(0, Span::raw("    "));
            }
            rows.push(row);
            owners.push(owner);
            pics.push(pic);
        }
    };
    let mut reached_oldest = true;
    // While the selected message must be scrolled to, the rows go on until all of its are in.
    let seek = reveal && selected.is_some();
    let mut found = false;
    for m in timeline.clone().rev() {
        if rows.len() >= want && (!seek || found) {
            reached_oldest = false;
            break;
        }
        while let Some(n) = said.next_if(|n| n.timestamp > m.timestamp) {
            push(&mut rows, None, None, notice_line(n));
        }
        for n in room_notices
            .iter()
            .rev()
            .filter(|n| n.after == Some(m.entry_hash))
        {
            push(&mut rows, None, None, notice_line(n));
        }
        // Under a message it sent, who has read it, or where it is while nobody is known to
        // have (ADR-028 R-6). Rows run newest first here, so it goes before the message's own.
        // `pulled by agent-2 · read by ann` (ADR-028 F-7).
        if general && m.thread.is_none() {
            if let Some(summary) = channel.threads.get(&m.entry_hash).filter(|s| s.replies > 0) {
                let ago = vox_core::transport::quic::unix_now_ms()
                    .saturating_sub(summary.last_reply)
                    / 1000;
                let opened = thread.filter(|t| t.root == m.entry_hash);
                let action = opened.map_or_else(
                    || "Enter: open thread".to_owned(),
                    |t| {
                        format!(
                            "{} reply page · {}← close; reopen for first page",
                            if t.first_page { "first" } else { "later" },
                            if t.more { "→ next page · " } else { "" }
                        )
                    },
                );
                let authors = vox_agentcomms::envelope::reveal_keeping(&summary.authors, |_| false);
                push(
                    &mut rows,
                    Some(m.entry_hash),
                    None,
                    Line::from(Span::styled(
                        format!(
                            "  {} {} · {}{} · last reply {ago}s ago · {action}",
                            summary.replies,
                            if summary.replies == 1 {
                                "reply"
                            } else {
                                "replies"
                            },
                            authors,
                            if summary.more_authors {
                                ", and more"
                            } else {
                                ""
                            }
                        ),
                        Style::default().add_modifier(Modifier::DIM),
                    )),
                );
            } else if thread.is_some_and(|t| t.root == m.entry_hash) {
                push(
                    &mut rows,
                    Some(m.entry_hash),
                    None,
                    Line::from(if channel.threads.contains_key(&m.entry_hash) {
                        "  No replies yet · Ctrl-R reply in thread · ← close"
                    } else {
                        "  Thread summary unavailable · ← close"
                    }),
                );
            }
        }
        let read = if m.read_by.is_empty() {
            m.whereabouts.clone()
        } else {
            format!("{READ_BY}{}", m.read_by)
        };
        let under = match (m.pulled_by.is_empty(), read.is_empty()) {
            (true, _) => read,
            (false, true) => format!("{PULLED_BY}{}", m.pulled_by),
            (false, false) => format!("{PULLED_BY}{} \u{b7} {read}", m.pulled_by),
        };
        if !under.is_empty() {
            let l = Line::from(Span::styled(
                format!("  {under}"),
                Style::default().add_modifier(Modifier::DIM),
            ));
            push(&mut rows, Some(m.entry_hash), None, l);
        }
        // Its tags, quiet, under it (#636): `:tag` shows the room's messages tagged so.
        if !m.tags.is_empty() {
            let l = Line::from(Span::styled(
                format!("  tags: {}", crate::room_cli::shown_tags(&m.tags)),
                Style::default().add_modifier(Modifier::DIM),
            ));
            push(&mut rows, Some(m.entry_hash), None, l);
        }
        // **An image it shares, under it** (ADR-028 F-11): drawn once this node's copy is
        // verified, on a terminal that draws images; otherwise said in words.
        if let Some(img) = &m.image {
            match &img.state {
                ImageState::Ready(decoded) if images.draws() => {
                    let at = drawn.len();
                    drawn.push((m.entry_hash, std::sync::Arc::clone(decoded)));
                    for _ in 0..crate::images::IMAGE_ROWS {
                        push(&mut rows, Some(m.entry_hash), Some(at), Line::default());
                    }
                }
                state => {
                    let l = Line::from(Span::styled(
                        format!(
                            "  {IMAGE_MARKER}{} {}\u{d7}{} \u{2014} {}",
                            vox_agentcomms::envelope::reveal_keeping(&img.name, |_| false),
                            img.width,
                            img.height,
                            match state {
                                ImageState::Unverified => IMAGE_UNVERIFIED,
                                ImageState::Ready(_) => "verified; this terminal draws no images",
                                ImageState::NotDrawn(why) => why,
                            }
                        ),
                        Style::default().add_modifier(Modifier::DIM),
                    ));
                    push(&mut rows, Some(m.entry_hash), None, l);
                }
            }
        }
        let chosen = selected == Some(m.entry_hash);
        push(&mut rows, Some(m.entry_hash), None, message_line(m, chosen));
        // **The one message this replies to, quoted above it** (ADR-028 R-9, #485).
        if let Some(q) = &m.quote {
            let l = Line::from(Span::styled(
                format!(
                    "{QUOTE_MARKER}{}",
                    q.text.as_deref().map_or_else(
                        || "(a message this room does not hold yet)".to_owned(),
                        |t| vox_agentcomms::envelope::reveal_keeping(t, |_| false),
                    )
                ),
                Style::default().add_modifier(Modifier::DIM | Modifier::ITALIC),
            ));
            push(&mut rows, Some(m.entry_hash), None, l);
        }
        found |= chosen;
    }
    if reached_oldest {
        for l in said.map(notice_line).chain(notices.rev()) {
            push(&mut rows, None, None, l);
        }
    }
    rows.reverse();
    owners.reverse();
    pics.reverse();
    if seek {
        // Into view: its top row no higher than the window's, its bottom no lower. Counted up
        // from the newest row, as `scroll` is.
        let up = |i: usize| rows.len() - 1 - i;
        if let (Some(top), Some(low)) = (
            owners.iter().position(|o| o.is_some() && *o == selected),
            owners.iter().rposition(|o| o.is_some() && *o == selected),
        ) {
            let (from, to) = (up(low), up(top) + 1);
            if to > scroll + height {
                scroll = to.saturating_sub(height);
            }
            if from < scroll {
                scroll = from;
            }
        }
    }
    // Only a window that reached the oldest line can be short of `want`, so this is the most
    // there is to scroll; the scroll drawn is returned, and PageDown moves from it at once.
    let scroll = scroll.min(rows.len().saturating_sub(height));
    let bottom = rows.len() - scroll;
    let window = bottom.saturating_sub(height)..bottom;
    let shown: Vec<Line> = rows[window.clone()].to_vec();
    let mut on_screen: Vec<Digest32> = owners[window.clone()].iter().flatten().copied().collect();
    on_screen.dedup();
    // The room's header always says its retention (ADR-028 R-7).
    let title = if scroll > 0 {
        format!("Timeline{showing} · {RETENTION} {retention} (scrolled — End: newest)")
    } else {
        format!(
            "Timeline{showing} · {RETENTION} {retention}{}",
            if channel.notices_more {
                " · N: older notices · R: latest"
            } else {
                " · R: latest notices"
            }
        )
    };
    let p = Paragraph::new(shown).block(pane_block(&title, focus, area.width));
    frame.render_widget(p, area);
    images.retain_visible(&on_screen, area.width.saturating_sub(2));
    // Each image whose rows are all in the window is drawn over them; one cut by its edge is not.
    for (at, (entry, img)) in drawn.iter().enumerate() {
        let mine: Vec<usize> = window.clone().filter(|i| pics[*i] == Some(at)).collect();
        if mine.len() == usize::from(crate::images::IMAGE_ROWS) {
            let y = u16::try_from(mine[0] - window.start).unwrap_or(u16::MAX);
            let rect = Rect::new(
                area.x + 1,
                area.y.saturating_add(1).saturating_add(y),
                area.width.saturating_sub(2),
                crate::images::IMAGE_ROWS,
            );
            images.draw(frame, rect, *entry, img);
        }
    }
    (scroll, on_screen, reached_oldest && window.start == 0)
}

/// One message as the timeline draws it: who, to whom, and what it says; `chosen` marks it
/// selected.
fn message_line(m: &MessageView, chosen: bool) -> Line<'static> {
    // Characters a reader cannot see are shown as escapes (#331).
    let body = m.body.as_deref().map_or_else(
        || UNDECRYPTABLE_MARKER.to_owned(),
        |b| vox_agentcomms::envelope::reveal_keeping(b, |c| c == '\n' || c == '\t'),
    );
    let mut spans = Vec::with_capacity(3);
    if m.late {
        // In its true place, above rows already read: say so, or it goes unseen.
        spans.push(Span::styled(
            LATE_MARKER,
            Style::default().add_modifier(Modifier::DIM | Modifier::ITALIC),
        ));
    }
    spans.push(Span::styled(
        if m.addressed.is_empty() {
            format!("{}: ", m.author_nick)
        } else {
            format!("{} {}: ", m.author_nick, m.addressed)
        },
        Style::default().add_modifier(Modifier::BOLD),
    ));
    spans.push(Span::raw(body));
    if chosen {
        spans.insert(
            0,
            Span::styled(
                SELECTED_MARKER,
                Style::default().add_modifier(Modifier::BOLD),
            ),
        );
    }
    Line::from(spans)
}

/// `line` broken into rows of at most `width` display columns, its styles kept.
fn wrap(line: Line<'_>, width: usize) -> Vec<Line<'_>> {
    let mut rows = Vec::new();
    let mut row = Line::default();
    let mut used = 0;
    for span in line.spans {
        let mut piece = String::new();
        for ch in span.content.chars() {
            let w = Span::raw(&*ch.encode_utf8(&mut [0; 4])).width();
            if used + w > width && used > 0 {
                row.spans
                    .push(Span::styled(std::mem::take(&mut piece), span.style));
                rows.push(std::mem::take(&mut row));
                used = 0;
            }
            piece.push(ch);
            used += w;
        }
        if !piece.is_empty() {
            row.spans.push(Span::styled(piece, span.style));
        }
    }
    rows.push(row);
    rows
}

fn render_composer(
    frame: &mut Frame,
    area: Rect,
    text: &str,
    replying: Option<&str>,
    about: &str,
    focus: bool,
) {
    let shown = if text.is_empty() && !focus {
        "type a message — Tab to focus the composer, : for commands".to_owned()
    } else if focus {
        format!("{text}▏")
    } else {
        text.to_owned()
    };
    // What a reply answers (ADR-028 R-9), and whom it is to and whether it is urgent (W-4).
    let mut said: Vec<String> = Vec::new();
    if let Some(r) = replying {
        said.push(format!("reply in thread · to {r} (Esc: not a reply)"));
    }
    if !about.is_empty() {
        said.push(about.to_owned());
    }
    let title = if said.is_empty() {
        "Composer".to_owned()
    } else {
        format!("Composer — {}", said.join(" · "))
    };
    let p = Paragraph::new(shown).block(pane_block(&title, focus, area.width));
    frame.render_widget(p, area);
}

fn render_members(
    frame: &mut Frame,
    area: Rect,
    members: &[MemberView],
    selected: Option<vox_core::hash::Digest32>,
    focus: bool,
) {
    let items: Vec<ListItem> = members
        .iter()
        .map(|m| {
            // The marker is on the member a command would act on: the same identity (V210-82).
            let marker = if selected == Some(m.id) && focus {
                "▶ "
            } else {
                "  "
            };
            // Glyph, weight and words, never colour alone (ADR-028 L-4, E-6).
            let (glyph, style) = trust_mark(m.trust);
            let mut lines = vec![Line::from(vec![
                Span::raw(marker),
                Span::styled(format!("{glyph}{}", m.nickname), style),
            ])];
            if let Some(label) = trust_label(m.trust) {
                lines.push(Line::from(Span::styled(
                    format!("    {label}"),
                    theme::fg(theme::TEXT_SECONDARY),
                )));
            }
            // What your keyring entry grants it, on a line of its own (ADR-028 K-14).
            if let Some(capability) = m.capability {
                lines.push(Line::from(Span::styled(
                    format!("    {}", capability.words()),
                    theme::fg(theme::TEXT_SECONDARY),
                )));
            }
            if m.trust != Trust::You {
                let release = m
                    .software
                    .as_ref()
                    .and_then(|s| s.application.release.as_deref())
                    .unwrap_or("unknown");
                let support = if m.software_observation_supported {
                    ""
                } else {
                    " (metadata unavailable)"
                };
                lines.push(Line::from(Span::styled(
                    format!("    Vox {release}{support}"),
                    theme::fg(theme::TEXT_SECONDARY),
                )));
                if let Some(warning) = &m.software_warning {
                    lines.extend(wrap(
                        Line::from(Span::styled(
                            format!("    {warning}"),
                            theme::fg(theme::TEXT_SECONDARY),
                        )),
                        usize::from(area.width.saturating_sub(2).max(1)),
                    ));
                }
            }
            // The selected member's card (ADR-028 K-1, L-9): its fingerprint whole and grouped,
            // with its art beside it, never the art alone.
            if selected == Some(m.id) && focus {
                // Which machine it says it runs on (ADR-020 §4.9b), as its claim.
                if let Some(machine) = &m.machine {
                    lines.push(Line::from(Span::styled(
                        format!("    says it runs on {machine}"),
                        theme::fg(theme::TEXT_SECONDARY),
                    )));
                }
                if let Some(note) = &m.machine_note {
                    lines.push(Line::from(Span::styled(
                        format!("    {note}"),
                        theme::fg(theme::TEXT_SECONDARY),
                    )));
                }
                for row in vox_text::fingerprint::card(&vox_core::node::link::b32_encode(&m.id)) {
                    lines.push(Line::from(format!("    {row}")));
                }
            }
            ListItem::new(lines)
        })
        .collect();
    let list = List::new(items).block(pane_block("Members", focus, area.width));
    frame.render_widget(list, area);
}

/// The trust keyring (ADR-028 W-1, K-1): each node by your name for it, with its fingerprint
/// whole and grouped and its art beside it.
fn render_keyring(frame: &mut Frame, area: Rect, vm: &ViewModel) {
    let items: Vec<ListItem> = match &vm.keyring {
        None => vec![ListItem::new(Line::from(
            "  who this node trusts is not known yet; it is listed here once it is known",
        ))],
        Some(keyring) if keyring.is_empty() => vec![ListItem::new(Line::from(
            "  you trust no node yet (`vox trust add`)",
        ))],
        Some(keyring) => keyring
            .iter()
            .map(|(fp, alias)| {
                // An alias another differs from only by case is told apart (ADR-028 K-4).
                let alias = crate::ident::alias_of(keyring, fp).unwrap_or_else(|| alias.clone());
                let mut lines = vec![Line::from(format!("  {}", vox_text::shown(&alias, 64)))];
                for row in vox_text::fingerprint::card(&vox_core::node::link::b32_encode(fp)) {
                    lines.push(Line::from(format!("    {row}")));
                }
                lines.push(Line::from(""));
                ListItem::new(lines)
            })
            .collect(),
    };
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Keyring (Esc: back)"),
    );
    frame.render_widget(list, area);
}

/// A pane's frame, its title said once: "Members", or "Members [focus]" while it holds the focus.
/// The mark is never what a long title loses to the pane's `width`: the title is cut short, ending
/// "…", so a person always sees which pane has the focus.
fn pane_block(title: &str, focus: bool, width: u16) -> Block<'static> {
    let b = Block::default().borders(Borders::ALL);
    if focus {
        const MARK: &str = " [focus]";
        let room = usize::from(width.saturating_sub(2)).saturating_sub(MARK.len());
        let mut shown = String::new();
        if Line::from(title).width() <= room {
            shown.push_str(title);
        } else {
            let mut used = 0;
            for ch in title.chars() {
                let w = Span::raw(&*ch.encode_utf8(&mut [0; 4])).width();
                if used + w + 1 > room {
                    break;
                }
                shown.push(ch);
                used += w;
            }
            shown.push('…');
        }
        focus_block(b.title(format!("{shown}{MARK}")))
    } else {
        b.title(title.to_owned())
            .border_style(theme::fg(theme::LINE_HAIR))
    }
}

/// A focused pane's border: the accent, bold, so focus reads by weight where there is no colour
/// (ADR-028 L-3, E-6).
fn focus_block(b: Block<'_>) -> Block<'_> {
    b.border_style(theme::fg(theme::ACCENT).add_modifier(Modifier::BOLD))
}

fn render_status_bar(frame: &mut Frame, area: Rect, vm: &ViewModel) {
    // Which node's rooms are on screen, and every node the daemon has attached (ADR-015 9.1,
    // ADR-026 S-4). There is no locked state: a node is attached, or waits for its passphrase.
    let node = if vm.attached {
        format!("node {}", vm.node)
    } else {
        let status = vm
            .machine_nodes
            .iter()
            .find(|(name, _)| *name == vm.node)
            .and_then(|(_, status)| status.as_deref())
            .unwrap_or("…");
        format!("node {} ({status})", vm.node)
    };
    let lock = if vm.nodes.is_empty() {
        format!("{node}  ·  Ready: none")
    } else {
        format!("{node}  ·  Ready: {}", vm.nodes.join(", "))
    };
    // The keyring window (ADR-028 K-9): whether a keyring change will ask for the passphrase.
    let keyring = if vm.attached {
        format!("  ·  {}", keyring_label(vm.keyring_open_secs))
    } else {
        String::new()
    };
    let mut spans = vec![Span::raw(format!(
        " sync: {}  ·  {lock}{keyring}",
        sync_label(vm.sync)
    ))];
    if !vm.mlock_active {
        spans.push(Span::styled(
            format!("  {} mlock unavailable (zeroize-only)", warn_glyph(false)),
            theme::fg(theme::ATTENTION),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

pub use vox_core::node::snapshot::keyring_label;

/// The most rows the line under the status bar takes: a long notice wraps onto as many as this,
/// and no more, so the screen above it keeps its room.
pub const HINT_ROWS_MAX: u16 = 4;

/// How many rows `hint` takes wrapped at `width` columns: at least one, at most [`HINT_ROWS_MAX`].
///
/// **A notice is read whole** (#410): what attaching a node said — the anchors file's path, each
/// line it skipped, that it carries on with no anchor — ran past the screen's edge on one row, and
/// the part that said it carries on was cut off.
fn hint_rows(hint: &str, width: u16) -> u16 {
    let width = usize::from(width.max(1));
    // Wrapped at word boundaries, a line can need one more row than its length alone says.
    let rows = match hint.chars().count().div_ceil(width) {
        0 | 1 => 1,
        n => n + 1,
    };
    u16::try_from(rows)
        .unwrap_or(HINT_ROWS_MAX)
        .min(HINT_ROWS_MAX)
}

/// What the line under the status bar says. A transient status/alert takes precedence over the
/// static keybind hint, and a core notice (an invite link, a join, a consent) over the hint but
/// not over a status the user's own last command produced after it (a notice that arrives later
/// clears that status: `event_loop`).
fn hint_text(ui: &UiState, vm: &ViewModel) -> String {
    if let Some(msg) = ui.status_message.as_ref() {
        return format!(" {msg}");
    }
    if let Some(notice) = vm.notice.as_ref() {
        return format!(" {notice}");
    }
    match ui.screen {
        Screen::ChannelList => {
            " ↑/↓ select · Enter open · t tunnels · k keyring · d decisions · :new <name> · :join · :unlock · Ctrl-C quit"
        }
        Screen::Channel if ui.focus == Focus::Tabs => {
            " A step is one thing an agent did in its Session: a message, a command it ran, or a file it edited. · ←/→ tabs · ↑/↓ menu · Enter open/page · :sessions-first / :sessions-next · Tab switch pane · :general · Esc back"
        }
        // A Session's own help line (ADR-029 §8): its driving words join it as they are built,
        // for a member with drive only (CL-3).
        Screen::Channel if showing_session(ui, vm).is_some_and(|x| x.can_drive) => {
            " Tab switch pane · ↑/↓ select a line · End latest · Enter or d: Details · a approve · r reject · 1-9 answer · type to the session, /command · :share <path> · :interrupt · :stop · :general · : command · Esc back"
        }
        Screen::Channel if matches!(ui.showing, Showing::Session(..)) => {
            " Tab switch pane · ↑/↓ select · Enter show · :general · :session <name> · : command · Esc back"
        }
        Screen::Channel => {
            " Tab switch pane · ↑/↓ select · Ctrl-R reply in thread · Enter open thread / go to quote · → next replies · ← close thread · PgUp/PgDn page/scroll · End/:latest newest · :to <name> · :urgent · :pause [nodes] · :resume [nodes] · :share <path> · :link · :general · :session <name> · :tag <tag> · : command · Esc back"
        }
        Screen::Tunnels => " ↑/↓ select · x close the selected tunnel · : command · Esc back",
        Screen::Serve if vm.serve_preview.is_some() => " Enter share it · Esc back to the list",
        Screen::Serve => " ↑/↓ select · Enter preview · :serve <port> · Esc back to the room",
        Screen::Keyring => " : command · Esc back",
        Screen::Decisions => " what this node decided, newest first · : command · Esc back",
    }
    .to_owned()
}

fn render_palette(frame: &mut Frame, area: Rect, buf: &str) {
    // A one-line modal overlay near the bottom.
    let h = 3.min(area.height);
    let y = area.height.saturating_sub(h);
    let overlay = Rect::new(area.x, y, area.width, h);
    let p = Paragraph::new(format!(":{buf}")).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Command (Esc cancel)"),
    );
    frame.render_widget(p, overlay);
}
