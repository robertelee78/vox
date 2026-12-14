//! **The Room menu, once** (ADR-014 M-21; ADR-057 IO-21, H-30): create a room with the anchors
//! given and preview its link, copy its link, rename it, set its retention, admins and anchors,
//! remove or readmit a member, pause or resume one, leave it and end it for everyone.
//!
//! Who may do each is the node's to say: every action is a request to the node it acts as, and
//! the node answers it, or refuses it in its own words, as it answers the daemon's socket. The
//! daemon client ([`crate::VoxClient`]) asks over that socket and the embedded node
//! ([`crate::VoxNode`]) asks itself in this process ([`vox_core::node::ipc::in_process`]); both read
//! the answers here, into the same records.

use std::sync::Arc;

use vox_core::hash::Digest32;
use vox_core::nat::bootstrap::BootstrapSet;
use vox_core::node::ipc::{Frame, IpcClient, NodeSocket, Request};
use vox_core::node::link::b32_encode;
use vox_core::node::room_pause::{self, Failure, Selection};

use super::{
    ask, done, room_ids, unexpected, FfiOwnRetention, Passphrase, RoomAdmins,
    RoomAnchorConfiguration, RoomAnchorEndpoint, RoomLink, RoomLinkPreview, RoomPauseContinuation,
    RoomPauseDelivery, RoomPausePage, RoomPauseSelection, RoomPauseState,
};
use crate::{failed, input_fingerprint, VoxError};

/// Exactly the routes a room created now with `anchors` would put in its link, for the node
/// `expected`: its own direct route apart from the room's anchors. Nothing is created or dialled.
pub(crate) async fn link_preview(
    c: &mut IpcClient,
    anchors: BootstrapSet,
    expected: Digest32,
) -> Result<RoomLinkPreview, VoxError> {
    match ask(c, &Request::LinkPreview { anchors }).await? {
        Frame::LinkPreview {
            node,
            routes,
            omitted,
        } if node == expected => {
            let mut anchors = Vec::new();
            let mut direct = None;
            for route in routes {
                let endpoint = RoomAnchorEndpoint {
                    fingerprint: b32_encode(&route.id),
                    addresses: route
                        .endpoints
                        .addrs()
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                };
                if route.id == node {
                    direct = Some(endpoint);
                } else {
                    anchors.push(endpoint);
                }
            }
            Ok(RoomLinkPreview {
                node: b32_encode(&node),
                anchors,
                direct,
                omitted: omitted as u32,
            })
        }
        Frame::LinkPreview { .. } => Err(failed(
            "the selected node changed; review the room before creating it",
        )),
        other => Err(unexpected(&other)),
    }
}

/// Create a room named `name` whose anchors are `anchors` (none is a whole choice); its id.
pub(crate) async fn create(
    c: &mut IpcClient,
    name: String,
    passphrase: &Passphrase,
    anchors: BootstrapSet,
) -> Result<String, VoxError> {
    let before = room_ids(c).await?;
    done(
        c,
        &Request::Create {
            name: name.clone(),
            passphrase: passphrase.copy(),
            anchors,
        },
    )
    .await?;
    room_ids(c)
        .await?
        .into_iter()
        .find(|(id, held, ..)| held == &name && !before.iter().any(|(old, ..)| old == id))
        .map(|(id, ..)| b32_encode(&id))
        .ok_or_else(|| failed("the room was created, but it is not listed on the creating node"))
}

/// The room's link and what it carries.
pub(crate) async fn link(c: &mut IpcClient, channel_id: Digest32) -> Result<RoomLink, VoxError> {
    match ask(c, &Request::Invite { channel_id }).await? {
        Frame::Link { url, note } => Ok(RoomLink { url, note }),
        other => Err(unexpected(&other)),
    }
}

/// Rename the room for every member; the exact entry appended for it.
pub(crate) async fn rename(
    c: &mut IpcClient,
    channel_id: Digest32,
    name: String,
) -> Result<String, VoxError> {
    match ask(c, &Request::RenameRoom { channel_id, name }).await? {
        Frame::Appended { entry } => Ok(b32_encode(&entry)),
        other => Err(unexpected(&other)),
    }
}

/// Leave the room, as an ordinary leave does (ADR-023 RL-8.1, RL-8.1a).
pub(crate) async fn leave(c: &mut IpcClient, channel_id: Digest32) -> Result<(), VoxError> {
    done(c, &Request::Leave { channel_id }).await
}

/// End the room for everyone.
pub(crate) async fn end(c: &mut IpcClient, channel_id: Digest32) -> Result<(), VoxError> {
    done(c, &Request::End { channel_id }).await
}

/// Remove `member` from the room (ADR-007 G-28).
pub(crate) async fn remove_member(
    c: &mut IpcClient,
    channel_id: Digest32,
    member: Digest32,
) -> Result<(), VoxError> {
    match ask(c, &Request::RemoveRoomMember { channel_id, member }).await? {
        Frame::Appended { .. } => Ok(()),
        other => Err(unexpected(&other)),
    }
}

/// Readmit the removed `member` (ADR-007 G-30).
pub(crate) async fn readmit_member(
    c: &mut IpcClient,
    channel_id: Digest32,
    member: Digest32,
) -> Result<(), VoxError> {
    match ask(c, &Request::ReadmitRoomMember { channel_id, member }).await? {
        Frame::Appended { .. } => Ok(()),
        other => Err(unexpected(&other)),
    }
}

/// Keep the room's message bodies for `ttl` seconds (0: forever): `None` when the room's rule was
/// set, else what this member's node set for itself alone.
pub(crate) async fn set_retention(
    c: &mut IpcClient,
    channel_id: Digest32,
    ttl: u64,
) -> Result<Option<FfiOwnRetention>, VoxError> {
    retention_set(ask(c, &Request::SetRetention { channel_id, ttl }).await?)
}

/// Keep the room's Session steps for `seconds` (0: forever), or this member's shorter lifetime:
/// as [`set_retention`].
pub(crate) async fn set_step_retention(
    c: &mut IpcClient,
    channel_id: Digest32,
    seconds: u64,
) -> Result<Option<FfiOwnRetention>, VoxError> {
    retention_set(
        ask(
            c,
            &Request::SetStepRetention {
                channel_id,
                seconds,
            },
        )
        .await?,
    )
}

/// Which rule a retention change set: the room's, or this node's own (`Frame::OwnRetention`).
fn retention_set(frame: Frame) -> Result<Option<FfiOwnRetention>, VoxError> {
    match frame {
        Frame::Ok => Ok(None),
        Frame::OwnRetention { own, room } => Ok(Some(FfiOwnRetention { own, room })),
        other => Err(unexpected(&other)),
    }
}

/// Make `member` an admin of the room, or take that back.
pub(crate) async fn set_admin(
    c: &mut IpcClient,
    channel_id: Digest32,
    member: Digest32,
    admin: bool,
) -> Result<(), VoxError> {
    done(
        c,
        &Request::SetAdmin {
            channel_id,
            member,
            admin,
        },
    )
    .await
}

/// One page of the room's admins, its creator first.
pub(crate) async fn admins_page(
    c: &mut IpcClient,
    channel_id: Digest32,
    after: Option<Digest32>,
    revision: Option<u64>,
) -> Result<RoomAdmins, VoxError> {
    use vox_core::node::api::{GovernancePage, GovernanceQuery};
    match ask(
        c,
        &Request::GovernancePage {
            channel_id,
            query: GovernanceQuery::Admins { after, revision },
        },
    )
    .await?
    {
        Frame::GovernancePage {
            page:
                GovernancePage::Admins {
                    creator,
                    members,
                    next,
                    revision,
                },
        } => Ok(RoomAdmins {
            creator: b32_encode(&creator),
            members: members.iter().map(b32_encode).collect(),
            next: next.as_ref().map(b32_encode),
            revision,
        }),
        other => Err(unexpected(&other)),
    }
}

/// The room's own signed anchors, as the node `me` holds them.
pub(crate) async fn anchor_configuration(
    c: &mut IpcClient,
    channel_id: Digest32,
    me: Digest32,
) -> Result<RoomAnchorConfiguration, VoxError> {
    match ask(c, &Request::RoomAnchors { channel_id }).await? {
        Frame::RoomAnchors { anchors } => Ok(RoomAnchorConfiguration {
            room: b32_encode(&channel_id),
            node: b32_encode(&me),
            anchors: super::anchor_endpoints(&anchors),
        }),
        other => Err(unexpected(&other)),
    }
}

/// Add one pinned `fingerprint@address` to the room's anchors. DNS parsing is off the async
/// workers; the room's anchor transport authenticates the pinned identity when it dials.
pub(crate) async fn add_anchor_pinned(
    c: &mut IpcClient,
    channel_id: Digest32,
    spec: String,
) -> Result<(), VoxError> {
    let add = tokio::task::spawn_blocking(move || {
        let mut add = BootstrapSet::new();
        vox_core::node::link::merge_anchor_spec(&mut add, &spec)
            .map_err(|error| failed(error.to_string()))?;
        Ok::<_, VoxError>(add)
    })
    .await
    .map_err(|error| {
        failed(format!(
            "the pinned room anchor could not be parsed: {error}"
        ))
    })??;
    done(
        c,
        &Request::ChangeRoomAnchors {
            channel_id,
            add,
            remove: None,
        },
    )
    .await
}

/// Remove the anchor `remove` from the room's anchors.
pub(crate) async fn remove_anchor(
    c: &mut IpcClient,
    channel_id: Digest32,
    remove: Digest32,
) -> Result<(), VoxError> {
    done(
        c,
        &Request::ChangeRoomAnchors {
            channel_id,
            add: BootstrapSet::new(),
            remove: Some(remove),
        },
    )
    .await
}

/// A pause selection captured on `attachment`, which a later change must still be on.
pub(crate) fn pause_selection(selected: Selection, attachment: Arc<()>) -> Arc<RoomPauseSelection> {
    Arc::new(RoomPauseSelection {
        selected,
        attachment,
    })
}

/// `member`, when it is in the captured roster.
pub(crate) fn pause_target(
    capture: &RoomPauseSelection,
    member: &str,
) -> Result<Digest32, VoxError> {
    let peer = input_fingerprint(member)?;
    if !capture.selected.members.contains(&peer) {
        return Err(failed("The node was not in the captured room roster."));
    }
    Ok(peer)
}

/// The receiver's saved pause state, read through `at`. A failure is not Resume.
pub(crate) async fn pause_status(
    at: &NodeSocket,
    capture: &RoomPauseSelection,
    peer: Digest32,
) -> Result<RoomPauseState, VoxError> {
    room_pause::status(at, capture.selected.room, peer)
        .await
        .map(Into::into)
        .map_err(|e| failed(e.to_string()))
}

/// What a change of `peer` continues from: `next`, when it belongs to this capture and target.
pub(crate) fn pause_continuation(
    capture: &Arc<RoomPauseSelection>,
    peer: Digest32,
    paused: bool,
    next: Option<Arc<RoomPauseContinuation>>,
) -> Result<Option<(String, vox_agentcomms::drive::PauseSelection)>, VoxError> {
    match next {
        Some(next) if Arc::ptr_eq(capture, &next.capture) && peer == next.peer && paused => {
            Ok(Some((next.after.clone(), next.expected)))
        }
        Some(_) => Err(failed(
            "This interruption continuation belongs to another pause selection.",
        )),
        None => Ok(None),
    }
}

/// Change `peer` through `at` and summarize one interruption page; a target that was not
/// confirmed changed says whether it was refused, not sent, or is unknown.
pub(crate) async fn pause_change(
    at: &NodeSocket,
    capture: Arc<RoomPauseSelection>,
    peer: Digest32,
    paused: bool,
    continuation: Option<(String, vox_agentcomms::drive::PauseSelection)>,
) -> RoomPausePage {
    match room_pause::change(at, &capture.selected, peer, paused, continuation).await {
        Ok(report) => {
            let interrupted = report.interrupts.iter().filter(|i| i.delivered).count() as u32;
            let unconfirmed = report.interrupts.len() as u32 - interrupted;
            let said = report
                .interrupts
                .iter()
                .find(|i| !i.delivered)
                .map(|i| format!("Session {}: {}", i.session, i.said))
                .unwrap_or_default();
            RoomPausePage {
                delivery: RoomPauseDelivery::Confirmed,
                state: Some(report.selection.state.into()),
                interrupted,
                unconfirmed,
                interruption_error: report.interrupt_error,
                said,
                next: report.next.map(|after| {
                    Arc::new(RoomPauseContinuation {
                        capture,
                        peer,
                        after,
                        expected: report.selection,
                    })
                }),
            }
        }
        Err(error) => {
            let delivery = match error {
                Failure::Refused(_) => RoomPauseDelivery::Refused,
                Failure::NotSent(_) => RoomPauseDelivery::NotSent,
                Failure::Unknown(_) => RoomPauseDelivery::Unknown,
            };
            RoomPausePage {
                delivery,
                state: None,
                interrupted: 0,
                unconfirmed: 0,
                interruption_error: None,
                said: error.to_string(),
                next: None,
            }
        }
    }
}
