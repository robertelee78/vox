//! The embedded node drives a Session it may drive (ADR-057 H-18, IO-19): approve or reject a
//! waiting tool call, answer a question, type a prompt, interrupt a turn. The phone's controls are
//! this subset of ADR-029 DR-1: stop and a Session's file and image exchange stay on the desktop,
//! and a prompt that begins with "/" is typed as it is, never refused for that.
//!
//! The Session is found and the input sent by the code [`crate::VoxClient::drive`] uses, through
//! this node's own control requests answered in this process
//! ([`vox_core::node::ipc::in_process_socket`]); the session's node answers as it answers any
//! member's drive, and that answer, or why none is known, is said every time (DR-6).

use std::collections::HashMap;

use vox_agentcomms::drive::Action;

use crate::client::{drive_send, drive_target, DriveAnswer};
use crate::{digest, failed, input_fingerprint, VoxError, VoxNode};

/// What the embedded node sends a Session it drives.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum NodeDriveAction {
    /// Typed as the operator's input, and submitted, as it is: one that begins with "/" too.
    Text {
        /// What is typed.
        text: String,
    },
    /// Esc: interrupt the turn it is running.
    Interrupt,
    /// Approve the tool call waiting under `reference` (the request entry's `ref`).
    Approve {
        /// The request's `ref`.
        reference: String,
        /// Owner-minted occurrence copied from the displayed request.
        occurrence: String,
    },
    /// Reject it, with the reason the model is given.
    Reject {
        /// The request's `ref`.
        reference: String,
        /// Owner-minted occurrence copied from the displayed request.
        occurrence: String,
        /// Why.
        why: Option<String>,
    },
    /// Answer the question waiting under `reference`: question (its id or its text) → answer.
    Answer {
        /// The request's `ref`.
        reference: String,
        /// Owner-minted occurrence copied from the displayed request.
        occurrence: String,
        /// Each question's answer; several choices joined with ", ".
        answers: HashMap<String, String>,
    },
}

#[uniffi::export]
impl VoxNode {
    /// Drive the open Session `session_id` of the node `node` (its fingerprint) in `room`: the
    /// input reaches that session alone, or the session's node says why not. A refusal is an
    /// answer (`ok` false, the reason in `said`), as [`crate::VoxClient::drive`] gives it.
    ///
    /// # Errors
    /// A malformed id, no open Session with that id this node may drive, or the node's refusal
    /// to list them.
    pub async fn drive(
        &self,
        room: String,
        node: String,
        session_id: String,
        action: NodeDriveAction,
    ) -> Result<DriveAnswer, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = input_fingerprint(&node)?;
        let operation = vox_core::node::drive_input::operation_id().map_err(failed)?;
        let action = match action {
            NodeDriveAction::Text { text } => Action::Text { text },
            NodeDriveAction::Interrupt => Action::Interrupt,
            NodeDriveAction::Approve {
                reference,
                occurrence,
            } => Action::Approve {
                r#ref: reference,
                occurrence,
            },
            NodeDriveAction::Reject {
                reference,
                occurrence,
                why,
            } => Action::Reject {
                r#ref: reference,
                occurrence,
                why,
            },
            NodeDriveAction::Answer {
                reference,
                occurrence,
                answers,
            } => Action::Answer {
                r#ref: reference,
                occurrence,
                answers: answers.into_iter().collect(),
            },
        };
        let handle = self.node()?;
        self.on_node(async move {
            let at = vox_core::node::ipc::in_process_socket(&handle)
                .map_err(|e| failed(e.to_string()))?;
            let mut asking =
                vox_core::node::ipc::in_process(&handle).map_err(|e| failed(e.to_string()))?;
            let target = drive_target(&mut asking, channel_id, node, &session_id).await?;
            Ok(drive_send(&at, channel_id, &target, session_id, action, operation).await)
        })
        .await
    }
}
