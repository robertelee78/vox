//! The daemon decodes computer requests from its control socket and answers them; the computer
//! and its follower are hosted in vox-core (`ComputerHost`), which every host shares.
use super::*;

/// **Test-only** (`test-knobs`): `<arm>\t<accepted>\t<returned>`. The daemon consumes `arm` and
/// creates `accepted` immediately before one shipped `computer status` enters the synchronous
/// status read, then creates `returned` immediately after it leaves. A shipped-binary journey can
/// prove that an accepted status was overtaken by a later independent command instead of waiting
/// for an arbitrary deadman. Shipped builds neither name nor read this variable.
#[cfg(feature = "test-knobs")]
const TEST_MARK_COMPUTER_STATUS_ENV: &str = "VOX_TEST_MARK_COMPUTER_STATUS_FILE";

#[cfg(feature = "test-knobs")]
fn mark_computer_status_accepted_for_proof() -> Option<std::path::PathBuf> {
    let spec = std::env::var(TEST_MARK_COMPUTER_STATUS_ENV).ok()?;
    let mut fields = spec.splitn(3, '\t');
    let (arm, accepted, returned) = (fields.next()?, fields.next()?, fields.next()?);
    std::fs::remove_file(arm).ok()?;
    std::fs::write(accepted, b"accepted\n").ok()?;
    Some(returned.into())
}

#[cfg(feature = "test-knobs")]
fn mark_computer_status_returned_for_proof(returned: Option<std::path::PathBuf>) {
    if let Some(returned) = returned {
        let _ = std::fs::write(returned, b"returned\n");
    }
}

impl Router {
    pub(super) async fn computer_request(&self, request: DaemonRequest) -> DaemonFrame {
        let management = &self.inner.defaults.computer;
        if let DaemonRequest::ComputerNodeStatus { computer, target } = &request {
            return DaemonFrame::ComputerNodeStatus(
                management.node_status(*computer, *target).await,
            );
        }
        let result = match request {
            DaemonRequest::ComputerStatus => {
                let computer = Arc::clone(&management.computer);
                tokio::task::spawn_blocking(move || {
                    if let Err(error) = computer.reconcile_local_folders() {
                        eprintln!("vox daemon: computer roster pending: {error}");
                    }
                });
                #[cfg(feature = "test-knobs")]
                let returned = mark_computer_status_accepted_for_proof();
                let mut status = management.status();
                if let Ok(status) = &mut status {
                    for removal in &mut status.removals {
                        self.inner
                            .defaults
                            .computer_host
                            .name_removal_commands(removal)
                            .await;
                    }
                    self.describe_phones(status).await;
                }
                #[cfg(feature = "test-knobs")]
                mark_computer_status_returned_for_proof(returned);
                status
            }
            DaemonRequest::ComputerBegin => management.begin(),
            DaemonRequest::ComputerPreview { link } => management.preview(&link).await,
            DaemonRequest::ComputerApprove { operation } => management.approve(&operation),
            DaemonRequest::ComputerCancel { operation } => management.cancel(&operation),
            DaemonRequest::ComputerRemove {
                computer,
                frontier,
                keep_rooms,
                rooms,
            } => {
                return status_frame(
                    self.inner
                        .defaults
                        .computer_host
                        .remove(&computer, &frontier, keep_rooms, rooms.as_deref())
                        .await,
                )
            }
            DaemonRequest::ComputerBinding {
                action,
                node,
                destination,
                frontier,
            } => management.binding_update(&action, &node, &destination, &frontier),
            DaemonRequest::ComputerPersonal { node } => {
                return status_frame(
                    self.inner
                        .defaults
                        .computer_host
                        .select_personal(&node)
                        .await,
                )
            }
            _ => return DaemonFrame::ComputerFailed("not a computer management request".into()),
        };
        status_frame(result.map_err(|e| e.to_string()))
    }
}

/// A computer request's answer: its status, or why it failed.
fn status_frame(
    result: std::result::Result<vox_core::node::computer::ComputerStatus, String>,
) -> DaemonFrame {
    match result.and_then(|status| serde_json::to_string(&status).map_err(|e| e.to_string())) {
        Ok(json) => DaemonFrame::ComputerStatus(json),
        Err(e) => DaemonFrame::ComputerFailed(e),
    }
}
