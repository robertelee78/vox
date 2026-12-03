//! Optional, non-reconciling Computer operation on the existing pinned transport.
use super::super::diagnostics::DiagnosticPermission;
use super::*;
use std::{pin::Pin, task::Poll};
use tokio::io::AsyncWrite;

pub(super) const NODE_DIAGNOSTIC_OP: u64 = 5;

impl Management {
    /// Registered once after Router construction. The callback itself retains only a weak host.
    pub fn register_node_diagnostics(&self, provider: NodeDiagnosticProvider) -> bool {
        self.diagnostics.set(provider).is_ok()
    }

    async fn observe_node(&self, target: Digest32, deadline: std::time::Instant) -> NodeDiagnostic {
        let Some(provider) = self.diagnostics.get() else {
            return NodeDiagnostic::Unconfirmed;
        };
        tokio::time::timeout_at(deadline.into(), provider(target, deadline))
            .await
            .unwrap_or(NodeDiagnostic::Unconfirmed)
    }

    /// None means this computer; Some never discovers or guesses a host from an address.
    pub async fn node_status(
        self: &Arc<Self>,
        computer: Option<Digest32>,
        target: Digest32,
    ) -> ComputerNodeStatus {
        let local = self.computer.signer.fingerprint();
        let selected = computer.unwrap_or(local);
        let deadline = std::time::Instant::now() + PATIENCE;
        let result = if selected == local {
            match Arc::clone(&self.slots).try_acquire_owned() {
                Ok(_slot) => self.observe_node(target, deadline).await,
                Err(_) => NodeDiagnostic::Unconfirmed,
            }
        } else {
            tokio::time::timeout_at(deadline.into(), self.query_node(selected, target, deadline))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(NodeDiagnostic::Unconfirmed)
        };
        ComputerNodeStatus {
            computer: selected,
            target,
            result,
        }
    }

    async fn query_node(
        self: &Arc<Self>,
        peer: Digest32,
        target: Digest32,
        deadline: std::time::Instant,
    ) -> Result<NodeDiagnostic> {
        let _slot = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| bad())?;
        let token = self
            .computer
            .diagnostic_permission(peer)
            .ok_or_else(denied)?;
        let endpoints = lock(&self.computer.state)
            .reaches
            .get(&peer)
            .map(|reach| reach.endpoints.clone())
            .unwrap_or_default();
        let conn = self.connect(peer, &endpoints, None, deadline).await?;
        let (mut send, mut recv) = streams::open_typed(&conn, StreamKind::Computer).await?;
        let id = random_array::<32>()?;
        self.computer
            .publish_diagnostic(peer, token, || ())
            .ok_or_else(denied)?;
        write_frame_until(
            &mut send,
            &hello(
                NODE_DIAGNOSTIC_OP,
                &self.computer.description(),
                &id,
                wire_budget(deadline),
            ),
            deadline,
        )
        .await?;
        let (op, _, echoed, _) = read_response_hello_until(&mut recv, &conn, deadline).await?;
        if op != NODE_DIAGNOSTIC_OP || echoed != id {
            return Err(bad());
        }
        let mut e = Encoder::new();
        e.array(3).uint(1).bytes(&id).bytes(&target);
        let request = e.finish();
        write_authorized(&self.computer, peer, token, &mut send, &request, deadline).await?;
        let response = read_frame_before(&mut recv, 256, deadline)
            .await?
            .ok_or_else(bad)?;
        let mut d = Decoder::new(&response);
        arity(&mut d, 4)?;
        if d.uint()? != 1 || digest(&mut d)? != id || digest(&mut d)? != target {
            return Err(bad());
        }
        let result = NodeDiagnostic::decode(&mut d)?;
        d.finish()?;
        self.computer
            .publish_diagnostic(peer, token, || result)
            .ok_or_else(denied)
    }

    pub(super) async fn answer_node_diagnostic(
        &self,
        peer: Digest32,
        request_id: Digest32,
        send: &mut SendStream,
        recv: &mut RecvStream,
        deadline: std::time::Instant,
    ) -> Result<()> {
        let token = self
            .computer
            .diagnostic_permission(peer)
            .ok_or_else(denied)?;
        let request = read_frame_before(recv, 128, deadline)
            .await?
            .ok_or_else(bad)?;
        let mut d = Decoder::new(&request);
        arity(&mut d, 3)?;
        if d.uint()? != 1 || digest(&mut d)? != request_id {
            return Err(bad());
        }
        let target = digest(&mut d)?;
        d.finish()?;
        // Invoke (not merely await) the provider inside the current publication fence.
        let provider = self.diagnostics.get();
        let observation = self
            .computer
            .publish_diagnostic(peer, token, || {
                provider.map(|provider| provider(target, deadline))
            })
            .ok_or_else(denied)?;
        let result = match observation {
            Some(observation) => tokio::time::timeout_at(deadline.into(), observation)
                .await
                .unwrap_or(NodeDiagnostic::Unconfirmed),
            None => NodeDiagnostic::Unconfirmed,
        };
        let mut e = Encoder::new();
        e.array(4).uint(1).bytes(&request_id).bytes(&target);
        result.encode(&mut e);
        write_authorized(&self.computer, peer, token, send, &e.finish(), deadline).await
    }
}

fn denied() -> Error {
    Error::Profile("computer node diagnostic operation unavailable")
}

// Each poll publishes at most what QUIC accepts synchronously under this lease. Pending drops
// it before returning to the executor; a wake must reacquire and validate the exact grants.
async fn write_authorized(
    computer: &Computer,
    peer: Digest32,
    token: DiagnosticPermission,
    send: &mut SendStream,
    body: &[u8],
    deadline: std::time::Instant,
) -> Result<()> {
    if body.len() > 256 {
        return Err(bad());
    }
    let prefix = (body.len() as u32).to_be_bytes();
    let mut part = 0;
    let mut offset = 0;
    tokio::time::timeout_at(
        deadline.into(),
        std::future::poll_fn(|cx| {
            while part < 2 {
                let bytes = if part == 0 { &prefix[..] } else { body };
                let polled = computer.publish_diagnostic(peer, token, || {
                    Pin::new(&mut *send).poll_write(cx, &bytes[offset..])
                });
                match polled {
                    None => return Poll::Ready(Err(denied())),
                    Some(Poll::Pending) => return Poll::Pending,
                    Some(Poll::Ready(Err(_))) | Some(Poll::Ready(Ok(0))) => {
                        return Poll::Ready(Err(bad()))
                    }
                    Some(Poll::Ready(Ok(written))) => {
                        offset += written;
                        if offset == bytes.len() {
                            part += 1;
                            offset = 0;
                        }
                    }
                }
            }
            Poll::Ready(Ok(()))
        }),
    )
    .await
    .map_err(|_| denied())?
}
