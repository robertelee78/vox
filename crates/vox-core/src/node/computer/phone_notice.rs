//! What a computer tells a phone about itself (ADR-057 IO-17): one record, signed by the
//! computer's management key and posted into a room the phone shares with one of that computer's
//! nodes, by that node, so the phone reads it as it reads any message and needs no daemon trust.
//!
//! It names the computer, the phone, the nodes of that computer (and of the computers paired with
//! it), and whether the computer has removed the phone. A phone believes it only when the
//! computer's signature holds and the node that posted it is one the record names: that node's
//! own key signed the room entry, so a node of another computer cannot speak for this one.
//!
//! Remove Phone (H-16) sends it with `removed`, before the computer's nodes take their grants
//! back, so the phone can still read the node that posts it. The phone keeps its own keyring as
//! it is and offers to remove the named nodes. Story H-15 is to send the same record when a
//! computer approves the phone and whenever its node list changes, and the phone to keep the
//! newest per computer; this record carries no ordering of its own yet.
use super::*;
use base64::Engine as _;

/// The envelope type a notice travels in.
pub const PHONE_NOTICE: &str = "phone-notice";
const DOMAIN: &[u8] = b"vox/computer-phone/v1\0";
const MAX_NODES: usize = 1024;

/// One authenticated notice from a computer to a phone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneNotice {
    /// The computer's management fingerprint.
    pub computer: Digest32,
    /// The computer's presented name.
    pub computer_name: String,
    /// The phone it is about.
    pub phone: Digest32,
    /// The computer has removed the phone.
    pub removed: bool,
    /// The nodes of that computer and of the computers paired with it: fingerprint and name.
    pub nodes: Vec<(Digest32, String)>,
}

impl PhoneNotice {
    /// Read a notice from a room entry's text and its author, as the room's log says them.
    /// `None` unless it is a notice whose computer signature holds and whose author it names.
    #[must_use]
    pub fn read(text: &str, author: &Digest32) -> Option<Self> {
        let envelope = vox_agentcomms::envelope::Envelope::parse(text).ok()?;
        if envelope.kind != PHONE_NOTICE {
            return None;
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(envelope.data["notice"].as_str()?)
            .ok()?;
        let signed = Signed::decode(&bytes).ok()?;
        let mut d = Decoder::new(&signed.body);
        arity(&mut d, 5).ok()?;
        let description = Description::decode(d.bytes().ok()?).ok()?;
        let computer = description.fingerprint().ok()?;
        signed.verify(DOMAIN, &computer).ok()?;
        if description.public != signed.public {
            return None;
        }
        let phone = digest(&mut d).ok()?;
        let removed = match d.uint().ok()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let n = d.array().ok()?;
        if n > MAX_NODES {
            return None;
        }
        let mut nodes = Vec::with_capacity(n);
        for _ in 0..n {
            arity(&mut d, 2).ok()?;
            nodes.push((digest(&mut d).ok()?, d.text().ok()?.to_owned()));
        }
        d.finish().ok()?;
        nodes
            .iter()
            .any(|(node, _)| node == author)
            .then_some(Self {
                computer,
                computer_name: description.name,
                phone,
                removed,
                nodes,
            })
    }

    /// What a reader is shown: to the phone it is about, the offer to remove those nodes from
    /// its own keyring, which is left as it is.
    #[must_use]
    pub fn line(&self, me: Option<&Digest32>) -> String {
        let computer = format!(
            "computer {} ({})",
            self.computer_name,
            crate::node::link::b32_encode(&self.computer)
        );
        if !self.removed {
            return format!("{computer} approved phone {}", b32(&self.phone));
        }
        if me != Some(&self.phone) {
            return format!("{computer} removed phone {}", b32(&self.phone));
        }
        let nodes: Vec<String> = self
            .nodes
            .iter()
            .map(|(node, name)| format!("{name} {}", b32(node)))
            .collect();
        format!(
            "{computer} removed this phone: those computers' nodes no longer give it read or drive. \
             Your keyring is left as it is. To remove their nodes from it: vox trust remove FINGERPRINT, \
             for each of {}",
            nodes.join(", ")
        )
    }
}

fn b32(id: &Digest32) -> String {
    crate::node::link::b32_encode(id)
}

impl Computer {
    /// The envelope text of this computer's notice to `phone`, signed by its management key.
    ///
    /// # Errors
    /// The management key could not sign.
    pub fn phone_notice(
        &self,
        phone: Digest32,
        removed: bool,
        nodes: &[(Digest32, String)],
    ) -> Result<String> {
        let description = self.description();
        let mut body = Encoder::new();
        body.array(5)
            .bytes(&description.encode())
            .bytes(&phone)
            .uint(u64::from(removed))
            .array(nodes.len());
        for (node, name) in nodes {
            body.array(2).bytes(node).text(name);
        }
        let signed = Signed::create(DOMAIN, body.finish(), self.signer.as_ref())?;
        let notice = PhoneNotice {
            computer: description.fingerprint()?,
            computer_name: description.name,
            phone,
            removed,
            nodes: nodes.to_vec(),
        };
        let mut envelope =
            vox_agentcomms::envelope::Envelope::new(PHONE_NOTICE, &notice.line(None))
                .addressed_to(&[b32(&phone).as_str()]);
        envelope.data = serde_json::json!({
            "notice": base64::engine::general_purpose::STANDARD.encode(signed.encode()),
        });
        Ok(envelope.to_text())
    }
}
