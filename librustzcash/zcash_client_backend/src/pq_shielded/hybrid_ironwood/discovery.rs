//! Find hybrid payments by their tags, without the payloads of everyone else's.
//!
//! A server indexes the tags of all outputs and answers for one lookup at a time without learning
//! which. [`TagDiscovery`] says which lookups to ask for and reads the outputs that come back. How
//! they are fetched, and how a wallet stores what they show, is up to the caller.
use std::collections::{BTreeMap, BTreeSet};

use orchard::{bundle::opaque_payloads::OpaquePayload, note::ExtractedNoteCommitment, note::Rho};
use zcash_keys::hybrid::delivery::CompactCandidate;
use zcash_note_encryption::EphemeralKeyBytes;

use super::{delivery::NoteKey, tags::Lookup, *};

/// An output with its place in the chain, as a tag server returns it. It is untrusted until its
/// block confirms it.
#[derive(Clone, PartialEq, Eq)]
pub struct TaggedOutput {
    /// The height of its block.
    pub height: BlockHeight,
    /// The position of its transaction in the block, where the coinbase is 0.
    pub tx_index: u64,
    /// Its position among the Ironwood outputs of the transaction.
    pub output_index: usize,
    /// The nullifier that it is paired with.
    pub nullifier: [u8; 32],
    /// Its note commitment.
    pub cmx: [u8; 32],
    /// Its ephemeral key.
    pub ephemeral_key: [u8; 32],
    /// The start of its ciphertext.
    pub prefix: [u8; COMPACT_NOTE_SIZE],
    /// Its payload, which ends in the tag.
    pub payload: OpaquePayload,
}

impl fmt::Debug for TaggedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Which outputs a wallet asked for is private.
        f.debug_struct("TaggedOutput").finish_non_exhaustive()
    }
}

impl TaggedOutput {
    /// The outputs of a transaction whose payloads are known.
    pub(super) fn known(height: BlockHeight, tx: &CompactTx) -> impl Iterator<Item = Self> + '_ {
        let outputs = tx
            .validated_ironwood(crate::proto::ironwood::IronwoodProjection::Supplemental)
            .into_iter()
            .flat_map(|view| view.outputs());
        outputs
            .enumerate()
            .filter_map(move |(output_index, action)| {
                Some(Self {
                    height,
                    tx_index: tx.index,
                    output_index,
                    nullifier: action.nullifier.try_into().ok()?,
                    cmx: action.cmx.try_into().ok()?,
                    ephemeral_key: action.ephemeral_key.try_into().ok()?,
                    prefix: action.ciphertext.try_into().ok()?,
                    payload: OpaquePayload::from_bytes(action.opaque_payload.to_vec()).ok()?,
                })
            })
    }

    pub(super) fn tag(&self) -> Tag {
        tag(&self.payload)
    }

    /// Opens the note with the keys of the address `to`, and checks it against the commitment.
    pub(super) fn open(
        &self,
        ivk: &PreparedIncomingViewingKey,
        kem: &MlKem1024KeyPair,
        to: &orchard::Address,
    ) -> Option<(orchard::Note, NoteKey)> {
        CompactCandidate::new(
            Option::from(ExtractedNoteCommitment::from_bytes(&self.cmx))?,
            &EphemeralKeyBytes(self.ephemeral_key),
            Option::from(Rho::from_bytes(&self.nullifier))?,
            &self.payload,
        )
        .trial_decrypt_with_key(&self.prefix, ivk, kem, to)
    }

    pub(super) fn is_action(&self, action: crate::proto::ironwood::IronwoodOutput<'_>) -> bool {
        action.nullifier == self.nullifier
            && action.cmx == self.cmx
            && action.ephemeral_key == self.ephemeral_key
            && action.ciphertext == self.prefix
    }
}

/// The tags that a wallet expects, over all its accounts. Read outputs in chain order: reading one
/// can add lookups for the outputs after it.
///
/// Only payments to an address that [requests tags](Address::with_pir_discovery) can be found this
/// way. Others change nothing here.
pub struct TagDiscovery<A> {
    accounts: Vec<(A, AccountTracker, AskedAddresses)>,
}

/// For how many external addresses of an account it asked.
pub(super) struct AskedAddresses {
    pub(super) key: orchard::keys::FullViewingKey,
    /// The account's birthday. A scan does not look for its payments in earlier blocks.
    pub(super) birthday: BlockHeight,
    /// The number from each of these blocks on.
    counts: BTreeMap<BlockHeight, u32>,
}

impl AskedAddresses {
    /// Whether that is enough in the block `at` for a wallet that issued so many.
    pub(super) fn covers(&self, issued: u32, at: BlockHeight) -> bool {
        let mut asked = self.counts.range(..=at);
        asked.any(|(_, count)| *count >= window(issued))
    }
}

/// How many external addresses to watch when so many were issued or paid.
fn window(issued: u32) -> u32 {
    issued.saturating_add(tracker::ADDRESS_WINDOW as u32)
}

impl<A> TagDiscovery<A> {
    /// Starts from the keys of the accounts, each with the number of external addresses that it
    /// issued or saw a payment to, as [`WalletRead::hybrid_address_counts`] has it. It also expects
    /// payments to the ten addresses after those. Only payments with a tag add to them, so start
    /// again if the wallet learns of a later address in another way.
    ///
    /// [`WalletRead::hybrid_address_counts`]: crate::data_api::WalletRead::hybrid_address_counts
    pub fn new(
        network: Network,
        accounts: impl IntoIterator<Item = (A, orchard::keys::FullViewingKey, u32)>,
    ) -> Self {
        let accounts = accounts.into_iter().map(|(account, fvk, issued)| {
            let mut tracker = AccountTracker::new(network, ViewingKey::new(fvk.clone()));
            tracker.watch_addresses(window(issued));
            let asked = AskedAddresses {
                key: fvk,
                birthday: 0.into(),
                counts: BTreeMap::from([(0.into(), tracker.watched_addresses())]),
            };
            (account, tracker, asked)
        });
        Self {
            accounts: accounts.collect(),
        }
    }

    /// From now on, takes no output from before an account's birthday for a payment to it. The
    /// wallet could never store it, and would search the same blocks forever.
    pub(super) fn ignore_before_birthdays<E>(
        &mut self,
        birthday: impl Fn(&A) -> Result<BlockHeight, E>,
    ) -> Result<(), E> {
        for (account, _, asked) in &mut self.accounts {
            asked.birthday = birthday(account)?;
        }
        Ok(())
    }

    /// First payments to newly watched addresses can also be in earlier blocks.
    /// Compare this set before and after a search to find the lookups to backfill.
    pub fn address_lookups(&self) -> BTreeSet<Lookup> {
        self.accounts
            .iter()
            .flat_map(|(_, t, _)| t.address_lookups())
            .collect()
    }

    /// The lookups to ask for. They come sorted, which says nothing about their meaning.
    pub fn lookups(&self) -> BTreeSet<Lookup> {
        let trackers = self.accounts.iter();
        trackers.flat_map(|(_, t, _)| t.lookups()).collect()
    }

    /// Reads an output, and returns whether it is a payment to the wallet. Then ask for the
    /// lookups that this added. Anyone can copy the tag of a first payment, so an output that is
    /// not the wallet's is no error.
    pub fn read(&mut self, output: &TaggedOutput) -> bool {
        let mut ours = false;
        for (_, tracker, asked) in &mut self.accounts {
            // Two accounts never expect the same tag for one output, but nothing depends on that.
            if output.height >= asked.birthday && tracker.read_compact(output) {
                ours = true;
                asked
                    .counts
                    .insert(output.height + 1, tracker.watched_addresses());
            }
        }
        ours
    }

    /// Reads the payments with a tag of a transaction that the wallet knows, to go on from there.
    pub fn read_known(&mut self, height: BlockHeight, tx: &CompactTx) {
        for output in TaggedOutput::known(height, tx) {
            self.read(&output);
        }
    }

    pub(super) fn into_asked(self) -> Vec<AskedAddresses> {
        self.accounts
            .into_iter()
            .map(|(_, _, asked)| asked)
            .collect()
    }
}
