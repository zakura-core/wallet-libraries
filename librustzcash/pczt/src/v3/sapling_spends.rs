//! ZIP 374 keeps a Sapling note's fixed position separate from its replaceable path.

use super::{AnchorRequirement, Error, Pczt, V7_TX_VERSION, sapling_wire};

impl Pczt {
    fn sapling_spend(&self, index: usize) -> Result<&sapling_wire::Spend, Error> {
        self.sapling
            .as_ref()
            .and_then(|bundle| bundle.spends.get(index))
            .ok_or(Error::InvalidIndex)
    }

    /// Removes the witness for signing while retaining the note position.
    /// A prover can restore the path with [`Self::set_sapling_spend_witness`].
    pub fn defer_sapling_witness(&mut self, index: usize) -> Result<(), Error> {
        let spend = self
            .sapling
            .as_mut()
            .and_then(|bundle| bundle.spends.get_mut(index))
            .ok_or(Error::InvalidIndex)?;
        spend.position = Some(spend.note_position().ok_or(Error::InvalidSapling)?);
        spend.witness = None;
        Ok(())
    }

    /// Checks the disclosed note and its nullifier against the owner's full viewing key.
    /// This can be done before the Merkle path is available. It does not prove membership.
    pub fn verify_sapling_nullifier(
        &self,
        index: usize,
        fvk: &sapling::keys::FullViewingKey,
    ) -> Result<(), Error> {
        let position = self
            .sapling_spend(index)?
            .note_position()
            .ok_or(Error::InvalidSapling)?;
        let bundle = self
            .sapling_parsed(AnchorRequirement::for_pre_authorization(V7_TX_VERSION))?
            .ok_or(Error::InvalidSapling)?;
        let spend = &bundle.spends()[index];
        let note = disclosed_note(spend)?;
        let recipient = note.recipient();
        if let Some(key) = spend.proof_generation_key() {
            let vk = key.to_viewing_key();
            if vk.ak != fvk.vk.ak || vk.nk != fvk.vk.nk {
                return Err(Error::InvalidSapling);
            }
        }
        if fvk.vk.to_payment_address(*recipient.diversifier()) != Some(recipient)
            || note.nf(&fvk.vk.nk, u64::from(position)) != *spend.nullifier()
        {
            return Err(Error::InvalidSapling);
        }
        Ok(())
    }

    pub(super) fn check_sapling_paths(&self, anchor: [u8; 32]) -> Result<(), Error> {
        if let Some(bundle) =
            self.sapling_parsed(AnchorRequirement::for_pre_authorization(V7_TX_VERSION))?
        {
            for spend in bundle.spends() {
                if let Some(path) = spend.witness() {
                    check_path(spend, path, anchor)?;
                }
            }
        }
        Ok(())
    }

    /// Supplies a path for the same note position. If the anchor is already set,
    /// check membership before changing the PCZT. Dummy spends do not require membership.
    pub fn set_sapling_spend_witness(
        &mut self,
        index: usize,
        path: &sapling::MerklePath,
    ) -> Result<(), Error> {
        let spend = self.sapling_spend(index)?;
        let position =
            u32::try_from(u64::from(path.position())).map_err(|_| Error::InvalidSapling)?;
        if spend.note_position() != Some(position) || spend.zkproof.is_some() {
            return Err(Error::InvalidSapling);
        }
        if let Some(anchor) = self.sapling.as_ref().and_then(|b| b.anchor) {
            let bundle = self
                .sapling_parsed(AnchorRequirement::Required)?
                .ok_or(Error::InvalidSapling)?;
            check_path(&bundle.spends()[index], path, anchor)?;
        }
        let bundle = self.sapling.as_mut().ok_or(Error::InvalidSapling)?;
        bundle.spends[index].witness = Some((
            position,
            core::array::from_fn(|i| path.path_elems()[i].to_bytes()),
        ));
        Ok(())
    }
}

fn check_path(
    spend: &sapling::pczt::Spend,
    path: &sapling::MerklePath,
    anchor: [u8; 32],
) -> Result<(), Error> {
    if spend.value().is_some_and(|value| value.inner() == 0) {
        return Ok(());
    }
    let note = disclosed_note(spend)?;
    let root: sapling::Anchor = path.root(sapling::Node::from_cmu(&note.cmu())).into();
    if root.to_bytes() != anchor {
        return Err(Error::InvalidSapling);
    }
    Ok(())
}

fn disclosed_note(spend: &sapling::pczt::Spend) -> Result<sapling::Note, Error> {
    Ok(sapling::Note::from_parts(
        spend.recipient().ok_or(Error::InvalidSapling)?,
        spend.value().ok_or(Error::InvalidSapling)?,
        spend.rseed().ok_or(Error::InvalidSapling)?,
    ))
}
