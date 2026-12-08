use super::*;
use std::ops::Range;
use zakura_pq_keys::{
    PROVISIONAL_CONTEXT_STRING, PROVISIONAL_ZIP_NUMBER, PqProvisionedKeys, PqPublicKeyRecord,
    PqSignRequest, PqSignature, PqSignerCapabilities, PqSignerError,
};
use zip32::AccountId;

struct Device<'a> {
    signer: SeedPqSigner<'a>,
    zip_number: u16,
    context: &'static [u8],
}

impl PqSigner for Device<'_> {
    type Error = PqSignerError;

    fn capabilities(&self) -> PqSignerCapabilities {
        self.signer.capabilities()
    }

    fn keygen_public(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<Vec<PqPublicKeyRecord>, Self::Error> {
        self.signer.keygen_public(account, policy, indices)
    }

    fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, Self::Error> {
        self.signer.sign(requests)
    }
}

impl PqProvisioningSigner for Device<'_> {
    fn provision_keys(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<PqProvisionedKeys, Self::Error> {
        let mut batch = self.signer.provision_keys(account, policy, indices)?;
        batch.zip_number = self.zip_number;
        batch.context = self.context.to_vec();
        Ok(batch)
    }
}

#[test]
fn first_provisioning_rejects_incompatible_derivation() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account_from_new_seed("Wallet", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(12.into()).unwrap();
    let range = db.pq_transparent_refill_range(account).unwrap().unwrap();
    for (zip_number, context) in [
        (0xffff, PROVISIONAL_CONTEXT_STRING),
        (
            PROVISIONAL_ZIP_NUMBER,
            b"Zakura PQ transparent keys PROVISIONAL".as_slice(),
        ),
    ] {
        let mut device = Device {
            signer: SeedPqSigner::new(&seed, &network(), 12.into()).unwrap(),
            zip_number,
            context,
        };
        assert!(matches!(
            db.provision_pq_transparent_keys(account, &mut device, range.clone()),
            Err(SqliteClientError::PqTransparent(
                PqTransparentWalletError::IncompatibleDerivation
            ))
        ));
        assert_eq!(
            db.pq_transparent_refill_range(account).unwrap(),
            Some(range.clone())
        );
        let count: usize = db
            .conn
            .query_row("SELECT COUNT(*) FROM pq_transparent_keys", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
    }
    let mut signer = SeedPqSigner::new(&seed, &network(), 12.into()).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, range)
        .unwrap();
    assert!(db.pq_transparent_refill_range(account).unwrap().is_none());
}
