//! A wallet with discovered PQ transparent coins, for the zips#45 conformance tests.

use super::*;
use crate::util::testing::FixedClock;
use pczt::v3::Pczt;
use std::collections::BTreeMap;
use zakura_pq_keys::{PqPublicKeyRecord, PqSignRequest, PqSigner, PqSignerError};
use zcash_client_backend::{
    data_api::testing::TestRng,
    pq_transparent::payment::{Destination, PaymentAmount, QuotedPayment, SelectedCoin},
    proto::service::BlockId,
};
use zcash_primitives::transaction::{
    Transaction, TxVersion, builder::PcztParts, builder::PqSigningRequest, fees::zip317::FeeRule,
    pq::pczt as section,
};
use zcash_protocol::{
    consensus::{BranchId, NetworkType},
    value::Zatoshis,
};

pub(super) type Db = WalletDb<Connection, LocalNetwork, FixedClock, TestRng>;

/// The wallet's chain tip. Signing and proposals run at the next height.
pub(super) const TIP: u32 = 12;

/// One account of a new seed whose keys 0–9 are provisioned, with one coin of each given
/// value at keys 0, 1, ..., mined at [`TIP`] and discovered there.
pub(super) struct Wallet {
    pub(super) file: tempfile::NamedTempFile,
    pub(super) db: Db,
    pub(super) account: AccountUuid,
    pub(super) id: i64,
    pub(super) keys: Vec<PqPublicKeyRecord>,
    pub(super) seed: SecretVec<u8>,
    pub(super) funding: Vec<Transaction>,
}

impl Wallet {
    pub(super) fn with_coins(values: &[u64]) -> Self {
        let network = network();
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let seed = SecretVec::new(vec![42; 32]);
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        let (account, _) = db
            .create_account_from_new_seed("Conformance", &seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(TIP.into()).unwrap();
        let mut signer = SeedPqSigner::new(&seed, &network, (TIP + 1).into()).unwrap();
        let window = PqKeyIndex::ZERO..PqKeyIndex::new(10).unwrap();
        let keys = signer
            .keygen_public(
                zip32::AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                window.clone(),
            )
            .unwrap();
        db.provision_pq_transparent_keys(account, &mut signer, window)
            .unwrap();
        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
        let funding = values
            .iter()
            .enumerate()
            .map(|(key, &value)| {
                let txid = index_payment(&db.conn, id, key as u32, value, TIP.into(), false);
                let raw: Vec<u8> = db
                    .conn
                    .query_row(
                        "SELECT raw FROM pq_transparent_transactions WHERE txid = ?1",
                        [txid.as_ref()],
                        |row| row.get(0),
                    )
                    .unwrap();
                Transaction::read(&raw[..], BranchId::Nu8).unwrap()
            })
            .collect();
        let wallet = Wallet {
            file,
            db,
            account,
            id,
            keys,
            seed,
            funding,
        };
        wallet.discovered_at(TIP);
        wallet
    }

    /// Marks every key as searched at `height`, the wallet's tip.
    pub(super) fn discovered_at(&self, height: u32) -> BlockId {
        let tip = BlockId {
            height: height.into(),
            hash: vec![7; 32],
        };
        let scan = coverage::Scan::begin(&self.db.conn, &network(), self.id, &tip).unwrap();
        self.db
            .conn
            .execute(
                "UPDATE pq_transparent_keys
                 SET scanned_height = ?1, scanned_hash = ?2, scanned_start = ?3",
                params![tip.height, &tip.hash, u32::from(scan.start)],
            )
            .unwrap();
        tip
    }

    pub(super) fn tip(&self) -> BlockId {
        let height = wallet::chain_tip_height(&self.db.conn).unwrap().unwrap();
        BlockId {
            height: u32::from(height).into(),
            hash: vec![7; 32],
        }
    }

    /// Proposes and saves a payment to `recipient`.
    pub(super) fn propose(
        &mut self,
        recipient: &Destination,
        amount: PaymentAmount,
    ) -> Result<(uuid::Uuid, QuotedPayment), SqliteClientError> {
        let tip = self.tip();
        self.db.propose_pq_transparent_spend(
            self.account,
            &tip,
            vec![],
            recipient,
            amount,
            super::super::one_confirmation(),
            &FeeRule::standard(),
        )
    }

    /// The account's key with `public_key`, if any.
    pub(super) fn key_of(&self, public_key: &[u8]) -> Option<&PqPublicKeyRecord> {
        self.keys
            .iter()
            .find(|key| key.public_key.as_slice() == public_key)
    }

    /// Signs `envelope` through the wallet's route: `Pczt::sign_bonsai`, answered by the
    /// seed signer for the account's keys. `device` sees each signature before it is
    /// returned and may replace it. Returns the request, the result and the number of
    /// signatures the seed signer made.
    pub(super) fn sign_with(
        &self,
        envelope: &[u8],
        mut device: impl FnMut(&PqSigningRequest, Vec<u8>) -> Option<Vec<u8>>,
    ) -> (
        Pczt,
        Result<(), pczt::v3::BonsaiSigningError<PqSignerError>>,
        usize,
    ) {
        let mut request = Pczt::parse(envelope, &network(), (TIP + 1).into()).unwrap();
        let mut signer = SeedPqSigner::new(&self.seed, &network(), (TIP + 1).into()).unwrap();
        let mut calls = 0;
        let result = request.sign_bonsai(&self.funding, |request| {
            let Some(key) = self.key_of(request.public_key()) else {
                return Ok(None);
            };
            calls += 1;
            let signature = signer
                .sign(&[PqSignRequest {
                    origin: key.origin,
                    message: request.digest().to_vec(),
                    ctx: request.signing_context().to_vec(),
                }])?
                .remove(0)
                .0;
            Ok(device(request, signature))
        });
        (request, result, calls)
    }

    /// Signs `envelope` through the wallet's route with an honest device.
    pub(super) fn sign(
        &self,
        envelope: &[u8],
    ) -> (
        Pczt,
        Result<(), pczt::v3::BonsaiSigningError<PqSignerError>>,
        usize,
    ) {
        self.sign_with(envelope, |_, signature| Some(signature))
    }

    pub(super) fn store(&mut self, id: uuid::Uuid, signed: &[u8]) -> Result<(), SqliteClientError> {
        let funding = self.funding.clone();
        self.db
            .store_signed_pq_transparent_payment(id, signed, &funding)
    }

    /// Opens a second handle on the same database file.
    pub(super) fn reopen(&self) -> Db {
        WalletDb::for_path(self.file.path(), network(), test_clock(), test_rng()).unwrap()
    }
}

pub(super) fn legacy_recipient() -> Destination {
    Destination::Legacy {
        network: network().network_type(),
        address: transparent::address::TransparentAddress::PublicKeyHash([2; 20]),
    }
}

/// The fields of one PCZT input, which a host can change before it sends the request.
#[derive(Clone)]
pub(super) struct InputFields {
    pub(super) txid: [u8; 32],
    pub(super) index: u32,
    pub(super) sequence: Option<u32>,
    pub(super) value: u64,
    pub(super) commitment: [u8; 32],
    pub(super) body: Vec<u8>,
    pub(super) origin: Option<section::KeyOrigin>,
    pub(super) signature: Option<Vec<u8>>,
    pub(super) script_sig: Option<Vec<u8>>,
}

impl InputFields {
    fn of(input: &section::Input) -> Self {
        Self {
            txid: *input.prevout_txid().as_ref(),
            index: input.prevout_index(),
            sequence: input.sequence(),
            value: input.coin().value().into_u64(),
            commitment: *input.coin().commitment(),
            body: input.body().to_vec(),
            origin: input.key_origin().cloned(),
            signature: input.signature().map(<[u8]>::to_vec),
            script_sig: input.script_sig().map(|script| script.0.0.clone()),
        }
    }

    fn build(self) -> section::Input {
        // Format 0, scheme 1: the Bonsai single-key coin.
        section::Input::parse(
            self.txid,
            self.index,
            self.sequence,
            self.value,
            0,
            1,
            self.commitment,
            self.body,
            self.origin,
            self.signature,
            self.script_sig,
            BTreeMap::new(),
        )
        .expect("the host's edit keeps the input well formed")
    }
}

/// The fields of one PCZT output.
#[derive(Clone)]
pub(super) struct OutputFields {
    pub(super) value: u64,
    pub(super) commitment: [u8; 32],
    pub(super) origin: Option<section::KeyOrigin>,
}

impl OutputFields {
    fn of(output: &section::Output) -> Self {
        Self {
            value: output.txout().value().into_u64(),
            commitment: *output.txout().commitment(),
            origin: output.key_origin().cloned(),
        }
    }

    fn build(self) -> section::Output {
        section::Output::parse(
            self.value,
            0,
            1,
            self.commitment,
            self.origin,
            BTreeMap::new(),
        )
        .expect("the host's edit keeps the output well formed")
    }
}

/// The host's copy of a PQ-only `envelope` after `edit` changes its inputs and outputs,
/// re-encoded through `Pczt::from_parts`. Returns the constructor's verdict.
pub(super) fn host_edit(
    envelope: &[u8],
    edit: impl FnOnce(&mut Vec<InputFields>, &mut Vec<OutputFields>),
) -> Result<Vec<u8>, pczt::v3::Error> {
    let request = Pczt::parse(envelope, &network(), (TIP + 1).into()).unwrap();
    let section = request.pq_transparent();
    let mut inputs: Vec<_> = section.inputs().iter().map(InputFields::of).collect();
    let mut outputs: Vec<_> = section.outputs().iter().map(OutputFields::of).collect();
    edit(&mut inputs, &mut outputs);
    let edited = section::Bundle::parse(
        inputs.into_iter().map(InputFields::build).collect(),
        outputs.into_iter().map(OutputFields::build).collect(),
    )
    .unwrap();
    Pczt::from_parts(
        PcztParts {
            params: network(),
            version: TxVersion::V7,
            consensus_branch_id: BranchId::Nu8,
            lock_time: 0,
            expiry_height: request.expiry_height(),
            transparent: None,
            sapling: None,
            orchard: None,
            ironwood: None,
            pq_transparent: Some(edited),
        },
        (TIP + 1).into(),
    )
    .map(|request| request.serialize())
}

/// SHA-256 of the single-key body `0x28 ‖ pk ‖ 0xBA`, from the protocol ZIP's formula
/// (zips#45 transaction-10), computed without Common.
pub(super) fn single_key_commitment(public_key: &[u8; 40]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut body = vec![0x28];
    body.extend_from_slice(public_key);
    body.push(0xBA);
    Sha256::digest(&body).into()
}

/// What another wallet's PQ transparent receiver commits to.
pub(super) const STRANGER: [u8; 32] = [9; 32];

pub(super) fn stranger() -> Destination {
    Destination::PqTransparent(PqTransparentReceiver::from_commitment(
        NetworkType::Regtest,
        zcash_address::unified::PqScheme::Bonsai,
        STRANGER,
    ))
}

pub(super) fn exact(value: u64) -> PaymentAmount {
    PaymentAmount::Exact(Zatoshis::const_from_u64(value))
}

/// A wallet with one coin per value and the PQ-only request of a payment to another
/// wallet's PQ receiver. The host can re-encode a PQ-only request without loss.
pub(super) fn quoted(values: &[u64], amount: PaymentAmount) -> (Wallet, uuid::Uuid, QuotedPayment) {
    let mut wallet = Wallet::with_coins(values);
    let (id, quote) = wallet.propose(&stranger(), amount).unwrap();
    let envelope = quote.pczt.serialize();
    assert_eq!(
        host_edit(&envelope, |_, _| {}).unwrap(),
        envelope,
        "the host's re-encoding of an unchanged request is exact"
    );
    (wallet, id, quote)
}

/// The PQ inputs of `request` as wallet-selected coins, with their key origins.
pub(super) fn selected(request: &Pczt) -> Vec<SelectedCoin> {
    request
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| SelectedCoin::PqTransparent {
            outpoint: transparent::bundle::OutPoint::new(
                *input.prevout_txid().as_ref(),
                input.prevout_index(),
            ),
            coin: *input.coin(),
            public_key: input.body()[1..41].try_into().unwrap(),
            origin: input.key_origin().unwrap().clone(),
        })
        .collect()
}
