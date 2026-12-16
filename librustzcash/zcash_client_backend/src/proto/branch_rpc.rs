//! Branch discovery on a caller-owned lightwallet connection.
use std::{fmt, future::Future, time::Duration};

use tonic::{
    Request, Response, Status,
    body::Body as TonicBody,
    client::GrpcService,
    codegen::{Body, Bytes, StdError},
};
use zcash_primitives::transaction::{TransactionBranch, TxVersion};
use zcash_protocol::consensus::{BlockHeight, BranchId, Parameters};

use super::{
    BranchError, PaymentBranch,
    service::{BlockId, ChainSpec, Empty, compact_tx_streamer_client::CompactTxStreamerClient},
};

/// A failed read or a server response that cannot be used for this payment.
#[derive(Debug)]
pub enum BranchFetchError {
    /// The RPC failed or exceeded its deadline. No transaction has been submitted.
    Rpc(Box<Status>),
    /// The observations or the signed transaction failed a branch check.
    Branch(BranchError),
}

impl From<BranchError> for BranchFetchError {
    fn from(error: BranchError) -> Self {
        Self::Branch(error)
    }
}

impl fmt::Display for BranchFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rpc(e) => e.fmt(f),
            Self::Branch(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for BranchFetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Rpc(e) => e.as_ref(),
            Self::Branch(e) => e,
        })
    }
}

/// The observed tip and the selection for a payment targeting its successor.
#[derive(Debug, Clone)]
pub struct PaymentTarget {
    tip: BlockId,
    target: BlockHeight,
    selection: PaymentBranch,
}

impl PaymentTarget {
    /// The server's complete block identifier, including its hash when supplied.
    pub fn tip(&self) -> &BlockId {
        &self.tip
    }

    /// The next block, checked for height overflow.
    pub fn target_height(&self) -> BlockHeight {
        self.target
    }

    /// Pass this value to the branch-aware payment builder to preserve the expiry bound.
    pub fn selection(&self) -> PaymentBranch {
        self.selection
    }

    /// The exact transaction ID domain and installed rules for this payment.
    pub fn branch(&self) -> TransactionBranch {
        self.selection.branch()
    }

    /// Limit expiry to this branch and check the relay window at the observed tip.
    pub fn checked_expiry(&self, requested: BlockHeight) -> Result<BlockHeight, BranchError> {
        self.selection.checked_expiry(self.target, requested)
    }

    /// Refuse unsupported signing requests before reserving inputs.
    pub fn require_device_support(&self) -> Result<(), BranchError> {
        self.selection.require_device_support()
    }
}

async fn read<T, U, R>(
    message: T,
    seconds: u64,
    call: impl FnOnce(Request<T>) -> R,
) -> Result<U, BranchFetchError>
where
    R: Future<Output = Result<Response<U>, Status>>,
{
    let timeout = Duration::from_secs(seconds);
    let mut request = Request::new(message);
    request.set_timeout(timeout);
    tokio::time::timeout(timeout, call(request))
        .await
        .map_err(|_| {
            BranchFetchError::Rpc(Box::new(Status::deadline_exceeded(
                "Branch discovery timed out",
            )))
        })?
        .map(Response::into_inner)
        .map_err(|e| BranchFetchError::Rpc(Box::new(e)))
}

impl<T> CompactTxStreamerClient<T>
where
    T: GrpcService<TonicBody>,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// Select a payment branch using a previously observed tip from this server.
    /// Validate the server even when the installed schedule determines the ID.
    /// A mismatch is returned so a sync hint is never saved for the wrong block.
    pub async fn fetch_payment_branch_at_tip(
        &mut self,
        network: &impl Parameters,
        tip: BlockHeight,
    ) -> Result<PaymentBranch, BranchFetchError> {
        let info = read(Empty {}, 10, |req| self.get_lightd_info(req)).await?;
        Ok(info.payment_branch(network, tip)?)
    }

    /// Fetch a fresh tip and resolve the next payment's branch on this connection.
    /// Trust the configured server for fork selection. This cannot establish
    /// compatibility with new consensus rules. Requires a Tokio timer.
    /// A block arriving between the two reads causes one retry of the pair.
    pub async fn fetch_payment_branch(
        &mut self,
        network: &impl Parameters,
    ) -> Result<PaymentTarget, BranchFetchError> {
        for attempt in 0..=1 {
            let tip = read(ChainSpec::default(), 20, |req| self.get_latest_block(req)).await?;
            let height = u32::try_from(tip.height).map_err(|_| BranchError::InvalidMetadata)?;
            let target = height
                .checked_add(1)
                .ok_or(BranchError::InvalidMetadata)?
                .into();
            let selection = match self
                .fetch_payment_branch_at_tip(network, height.into())
                .await
            {
                Err(BranchFetchError::Branch(BranchError::StaleTip)) if attempt == 0 => continue,
                result => result?,
            };
            return Ok(PaymentTarget {
                tip,
                target,
                selection,
            });
        }
        Err(BranchError::StaleTip.into())
    }

    /// Decode exactly one transaction and compare its signed branch with this route.
    /// Legacy transactions have no embedded branch ID. This checks encoding, not
    /// signatures, proofs, input availability or compatibility with future rule changes.
    pub async fn check_transaction_branch(
        &mut self,
        network: &impl Parameters,
        raw: &[u8],
    ) -> Result<(), BranchFetchError> {
        let Some(signed) = broadcast_branch(raw)? else {
            return Ok(());
        };
        if self.fetch_payment_branch(network).await?.branch().raw() != signed {
            return Err(BranchError::BranchChanged.into());
        }
        Ok(())
    }
}

// Decode before contacting the server. The legacy branch argument is unused
// for V5 and later, where the ID comes from the transaction itself.
fn broadcast_branch(raw: &[u8]) -> Result<Option<u32>, BranchError> {
    let tx = crate::data_api::read_history_transaction(raw, BranchId::Sprout)
        .map_err(|_| BranchError::InvalidHeader)?;
    match tx.version() {
        TxVersion::Sprout(1 | 2) | TxVersion::V3 | TxVersion::V4 => Ok(None),
        TxVersion::Sprout(_) => Err(BranchError::InvalidHeader),
        TxVersion::V5 | TxVersion::V6 | TxVersion::V7 => {
            let branch = tx.transaction_branch();
            if !tx.version().valid_in_branch(branch.rules())
                || tx.check_v7_transaction_rules().is_err()
            {
                return Err(BranchError::InvalidHeader);
            }
            Ok(Some(branch.raw()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::service::LightdInfo;
    use prost::Message;
    use std::{
        collections::VecDeque,
        convert::Infallible,
        future::{Ready, ready},
        task::{Context, Poll},
    };
    use tonic::codegen::{Service, http};
    use zcash_protocol::consensus::{NetworkType, NetworkUpgrade};

    #[derive(Clone)]
    struct Schedule;

    impl Parameters for Schedule {
        fn network_type(&self) -> NetworkType {
            NetworkType::Regtest
        }
        fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
            // NU8 is the latest upgrade these tests know; NU9 stays inactive.
            (nu != NetworkUpgrade::Nu9).then(|| 10.into())
        }
    }

    // Drive the real generated client on a transport that only accepts the expected reads.
    struct Script(VecDeque<(&'static str, Vec<u8>)>);
    impl Service<http::Request<TonicBody>> for Script {
        type Response = http::Response<TonicBody>;
        type Error = Infallible;
        type Future = Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<TonicBody>) -> Self::Future {
            let (method, body) = self.0.pop_front().unwrap();
            assert!(req.uri().path().ends_with(method));
            assert!(req.headers().contains_key("grpc-timeout"));
            let mut frame = vec![0];
            frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
            frame.extend(body);
            use http_body_util::BodyExt;
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            let body = http_body_util::Full::new(Bytes::from(frame))
                .with_trailers(ready(Some(Ok(trailers))));
            ready(Ok(http::Response::builder()
                .header("content-type", "application/grpc")
                .body(TonicBody::new(body))
                .unwrap()))
        }
    }

    fn block(h: u64) -> (&'static str, Vec<u8>) {
        (
            "GetLatestBlock",
            BlockId {
                height: h,
                hash: vec![42; 32],
            }
            .encode_to_vec(),
        )
    }

    fn info(h: u64) -> (&'static str, Vec<u8>) {
        (
            "GetLightdInfo",
            LightdInfo {
                block_height: h,
                chain_name: "regtest".into(),
                consensus_branch_id: "01020304".into(),
                upgrade_height: 30,
                ..Default::default()
            }
            .encode_to_vec(),
        )
    }

    fn encoded(version: TxVersion, id: u32) -> Vec<u8> {
        use transparent::{
            address::Script,
            bundle::{self, OutPoint, TxIn, TxOut},
        };
        use zcash_primitives::transaction::{Authorized, TransactionData};
        use zcash_protocol::value::Zatoshis;
        let branch = BranchId::Nu8;
        let transparent = Some(bundle::Bundle {
            vin: vec![TxIn::from_parts(
                OutPoint::new([1; 32], 0),
                Script::default(),
                u32::MAX,
            )],
            vout: vec![TxOut::new(
                Zatoshis::from_u64(1).unwrap(),
                Script::default(),
            )],
            authorization: bundle::Authorized,
        });
        let data = match version {
            TxVersion::V7 => TransactionData::<Authorized>::from_parts_v7(
                branch,
                0,
                25.into(),
                transparent,
                None,
                None,
                None,
                Default::default(),
            )
            .unwrap(),
            TxVersion::V6 => {
                TransactionData::from_parts_v6(branch, 0, 25.into(), transparent, None, None, None)
                    .unwrap()
            }
            _ => TransactionData::from_parts(
                version,
                branch,
                0,
                25.into(),
                transparent,
                None,
                None,
                None,
            ),
        };
        let mut raw = vec![];
        data.freeze().unwrap().write(&mut raw).unwrap();
        if matches!(version, TxVersion::V5 | TxVersion::V6 | TxVersion::V7) {
            raw[8..12].copy_from_slice(&id.to_le_bytes());
        }
        raw
    }

    #[test]
    fn broadcast_decodes_supported_formats_and_preserves_the_wire_id() {
        for version in [TxVersion::V5, TxVersion::V6, TxVersion::V7] {
            for id in [u32::from(BranchId::Nu8), 0x01020304] {
                let raw = encoded(version, id);
                assert_eq!(broadcast_branch(&raw), Ok(Some(id)));
                assert_eq!(
                    broadcast_branch(&raw[..raw.len() - 1]),
                    Err(BranchError::InvalidHeader)
                );
                let mut trailing = raw;
                trailing.push(0);
                assert_eq!(broadcast_branch(&trailing), Err(BranchError::InvalidHeader));
            }
        }
        assert_eq!(broadcast_branch(&encoded(TxVersion::V4, 0)), Ok(None));
    }

    #[tokio::test]
    async fn malformed_payments_fail_before_any_rpc() {
        let mut client = CompactTxStreamerClient::new(Script(VecDeque::new()));
        let mut future = encoded(TxVersion::V5, 0x01020304);
        future[0] = 8;
        let mut wrong_group = encoded(TxVersion::V5, 0x01020304);
        wrong_group[4] ^= 1;
        for raw in [
            vec![],
            future,
            wrong_group,
            encoded(TxVersion::V6, BranchId::Nu5.into()),
            encoded(TxVersion::V7, BranchId::Nu7.into()),
        ] {
            assert!(matches!(
                client.check_transaction_branch(&Schedule, &raw).await,
                Err(BranchFetchError::Branch(BranchError::InvalidHeader))
            ));
        }
    }

    #[tokio::test]
    async fn branch_discovery_checks_network_before_a_compiled_activation() {
        let metadata = |chain: &str, upgrade_height| {
            (
                "GetLightdInfo",
                LightdInfo {
                    block_height: 9,
                    chain_name: chain.into(),
                    consensus_branch_id: format!(
                        "{:08x}",
                        u32::from(BranchId::for_height(&Schedule, 9.into()))
                    ),
                    upgrade_height,
                    ..Default::default()
                }
                .encode_to_vec(),
            )
        };
        let mut client = CompactTxStreamerClient::new(Script(
            [
                block(9),
                metadata("main", 10),
                block(9),
                metadata("regtest", 10),
                block(9),
                metadata("regtest", 20),
            ]
            .into(),
        ));
        assert!(matches!(
            client.fetch_payment_branch(&Schedule).await,
            Err(BranchFetchError::Branch(BranchError::WrongNetwork))
        ));
        let payment = client.fetch_payment_branch(&Schedule).await.unwrap();
        assert_eq!(payment.branch(), BranchId::Nu8.into());
        assert_eq!(payment.target_height(), 10.into());

        // The broadcast route now reports a later activation than the signer saw.
        let raw = encoded(TxVersion::V7, payment.branch().raw());
        assert!(matches!(
            client.check_transaction_branch(&Schedule, &raw).await,
            Err(BranchFetchError::Branch(BranchError::Conflict))
        ));
    }

    #[tokio::test]
    async fn branch_discovery_retries_a_moving_tip_once() {
        let mut client = CompactTxStreamerClient::new(Script(
            [block(20), info(21), block(21), info(21), info(21)].into(),
        ));
        let payment = client.fetch_payment_branch(&Schedule).await.unwrap();
        assert_eq!(payment.target_height(), 22.into());
        assert_eq!(payment.tip().hash, vec![42; 32]);
        assert_eq!(payment.branch().raw(), 0x01020304);
        assert_eq!(payment.checked_expiry(50.into()), Ok(29.into()));
        assert_eq!(
            payment.require_device_support(),
            Err(BranchError::UnsupportedDevice)
        );
        assert_eq!(
            client
                .fetch_payment_branch_at_tip(&Schedule, 21.into())
                .await
                .unwrap(),
            payment.selection()
        );

        let mut client =
            CompactTxStreamerClient::new(Script([block(20), info(21), block(21), info(22)].into()));
        assert!(matches!(
            client.fetch_payment_branch(&Schedule).await,
            Err(BranchFetchError::Branch(BranchError::StaleTip))
        ));
    }

    #[tokio::test]
    async fn branch_check_compares_the_signed_id_on_the_selected_route() {
        let mut client = CompactTxStreamerClient::new(Script([block(20), info(20)].into()));
        let raw = encoded(TxVersion::V7, 0x01020304);
        client
            .check_transaction_branch(&Schedule, &raw)
            .await
            .unwrap();
        assert!(matches!(
            client.check_transaction_branch(&Schedule, &raw[..9]).await,
            Err(BranchFetchError::Branch(BranchError::InvalidHeader))
        ));

        // A recognized older branch cannot skip the check. Two unfamiliar IDs
        // must also differ even though they both select NU8 rules.
        for (version, signed) in [
            (TxVersion::V6, u32::from(BranchId::Nu7)),
            (TxVersion::V7, u32::from(BranchId::Nu8)),
            (TxVersion::V7, 0x01020305),
        ] {
            let mut client = CompactTxStreamerClient::new(Script([block(20), info(20)].into()));
            assert!(matches!(
                client
                    .check_transaction_branch(&Schedule, &encoded(version, signed))
                    .await,
                Err(BranchFetchError::Branch(BranchError::BranchChanged))
            ));
        }
    }
}
