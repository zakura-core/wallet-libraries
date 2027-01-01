//! What a wallet misses after a server lied about its payments, next to one that stayed silent.
use super::{
    discovery::{Host, ORIGIN, Server, Slot, paid_wallet, repeat, slots},
    hybrid::{NETWORK, blocks, ordinary_blocks, payment_pair, receipt_count},
    progress::{empty_block, first_undiscovered, queue, resume},
    *,
};
use zakura_pir_client::discovery::Client;
use zakura_pir_protocol::discovery::PAYLOAD_BYTES;
use zcash_client_backend::{
    data_api::chain::{self, error::Error as ChainError},
    pq_shielded::hybrid_ironwood::SupplementalPayloadError,
};
use zcash_primitives::transaction::Transaction;

/// Where a slot has the block of its output, and the start of its ciphertext.
const HEIGHT: std::ops::Range<usize> = PAYLOAD_BYTES..PAYLOAD_BYTES + 4;
const PREFIX: usize = PAYLOAD_BYTES + 20 + 3 * 32;

/// Two payments of one channel, each followed by an empty block.
struct Paid {
    st: Wallet,
    txs: [Transaction; 2],
    first: BlockHeight,
    priors: Vec<chain::ChainState>,
}

impl Paid {
    fn new() -> Self {
        let (mut st, opens, first, prior) = paid_wallet();
        let mut priors = vec![prior];
        priors.push(empty_block(&mut st).1);
        let again = repeat(&st, &opens, 1);
        priors.push(st.latest_cached_block().unwrap().chain_state().clone());
        let (height, _) = st.generate_next_block_from_tx(1, &again);
        st.wallet_mut().update_chain_tip(height).unwrap();
        priors.push(empty_block(&mut st).1);
        let txs = [opens, again];
        Self {
            st,
            txs,
            first,
            priors,
        }
    }

    /// The outputs of the two payments, as an honest server has them.
    fn outputs(&self) -> [Slot; 2] {
        let blocks = blocks(&self.st, self.first, 4).0;
        [0, 2].map(|n| slots(&blocks[n]).remove(0))
    }

    /// One more search against a server with these outputs. It reads block by block, and goes on
    /// after one that the scan refuses. Returns how many it refused.
    async fn search(&mut self, outputs: Vec<Slot>) -> usize {
        let start = u32::from(self.first);
        let last = blocks(&self.st, self.first + 3, 1).0[0].hash();
        let server = Server::new([5; 32], last.0, &[(start..=start + 3, outputs)]);
        let host = Host::new(server);
        let mut client = Client::new(ORIGIN, &host, NETWORK).unwrap();
        let mut session = resume(&self.st);
        let from = session.first();
        let found = client.find(&mut session.tags, from).await.unwrap();
        let answer = session.answered(found.last, found.outputs);
        assert!(queue(&mut self.st, &answer));
        let params = *self.st.network();
        let mut refused = 0;
        for n in u32::from(from) - start..4 {
            let height = self.first + n;
            let source = ordinary_blocks(&self.st, height, 1);
            let db = self.st.wallet_mut().db_mut();
            let filled = answer.payloads().over(&source);
            let prior = &self.priors[n as usize];
            match chain::scan_cached_blocks(&params, &filled, db, height, prior, 1) {
                Ok(_) => assert!(answer.record(db, &source, height, 1).unwrap()),
                Err(ChainError::BlockSource(SupplementalPayloadError::Mismatch { height: at })) => {
                    assert_eq!(at, height);
                    refused += 1;
                }
                Err(other) => panic!("{other:?}"),
            }
        }
        refused
    }

    /// Which of the two payments the wallet has. It always has the ordinary output beside each.
    fn has(&self) -> [bool; 2] {
        self.txs.each_ref().map(|tx| {
            let count = receipt_count(&self.st, tx);
            count
                .checked_sub(1)
                .is_some_and(|hybrid| [false, true][hybrid])
        })
    }

    /// The blocks that it takes for searched.
    fn searched(&self) -> u32 {
        u32::from(first_undiscovered(&self.st)) - u32::from(self.first)
    }
}

/// Another payload of the same note, which only its sender can make. It has the commitment and the
/// ephemeral key of `real` and opens with a prefix of its own.
fn other_payload(real: &Slot, forged: &Transaction, prefix: bool) -> Slot {
    let bundle = forged.ironwood_joinsplits().unwrap();
    let output = bundle.outputs().next().unwrap();
    let ids = [
        &output.output.cmx().to_bytes()[..],
        &output.output.ephemeral_key().0,
    ];
    assert_eq!(real[PREFIX - 64..PREFIX], ids.concat());
    let mut slot = real.clone();
    slot[..PAYLOAD_BYTES].copy_from_slice(output.payload.as_bytes());
    if prefix {
        slot[PREFIX..].copy_from_slice(&output.output.enc_ciphertext()[..52]);
    }
    assert_ne!(slot, *real);
    slot
}

fn at(mut slot: Slot, height: BlockHeight) -> Slot {
    slot[HEIGHT].copy_from_slice(&u32::from(height).to_le_bytes());
    slot
}

fn flip(slot: &Slot, byte: usize) -> Slot {
    let mut slot = slot.clone();
    slot[byte] ^= 1;
    slot
}

/// What a server does, and what it answers.
type Lie = (&'static str, fn(&Paid) -> Vec<Slot>);

const SILENT: [Lie; 2] = [
    ("withholds both", |_| vec![]),
    ("withholds the first", |p| vec![p.outputs()[1].clone()]),
];

/// These do not open, so the wallet sees what it sees of a silent server.
const UNREADABLE: [Lie; 5] = [
    ("changes the payload", |p| {
        let [a, b] = p.outputs();
        vec![flip(&a, 700), b]
    }),
    ("changes the prefix", |p| {
        let [a, b] = p.outputs();
        vec![flip(&a, PREFIX), b]
    }),
    ("changes the ephemeral key", |p| {
        let [a, b] = p.outputs();
        vec![flip(&a, PREFIX - 32), b]
    }),
    ("uses the payload of another payment", |p| {
        let [mut a, b] = p.outputs();
        a[..PAYLOAD_BYTES - 32].copy_from_slice(&b[..PAYLOAD_BYTES - 32]);
        vec![a, b]
    }),
    ("has another payload of the sender", |p| {
        let [a, b] = p.outputs();
        vec![other_payload(&a, &payment_pair(&p.st, 0).0, false), b]
    }),
];

/// These open, so the wallet believes them until it reads the block.
const READABLE: [Lie; 5] = [
    ("has another payload and prefix of the sender", |p| {
        let [a, b] = p.outputs();
        vec![other_payload(&a, &payment_pair(&p.st, 0).0, true), b]
    }),
    ("does so for the later payment", |p| {
        let [a, b] = p.outputs();
        let forged = other_payload(&b, &repeat(&p.st, &p.txs[0], 1), true);
        vec![a, forged]
    }),
    ("moves the first payment to another block", |p| {
        let [a, b] = p.outputs();
        vec![at(a, p.first + 1), b]
    }),
    ("uses up the tag of the later payment", |p| {
        let [a, b] = p.outputs();
        vec![a, at(b.clone(), p.first + 1), b]
    }),
    ("hides both and invents one in the last block", |p| {
        vec![at(p.outputs()[0].clone(), p.first + 3)]
    }),
];

#[tokio::test]
async fn a_lie_hides_no_payment_that_silence_does_not() {
    let mut honest = Paid::new();
    let truth = honest.outputs().to_vec();
    assert_eq!(honest.search(truth).await, 0);
    assert_eq!((honest.has(), honest.searched()), ([true; 2], 4));

    for (lie, outputs) in SILENT.into_iter().chain(UNREADABLE) {
        let mut wallet = Paid::new();
        let answer = outputs(&wallet);
        assert_eq!(wallet.search(answer).await, 0, "{lie}");
        // Nothing shows the wallet that it misses both, and it does not search there again.
        assert_eq!((wallet.has(), wallet.searched()), ([false; 2], 4), "{lie}");
        // A full scan still finds them.
        let first = wallet.first;
        wallet.st.scan_cached_blocks(first, 4);
        assert_eq!(wallet.has(), [true; 2], "{lie}");
    }

    for (lie, outputs) in READABLE {
        let mut wallet = Paid::new();
        let answer = outputs(&wallet);
        // The scan refuses the block, and the wallet takes none of them for searched.
        assert_eq!(wallet.search(answer).await, 1, "{lie}");
        assert_eq!(wallet.searched(), 0, "{lie}");
        // So an honest server is enough.
        let truth = wallet.outputs().to_vec();
        assert_eq!(wallet.search(truth).await, 0, "{lie}");
        assert_eq!((wallet.has(), wallet.searched()), ([true; 2], 4), "{lie}");
    }
}
