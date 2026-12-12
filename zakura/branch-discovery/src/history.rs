//! Save an authenticated predecessor window and the last 1,000 reversible
//! headers. Only locally checked headers contribute to cumulative work.
use super::{Anchor, Error, Frontier, Hash, Height, Result, proof};
use prost::Message;
use zakura_chain::work::difficulty::U256;
use zakura_header_chain::{
    ChainScore, MAX_POW_ADJUSTMENT_BLOCK_SPAN as WINDOW, SuffixWork, segment::Segment,
};
use zcash_client_backend::proto::service::BlockHeader;

use zakura_chain::parameters::constants::MAX_BLOCK_REORG_HEIGHT as FINALITY;

#[derive(Clone, Message)]
struct Window {
    #[prost(uint32, tag = "1")]
    base: u32,
    #[prost(bytes = "vec", tag = "2")]
    base_hash: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    prefix_work: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "4")]
    headers: Vec<Vec<u8>>,
}

#[derive(Clone)]
pub(super) struct Candidate {
    window: Window,
    segment: Segment,
    total: SuffixWork,
}

pub(super) fn start_height(base: u32) -> u32 {
    base.saturating_sub(u32::try_from(WINDOW - 1).expect("difficulty window fits u32"))
}

impl Candidate {
    pub fn start(anchor: &Anchor, page: Vec<BlockHeader>) -> Result<Self> {
        let base = anchor.origin.height.0;
        let window = Window {
            base,
            base_hash: anchor.origin.hash.0.to_vec(),
            prefix_work: vec![0; 32],
            headers: page.into_iter().map(|h| h.header).collect(),
        };
        Self::restore(anchor, window)
    }
    pub fn load(anchor: &Anchor, bytes: &[u8]) -> Result<Self> {
        Self::restore(anchor, Window::decode(bytes).map_err(|_| Error::State)?)
    }
    fn restore(anchor: &Anchor, mut window: Window) -> Result<Self> {
        let base = window.base;
        let count = usize::try_from(base - start_height(base) + 1).map_err(|_| Error::State)?;
        if base < anchor.origin.height.0
            || window.prefix_work.len() != 32
            || window.headers.len() < count
            || window.headers.len() > count + usize::try_from(FINALITY).map_err(|_| Error::State)?
        {
            return Err(Error::State);
        }
        let hash = Hash(
            window
                .base_hash
                .as_slice()
                .try_into()
                .map_err(|_| Error::State)?,
        );
        let total = SuffixWork::new(U256::from_big_endian(&window.prefix_work));
        if base == anchor.origin.height.0
            && (hash != anchor.origin.hash || total != SuffixWork::zero())
        {
            return Err(Error::State);
        }
        let suffix = window.headers.split_off(count);
        let headers = window
            .headers
            .iter()
            .map(|b| proof::decode(b))
            .collect::<Result<Vec<_>>>()?;
        let segment = Segment::start(
            anchor.network.clone(),
            Frontier::new(Height(base), hash),
            &headers,
        )?;
        let mut result = Self {
            window,
            segment,
            total,
        };
        for bytes in suffix {
            result.push(anchor, bytes)?;
        }
        Ok(result)
    }
    pub fn rewind(self, anchor: &Anchor) -> Result<Self> {
        let mut window = self.window;
        window.headers.truncate(
            usize::try_from(window.base - start_height(window.base) + 1)
                .map_err(|_| Error::State)?,
        );
        Self::restore(anchor, window)
    }
    pub fn tip(&self) -> Frontier {
        self.segment.tip()
    }
    pub fn score(&self) -> ChainScore {
        ChainScore::new(self.total, self.tip().hash)
    }
    pub fn bytes(&self) -> Vec<u8> {
        self.window.encode_to_vec()
    }
    pub fn contains(&self, point: Frontier) -> bool {
        point
            .height
            .0
            .checked_sub(start_height(self.window.base))
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|n| self.window.headers.get(n))
            .and_then(|bytes| proof::decode(bytes).ok())
            .is_some_and(|header| header.hash() == point.hash)
    }
    pub fn finalized(&self) -> Result<Frontier> {
        Ok(Frontier::new(
            Height(self.window.base),
            Hash(
                self.window
                    .base_hash
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::State)?,
            ),
        ))
    }
    pub fn push(&mut self, anchor: &Anchor, bytes: Vec<u8>) -> Result<()> {
        let header = proof::decode(&bytes)?;
        let point = self.segment.append(&header, chrono::Utc::now())?;
        if anchor
            .network
            .checkpoint_list()
            .hash(point.height)
            .is_some_and(|hash| hash != point.hash)
        {
            return Err(Error::Conflict);
        }
        let work = header.difficulty_threshold.to_work().ok_or(Error::Header)?;
        self.total = self.total.checked_add(work).ok_or(Error::State)?;
        self.window.headers.push(bytes);
        if point.height.0 - self.window.base > FINALITY {
            let old_start = start_height(self.window.base);
            self.window.base += 1;
            let index = usize::try_from(self.window.base - old_start).map_err(|_| Error::State)?;
            let settled = proof::decode(&self.window.headers[index])?;
            let prefix = SuffixWork::new(U256::from_big_endian(&self.window.prefix_work));
            self.window.prefix_work = prefix
                .checked_add(
                    settled
                        .difficulty_threshold
                        .to_work()
                        .ok_or(Error::Header)?,
                )
                .ok_or(Error::State)?
                .as_u256()
                .to_big_endian()
                .to_vec();
            self.window.base_hash = settled.hash().0.to_vec();
            if old_start != start_height(self.window.base) {
                self.window.headers.remove(0);
            }
        }
        Ok(())
    }
}
