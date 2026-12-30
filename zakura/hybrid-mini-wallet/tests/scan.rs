//! Tags, counters and scanning over outputs in chain order, without transactions.
mod common;
use common::{GENESIS, Made, account, cmx, note};
use hybrid_mini_wallet::{
    Kind, Scan, TagUse,
    keys::{AccountKeys, HybridAddress},
    scan::{Account, Found},
    tags::Series,
};
use orchard::keys::Scope;
use std::sync::Arc;

/// A wallet with the state that it has from the chain.
struct Wallet {
    keys: Arc<AccountKeys>,
    account: Account,
}

impl Wallet {
    fn new(byte: u8) -> Self {
        let keys = Arc::new(account(byte));
        let account = Account::new(GENESIS, keys.clone());
        Self { keys, account }
    }

    fn address(&self, index: usize) -> HybridAddress {
        self.account.watch.external()[index].address.clone()
    }

    /// A payment with the tag that comes next, which the wallet has yet to see mined.
    fn pay(&self, to: &HybridAddress, value: u64) -> (Made, TagUse) {
        let note = note(to.ironwood(), value);
        let (tag, usage) = self.account.ledger.payment_tag(to, &cmx(&note));
        (Made::hybrid(&self.keys, to, &note, &tag), usage)
    }

    fn change(&self, value: u64) -> (Made, TagUse) {
        let to = self.account.watch.internal().address.clone();
        let note = note(to.ironwood(), value);
        let (tag, usage) = self.account.ledger.change_tag(&cmx(&note));
        (Made::hybrid(&self.keys, &to, &note, &tag), usage)
    }

    fn read(&mut self, made: &Made, how: Scan) -> Vec<Found> {
        let output = made.output();
        if how == Scan::Compact {
            let candidate = self.account.candidate(
                made.ciphertexts.ephemeral_key().0,
                output.cmx(),
                made.rho,
                made.ciphertexts.enc_ciphertext()[..52].try_into().unwrap(),
                &made.payload,
            );
            if candidate.is_none()
                && hybrid_mini_wallet::delivery::recover(self.account.ovk(), &output).is_none()
            {
                return vec![];
            }
        }
        self.account.read(&output)
    }
}

/// What a test compares of what a wallet found.
fn summary(found: &[Found]) -> Vec<(Kind, TagUse, u64)> {
    let summary = |f: &Found| (f.kind, f.tag, f.opened.note.value().inner());
    found.iter().map(summary).collect()
}

/// Mines `made` in front of all wallets.
fn mine(wallets: &mut [Wallet], made: &Made) {
    for wallet in wallets {
        wallet.read(made, Scan::Compact);
    }
}

#[test]
fn a_compact_scan_finds_what_a_full_scan_finds_and_a_restored_sender_goes_on() {
    let mut wallets = [Wallet::new(1), Wallet::new(2), Wallet::new(3)];
    let (near, far) = (wallets[1].address(0), wallets[1].address(9));
    let own = wallets[0].address(3);
    let mut chain = vec![];
    let mut used = vec![];
    // Two senders pay the same addresses again and again, among outputs of other people.
    for round in 0..4 {
        for sender in [0, 2] {
            for to in [&near, &far, &near, &own] {
                let (made, usage) = wallets[sender].pay(to, 100 + round);
                used.push((sender, to.to_raw(), usage));
                mine(&mut wallets, &made);
                chain.push((sender, made));
            }
            let (made, usage) = wallets[sender].change(7);
            assert_eq!(usage, TagUse::Change(round));
            mine(&mut wallets, &made);
            chain.push((sender, made));
            chain.push((
                sender,
                Made::ordinary(&wallets[sender].keys, near.ironwood()),
            ));
        }
    }
    // Each sender has its own channel, in which no counter repeats.
    for sender in [0, 2] {
        for (to, per_round) in [(&near, 2), (&far, 1), (&own, 1)] {
            let to = to.to_raw();
            let used = used.iter().filter(|u| (u.0, u.1) == (sender, to));
            let used: Vec<_> = used.map(|u| u.2).collect();
            let later = (1..4 * per_round).map(TagUse::Channel);
            let expected: Vec<_> = std::iter::once(TagUse::First).chain(later).collect();
            assert_eq!(used, expected);
        }
    }

    for (index, byte) in [(0, 1), (1, 2), (2, 3)] {
        let scan = |how| {
            let mut wallet = Wallet::new(byte);
            let read = |(_, made): &(usize, Made)| wallet.read(made, how);
            let found: Vec<_> = chain.iter().flat_map(read).collect();
            (wallet, summary(&found))
        };
        let (full, found) = scan(Scan::Full);
        let (compact, by_trial) = scan(Scan::Compact);
        assert_eq!(found, by_trial);
        let received = found
            .iter()
            .filter(|f| matches!(f.0, Kind::Received { .. }));
        assert!(received.clone().all(|f| f.1 != TagUse::Unknown));
        let paid = [8, 24, 0][index];
        assert_eq!(received.count(), paid);
        // Both know what a wallet that was there all the time knows.
        for restored in [full, compact] {
            for to in [&near, &far, &own] {
                let next = |wallet: &Wallet| {
                    let next = wallet.account.ledger.next_payment(to);
                    next.map(|(series, counter)| (*series.secret(), counter))
                };
                assert_eq!(next(&restored), next(&wallets[index]));
            }
            let next = restored.account.ledger.next_change();
            assert_eq!(next, if index == 1 { 0 } else { 4 });
            let watched = restored.account.watch.external().len();
            assert_eq!(watched, [14, 20, 10][index]);
        }
    }
}

#[test]
fn an_unexpected_tag_does_not_hide_a_receipt_or_advance_its_channel() {
    for how in [Scan::Compact, Scan::Full] {
        let mut wallets = [Wallet::new(1), Wallet::new(2)];
        let to = wallets[1].address(0);
        let (first, _) = wallets[0].pay(&to, 1);
        mine(&mut wallets, &first);
        let (second, usage) = wallets[0].pay(&to, 2);
        assert_eq!(usage, TagUse::Channel(1));
        // Eve sees it before it is mined, and pays the same address with its tag.
        let (eve, note) = (account(3), note(to.ironwood(), 3));
        let copy = Made::hybrid(&eve, &to, &note, &second.output().tag());
        let found = wallets[1].read(&copy, how);
        let expected = vec![(
            Kind::Received {
                address: 0u32.into(),
            },
            TagUse::Unknown,
            3,
        )];
        assert_eq!(summary(&found), expected);
        let found = wallets[1].read(&second, how);
        let paid = (
            Kind::Received {
                address: 0u32.into(),
            },
            TagUse::Channel(1),
            2,
        );
        assert_eq!(summary(&found), [paid]);

        // The tag of a first payment on an output that its address can't read opens no channel.
        let other = wallets[1].address(1);
        let note = common::note(other.ironwood(), 4);
        let swapped = Made::hybrid(&eve, &other, &note, &to.first_tag(&GENESIS));
        let found = wallets[1].read(&swapped, how);
        assert_eq!(
            summary(&found),
            [(
                Kind::Received {
                    address: 1u32.into()
                },
                TagUse::Unknown,
                4
            )]
        );
    }
}

#[test]
fn the_windows_end_where_the_document_says() {
    let mut wallet = Wallet::new(2);
    let alice = account(1);
    let to = wallet.address(0);
    let pay = |series: &Series, counter| {
        let note = note(to.ironwood(), 1);
        Made::hybrid(&alice, &to, &note, &series.tag(counter, &cmx(&note)))
    };
    let opening = note(to.ironwood(), 1);
    let made = Made::hybrid(&alice, &to, &opening, &to.first_tag(&GENESIS));
    let found = wallet.read(&made, Scan::Compact);
    let channel = Series::channel(&GENESIS, &found[0].opened.note_key);
    let mut finds = |counter| {
        let found = wallet.read(&pay(&channel, counter), Scan::Compact);
        assert_eq!(found.len(), 1);
        found[0].tag == TagUse::Channel(counter)
    };
    assert!(!finds(0) && !finds(21));
    assert!(finds(20));
    assert!(!finds(20) && !finds(41));
    // The gaps stay open.
    assert!(finds(40) && finds(1) && !finds(1) && finds(39));

    let mut wallet = Wallet::new(1);
    let to = wallet.account.watch.internal().address.clone();
    let series = Series::change(&GENESIS, &wallet.keys.change_key());
    let mut finds = |counter| {
        let note = note(to.ironwood(), 1);
        let made = Made::hybrid(&alice, &to, &note, &series.tag(counter, &cmx(&note)));
        let found = wallet.read(&made, Scan::Compact);
        // It sent this itself, so it finds it whatever the counter is.
        assert_eq!(found.len(), 1);
        found[0].tag == TagUse::Change(counter)
    };
    assert!(!finds(20) && finds(0) && !finds(0) && finds(20) && finds(40) && !finds(61));

    // An address at the end of the first row moves it.
    let mut wallet = Wallet::new(2);
    assert_eq!(wallet.account.watch.external().len(), 10);
    let to = account(2).address(Scope::External, 10u32).address;
    let pay = |to: &HybridAddress| {
        let note = note(to.ironwood(), 1);
        Made::hybrid(&alice, to, &note, &to.first_tag(&GENESIS))
    };
    let late = pay(&to);
    for how in [Scan::Compact, Scan::Full] {
        assert_eq!(wallet.read(&late, how).len(), 0);
    }
    let last = pay(&wallet.address(9));
    assert_eq!(wallet.read(&last, Scan::Compact).len(), 1);
    assert_eq!(wallet.read(&late, Scan::Compact).len(), 1);
    assert_eq!(wallet.account.watch.external().len(), 21);
}

/// A sender that was restored after its first payment opens another channel, and the recipient
/// follows both.
#[test]
fn a_sender_that_missed_its_first_payment_opens_a_new_channel() {
    let mut wallets = [Wallet::new(1), Wallet::new(2)];
    let to = wallets[1].address(0);
    let mut chain = vec![];
    for _ in 0..3 {
        let (made, _) = wallets[0].pay(&to, 1);
        mine(&mut wallets, &made);
        chain.push(made);
    }
    let old = wallets[0].account.ledger.next_payment(&to).unwrap();
    wallets[0] = Wallet::new(1);
    for made in &chain[1..] {
        wallets[0].read(made, Scan::Compact);
    }
    for expected in [TagUse::First, TagUse::Channel(1)] {
        let (made, usage) = wallets[0].pay(&to, 1);
        assert_eq!(usage, expected);
        wallets[0].read(&made, Scan::Compact);
        let found = wallets[1].read(&made, Scan::Compact);
        assert_eq!(found[0].tag, expected);
    }
    let note = note(to.ironwood(), 1);
    let made = Made::hybrid(&account(1), &to, &note, &old.0.tag(old.1, &cmx(&note)));
    let found = wallets[1].read(&made, Scan::Compact);
    assert_eq!(found[0].tag, TagUse::Channel(3));
}

/// A transaction fetched for its change also shows what the wallet paid with it, even if
/// the wallet does not know the note that it spends.
#[test]
fn a_transaction_fetched_for_change_shows_what_was_sent() {
    let mut wallet = Wallet::new(1);
    let to = Wallet::new(2).address(0);
    let (paid, _) = wallet.pay(&to, 1);
    let (change, _) = wallet.change(9);
    assert_eq!(wallet.read(&paid, Scan::Compact).len(), 1);
    let found = summary(&wallet.read(&change, Scan::Compact));
    assert_eq!(found, [(Kind::Change, TagUse::Change(0), 9)]);
    assert_eq!(wallet.pay(&to, 2).1, TagUse::Channel(1));
    assert_eq!(wallet.change(9).1, TagUse::Change(1));
}
