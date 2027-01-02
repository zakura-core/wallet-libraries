//! Measures a recovery witness table, or the set of tables of a Sapling or Orchard tree: message
//! sizes, preparation time and memory, and the time of one query on each side.
//!
//! ```text
//! cargo run --release -p zakura-pir-client --features recovery-witness --example recovery_witness_measure -- 8192
//! cargo run --release -p zakura-pir-client --features recovery-witness --example recovery_witness_measure -- 65536
//! cargo run --release -p zakura-pir-client --features recovery-witness --example recovery_witness_measure -- 197238 orchard
//! ```
//!
//! Rows hold generated hashes. Wanted are the last group and, in a set, the first of each table,
//! and every returned row is checked against the tree. Heap accounting starts
//! after publication and measures server preparation separately. It prints one JSON line.
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::time::Instant;
use zakura_pir_client::recovery_witness::{Client, Error, Pool, TreeState};
use zakura_pir_publisher::recovery_witness::NoteTree;
use zakura_pir_query_server::recovery_witness::server::{Server, SetServer};

/// Counts live heap bytes and their peak, so the table's charge is measured exactly rather
/// than through the allocator's retained pages.
struct Counting;

static LIVE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PEAK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        use std::sync::atomic::Ordering::Relaxed;
        let live = LIVE.fetch_add(layout.size() as u64, Relaxed) + layout.size() as u64;
        PEAK.fetch_max(live, Relaxed);
        // SAFETY: the layout is passed through unchanged to the system allocator.
        unsafe { std::alloc::System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        LIVE.fetch_sub(layout.size() as u64, std::sync::atomic::Ordering::Relaxed);
        // SAFETY: `ptr` came from `alloc` above with this layout.
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Live heap bytes now, and the peak since the last call, which resets it.
fn memory() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    let live = LIVE.load(Relaxed);
    (live, PEAK.swap(live, Relaxed))
}

const MB: f64 = 1e6;

/// The server of the pool's kind.
enum Serving {
    Table(Server),
    Set(SetServer),
}

impl Serving {
    fn session_file(&self) -> Vec<u8> {
        match self {
            Self::Table(server) => server.session_file(),
            Self::Set(server) => server.session_file(),
        }
    }

    fn respond(&self, body: &[u8]) -> Vec<u8> {
        match self {
            Self::Table(server) => server.respond(body),
            Self::Set(server) => server.respond(body),
        }
        .unwrap()
    }
}

fn main() {
    let groups: u32 = std::env::args().nth(1).unwrap().parse().unwrap();
    let pool = match std::env::args().nth(2).as_deref() {
        None | Some("ironwood") => Pool::Ironwood,
        Some("sapling") => Pool::Sapling,
        Some("orchard") => Pool::Orchard,
        Some(other) => panic!("no pool {other}"),
    };
    let mut tree = NoteTree::new("Testnet", pool).unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let mut group = [[0u8; 32]; 256];
    for i in 0..groups {
        rng.fill_bytes(group.as_flattened_mut());
        tree.append(u64::from(i) * 256, &group).unwrap();
    }
    // `base` is the memory before the server holds or reads any rows.
    let (head, server, input, base, build, prepare) = if pool == Pool::Ironwood {
        let started = Instant::now();
        let built = tree.rows().unwrap().build().unwrap();
        let build = started.elapsed();
        let head = tree.head(Some(&built), 1, [1; 32]).unwrap();
        drop(tree);
        let table = built.into_table();
        let input = table.data.len() as u64;
        let base = memory().0 - input;
        let started = Instant::now();
        let server = Serving::Table(Server::new(table).unwrap());
        (head, server, input, base, build, started.elapsed())
    } else {
        let started = Instant::now();
        let mut built = tree.set_rows().unwrap().build(|_, _| None).unwrap();
        let build = started.elapsed();
        let head = tree.set_head(Some(&built), 1, [1; 32]).unwrap();
        drop(tree);
        // Servers read the tables from disk, so they are not part of its memory here.
        let directory = std::env::temp_dir().join(format!("recovery-set-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let mut input = 0;
        for (table, data) in built.take_tables().into_iter().enumerate() {
            input += data.len() as u64;
            std::fs::write(directory.join(table.to_string()), data).unwrap();
        }
        let (base, _) = memory();
        let started = Instant::now();
        let server = SetServer::new::<Error>(built.manifest().clone(), None, |table| {
            Ok(std::fs::read(directory.join(table.to_string())).unwrap())
        })
        .unwrap();
        let prepare = started.elapsed();
        std::fs::remove_dir_all(directory).unwrap();
        assert_eq!(server.id(), built.id());
        (head, Serving::Set(server), input, base, build, prepare)
    };
    let (live, peak) = memory();

    let head_bytes = head.encode("Testnet").unwrap().len();
    let file = server.session_file();
    let head = head
        .check(&TreeState {
            height: 1,
            block_hash: [1; 32],
            notes: u64::from(groups) * 256,
            root: head.root().unwrap(),
        })
        .unwrap();
    let client = Client::open(&head, "Testnet", &file).unwrap();

    let started = Instant::now();
    let split = client.split();
    let wanted: std::collections::BTreeSet<_> = (0..split.tables())
        .map(|table| split.covered(table).start)
        .chain([groups - 1])
        .collect();
    let batch = client.prepare(wanted.iter().copied()).unwrap();
    let prepare_query = started.elapsed() / batch.bodies().len() as u32;
    let upload = batch.bodies().next().unwrap().len();
    let started = Instant::now();
    let responses: Vec<_> = batch.bodies().map(|body| server.respond(body)).collect();
    let answer = started.elapsed() / responses.len() as u32;
    let started = Instant::now();
    let rows = batch.finish(&responses).unwrap();
    let decode = started.elapsed();
    assert!(rows.keys().eq(&wanted));
    let (with_groups, _) = memory();
    drop(rows);
    let (without_groups, _) = memory();

    println!(
        "{}",
        serde_json::json!({
            "groups": groups,
            "tables": split.tables(),
            "rows": split.rows(),
            "queries": responses.len(),
            "head_bytes": head_bytes,
            "build_s": build.as_secs_f64(),
            "session_file_bytes": file.len(),
            "upload_bytes": upload,
            "download_bytes": responses[0].len(),
            "prepare_s": prepare.as_secs_f64(),
            "client_query_ms": prepare_query.as_secs_f64() * 1e3,
            "retained_group_map_bytes": with_groups - without_groups,
            "client_batch_decode_and_check_ms": decode.as_secs_f64() * 1e3,
            "server_answer_ms": answer.as_secs_f64() * 1e3,
            "table_mb": input as f64 / MB,
            "resident_mb": (live - base) as f64 / MB,
            "peak_mb": (peak - base) as f64 / MB,
        })
    );
}
