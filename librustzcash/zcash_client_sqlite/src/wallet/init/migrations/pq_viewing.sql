CREATE TABLE pq_watch_accounts (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    network INTEGER NOT NULL,
    source BLOB NOT NULL CHECK(length(source)=32),
    birthday INTEGER NOT NULL,
    pattern INTEGER, threshold INTEGER, participants INTEGER,
    UNIQUE(network,source)
);
CREATE TABLE pq_watch (
    account_id INTEGER NOT NULL REFERENCES pq_watch_accounts ON DELETE CASCADE,
    receiver BLOB NOT NULL CHECK(length(receiver)=33),
    child INTEGER CHECK(child BETWEEN 0 AND 2147483647),
    authorized INTEGER NOT NULL DEFAULT 0 CHECK(authorized IN (0,1)),
    issued INTEGER NOT NULL DEFAULT 0 CHECK(issued IN (0,1)),
    consent INTEGER NOT NULL DEFAULT 0 CHECK(consent IN (0,1)),
    scanned_start INTEGER, scanned_height INTEGER, scanned_hash BLOB,
    scanned_privately INTEGER NOT NULL DEFAULT 0 CHECK(scanned_privately IN (0,1)),
    CHECK(authorized=0 OR child IS NOT NULL),
    PRIMARY KEY(account_id,receiver),
    UNIQUE(account_id,child)
);
CREATE TABLE pq_watch_origins (
    account_id INTEGER NOT NULL REFERENCES pq_watch_accounts ON DELETE CASCADE,
    slot INTEGER NOT NULL, origin BLOB NOT NULL,
    PRIMARY KEY(account_id,slot), UNIQUE(account_id,origin)
);
CREATE TABLE pq_watch_keys (
    account_id INTEGER NOT NULL REFERENCES pq_watch_accounts ON DELETE CASCADE,
    slot INTEGER NOT NULL, child INTEGER,
    public_key BLOB NOT NULL CHECK(length(public_key)=40),
    PRIMARY KEY(account_id,public_key), UNIQUE(account_id,slot,child)
);
CREATE TABLE pq_watch_receipts (
    account_id INTEGER NOT NULL,
    receiver BLOB NOT NULL,
    txid BLOB NOT NULL CHECK(length(txid)=32),
    output_index INTEGER NOT NULL,
    value_zat INTEGER NOT NULL,
    mined_height INTEGER NOT NULL,
    spent_by BLOB,
    FOREIGN KEY(account_id,receiver) REFERENCES pq_watch(account_id,receiver) ON DELETE CASCADE,
    PRIMARY KEY(account_id,txid,output_index)
);
