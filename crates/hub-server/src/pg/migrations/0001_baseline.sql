-- The Hub schema, equivalent to SQLite schema version 8. Applied migrations
-- are never edited; a change is a new numbered file.
--
-- Unsigned integers are bigint with CHECK bounds: u64 values stay below 2^63
-- and u32 values within 0..=4294967295. Fixed-size byte strings carry their
-- length: hashes 32, IDs 16, P-256 service keys 65. No foreign keys, as in
-- SQLite: the core orders its own deletes.

-- The one origin every stored grant, challenge and receipt belongs to.
CREATE TABLE hub (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    origin text NOT NULL
);
CREATE TABLE collections (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 32),
    genesis bytea NOT NULL,
    fenced boolean NOT NULL
);
CREATE TABLE successors (
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    position bigint NOT NULL CHECK (position >= 0),
    bytes bytea NOT NULL,
    PRIMARY KEY (collection, position)
);
-- A pairing grant has an expiry; a device grant has none.
CREATE TABLE grants (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    service_key bytea NOT NULL CHECK (octet_length(service_key) = 65),
    scope bytea NOT NULL CHECK (octet_length(scope) = 16),
    expires bigint CHECK (expires >= 0)
);
CREATE TABLE challenges (
    grant_id bytea PRIMARY KEY CHECK (octet_length(grant_id) = 16),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
    expires bigint NOT NULL CHECK (expires >= 0)
);
-- Each wrap is kept under the successor head that issued it, until a later
-- head stops carrying it.
CREATE TABLE wraps (
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    issuing bytea NOT NULL CHECK (octet_length(issuing) = 32),
    recipient bytea NOT NULL CHECK (octet_length(recipient) = 16),
    bytes bytea NOT NULL,
    PRIMARY KEY (collection, issuing, recipient)
);
CREATE TABLE relays (
    collection bytea PRIMARY KEY CHECK (octet_length(collection) = 32),
    attempt bytea NOT NULL CHECK (octet_length(attempt) = 16),
    expires bigint NOT NULL CHECK (expires >= 0)
);
CREATE TABLE relay_messages (
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    step bigint NOT NULL CHECK (step >= 0),
    message bytea NOT NULL,
    PRIMARY KEY (collection, step)
);
CREATE TABLE records (
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    book bytea NOT NULL CHECK (octet_length(book) = 16),
    revision bigint NOT NULL CHECK (revision BETWEEN 0 AND 4294967295),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    envelope bytea NOT NULL,
    PRIMARY KEY (collection, book)
);
CREATE TABLE receipts (
    grant_id bytea NOT NULL CHECK (octet_length(grant_id) = 16),
    operation bigint NOT NULL CHECK (operation >= 0),
    request bytea NOT NULL CHECK (octet_length(request) = 32),
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    epoch bigint NOT NULL CHECK (epoch >= 0),
    outcome bigint NOT NULL CHECK (outcome >= 0),
    identity bytea CHECK (octet_length(identity) = 32),
    expires bigint NOT NULL CHECK (expires >= 0),
    PRIMARY KEY (grant_id, operation, request)
);
CREATE INDEX receipts_by_collection ON receipts (collection, expires);

CREATE TABLE setup_invite (
    slot bigint PRIMARY KEY CHECK (slot = 0),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    collection bytea CHECK (octet_length(collection) = 32),
    expires bigint NOT NULL CHECK (expires >= 0)
);
CREATE TABLE pending_join (
    slot bigint PRIMARY KEY CHECK (slot = 0),
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    grant_id bytea NOT NULL CHECK (octet_length(grant_id) = 16),
    expires bigint NOT NULL CHECK (expires >= 0),
    descriptor bytea NOT NULL
);
CREATE TABLE setup_managed (
    collection bytea PRIMARY KEY CHECK (octet_length(collection) = 32)
);
CREATE TABLE setup_joins (
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    descriptor bytea NOT NULL,
    PRIMARY KEY (collection, descriptor)
);

-- An open cutover's write fence. A Merkle cutover also records its
-- inventory root.
CREATE TABLE cutovers (
    collection bytea PRIMARY KEY CHECK (octet_length(collection) = 32),
    intent bytea NOT NULL CHECK (octet_length(intent) = 32),
    core bytea NOT NULL CHECK (octet_length(core) = 32),
    fence bytea NOT NULL CHECK (octet_length(fence) = 32),
    inventory_root bytea CHECK (octet_length(inventory_root) = 32),
    source_count bigint CHECK (source_count BETWEEN 0 AND 4294967295),
    CHECK ((inventory_root IS NULL) = (source_count IS NULL))
);
CREATE TABLE retired_devices (
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    device bytea NOT NULL CHECK (octet_length(device) = 16),
    PRIMARY KEY (collection, device)
);
CREATE TABLE staged_records (
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    book bytea NOT NULL CHECK (octet_length(book) = 16),
    revision bigint NOT NULL CHECK (revision BETWEEN 0 AND 4294967295),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    envelope bytea NOT NULL,
    PRIMARY KEY (collection, book)
);
CREATE TABLE manifest_rows (
    collection bytea NOT NULL CHECK (octet_length(collection) = 32),
    version bigint NOT NULL CHECK (version >= 0),
    idx bigint NOT NULL CHECK (idx BETWEEN 0 AND 4294967295),
    book bytea NOT NULL CHECK (octet_length(book) = 16),
    source_rev bigint NOT NULL CHECK (source_rev BETWEEN 0 AND 4294967295),
    source_digest bytea NOT NULL CHECK (octet_length(source_digest) = 32),
    replacement_digest bytea NOT NULL CHECK (octet_length(replacement_digest) = 32),
    PRIMARY KEY (collection, version, idx),
    UNIQUE (collection, version, book)
);

CREATE TABLE pairing_rendezvous (
    collection bytea PRIMARY KEY CHECK (octet_length(collection) = 32),
    attempt bytea NOT NULL CHECK (octet_length(attempt) = 16),
    code bigint NOT NULL UNIQUE CHECK (code BETWEEN 0 AND 999999),
    expires bigint NOT NULL CHECK (expires >= 0),
    grant_id bytea CHECK (octet_length(grant_id) = 16),
    descriptor bytea,
    CHECK ((grant_id IS NULL) = (descriptor IS NULL))
);

-- Set by the supervised restore of a live snapshot, never by the Hub. While
-- it holds a row the Hub refuses to serve the database (SPEC-REF-1).
CREATE TABLE restore_latch (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    object text NOT NULL,
    ciphertext_sha256 bytea NOT NULL CHECK (octet_length(ciphertext_sha256) = 32)
);

-- One row per applied migration file, with the SHA-256 of its text.
CREATE TABLE schema_migrations (
    version bigint PRIMARY KEY CHECK (version > 0),
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32)
);
