-- IDs that an operator purge deleted, as the SHA-256 of each collection or
-- grant ID and never the ID itself. Storage refuses to save them again, so a
-- saved enrollment cannot re-create a deleted collection or reuse a grant ID.
CREATE TABLE purged_ids (
    kind text NOT NULL CHECK (kind IN ('collection', 'grant')),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    PRIMARY KEY (kind, digest)
);
