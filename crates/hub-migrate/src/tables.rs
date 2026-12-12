//! The 19 tables of the Hub's schema version 8, as one typed description of
//! both stores: the SQLite v8 columns and PostgreSQL 0001's types and bounds.

use crate::{Error, canonical::Value};

/// How one column is stored: the SQLite v8 type and the PostgreSQL type.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// `INTEGER` / `bigint`, within `0..=max`.
    Int(i64),
    /// `INTEGER` 0 or 1 / `boolean`.
    Bool,
    /// `BLOB` / `bytea`, of exactly this length when given.
    Bytes(Option<usize>),
    Text,
}

#[derive(Debug)]
pub struct Column {
    pub name: &'static str,
    pub kind: Kind,
    pub nullable: bool,
}

#[derive(Debug)]
pub struct Table {
    pub name: &'static str,
    pub columns: &'static [Column],
    /// The primary key, which orders the rows. `hub` has one row and no key.
    pub key: &'static [&'static str],
}

const HASH: Kind = Kind::Bytes(Some(32));
const ID: Kind = Kind::Bytes(Some(16));
const BYTES: Kind = Kind::Bytes(None);
const U64: Kind = Kind::Int(i64::MAX);
const U32: Kind = Kind::Int(u32::MAX as i64);

const fn col(name: &'static str, kind: Kind) -> Column {
    Column {
        name,
        kind,
        nullable: false,
    }
}

const fn opt(name: &'static str, kind: Kind) -> Column {
    Column {
        name,
        kind,
        nullable: true,
    }
}

/// Every Hub table in the order of PostgreSQL migration 0001, with the
/// SQLite v8 columns in declared order and 0001's bounds.
pub const TABLES: [Table; 19] = [
    Table {
        name: "hub",
        columns: &[col("origin", Kind::Text)],
        key: &["origin"],
    },
    Table {
        name: "collections",
        columns: &[
            col("id", HASH),
            col("genesis", BYTES),
            col("fenced", Kind::Bool),
        ],
        key: &["id"],
    },
    Table {
        name: "successors",
        columns: &[
            col("collection", HASH),
            col("position", U64),
            col("bytes", BYTES),
        ],
        key: &["collection", "position"],
    },
    Table {
        name: "grants",
        columns: &[
            col("id", ID),
            col("collection", HASH),
            col("service_key", Kind::Bytes(Some(65))),
            col("scope", ID),
            opt("expires", U64),
        ],
        key: &["id"],
    },
    Table {
        name: "challenges",
        columns: &[col("grant_id", ID), col("nonce", HASH), col("expires", U64)],
        key: &["grant_id"],
    },
    Table {
        name: "wraps",
        columns: &[
            col("collection", HASH),
            col("issuing", HASH),
            col("recipient", ID),
            col("bytes", BYTES),
        ],
        key: &["collection", "issuing", "recipient"],
    },
    Table {
        name: "relays",
        columns: &[
            col("collection", HASH),
            col("attempt", ID),
            col("expires", U64),
        ],
        key: &["collection"],
    },
    Table {
        name: "relay_messages",
        columns: &[
            col("collection", HASH),
            col("step", U64),
            col("message", BYTES),
        ],
        key: &["collection", "step"],
    },
    Table {
        name: "records",
        columns: RECORD,
        key: &["collection", "book"],
    },
    Table {
        name: "receipts",
        columns: &[
            col("grant_id", ID),
            col("operation", U64),
            col("request", HASH),
            col("collection", HASH),
            col("epoch", U64),
            col("outcome", U64),
            opt("identity", HASH),
            col("expires", U64),
        ],
        key: &["grant_id", "operation", "request"],
    },
    Table {
        name: "setup_invite",
        columns: &[
            col("slot", Kind::Int(0)),
            col("digest", HASH),
            opt("collection", HASH),
            col("expires", U64),
        ],
        key: &["slot"],
    },
    Table {
        name: "pending_join",
        columns: &[
            col("slot", Kind::Int(0)),
            col("collection", HASH),
            col("grant_id", ID),
            col("expires", U64),
            col("descriptor", BYTES),
        ],
        key: &["slot"],
    },
    Table {
        name: "setup_managed",
        columns: &[col("collection", HASH)],
        key: &["collection"],
    },
    Table {
        name: "setup_joins",
        columns: &[col("collection", HASH), col("descriptor", BYTES)],
        key: &["collection", "descriptor"],
    },
    Table {
        name: "cutovers",
        columns: &[
            col("collection", HASH),
            col("intent", HASH),
            col("core", HASH),
            // Nullable in SQLite, but the Hub always writes it.
            col("fence", HASH),
            opt("inventory_root", HASH),
            opt("source_count", U32),
        ],
        key: &["collection"],
    },
    Table {
        name: "retired_devices",
        columns: &[col("collection", HASH), col("device", ID)],
        key: &["collection", "device"],
    },
    Table {
        name: "staged_records",
        columns: RECORD,
        key: &["collection", "book"],
    },
    Table {
        name: "manifest_rows",
        columns: &[
            col("collection", HASH),
            col("version", U64),
            col("idx", U32),
            col("book", ID),
            col("source_rev", U32),
            col("source_digest", HASH),
            col("replacement_digest", HASH),
        ],
        key: &["collection", "version", "idx"],
    },
    Table {
        name: "pairing_rendezvous",
        columns: &[
            col("collection", HASH),
            col("attempt", ID),
            col("code", Kind::Int(999_999)),
            col("expires", U64),
            opt("grant_id", ID),
            opt("descriptor", BYTES),
        ],
        key: &["collection"],
    },
];

const RECORD: &[Column] = &[
    col("collection", HASH),
    col("book", ID),
    col("revision", U32),
    col("digest", HASH),
    col("envelope", BYTES),
];

impl Table {
    /// The comma-separated column list, in declared order.
    pub fn select_list(&self) -> String {
        let names: Vec<_> = self.columns.iter().map(|column| column.name).collect();
        names.join(", ")
    }

    pub fn index(&self, column: &str) -> Option<usize> {
        self.columns.iter().position(|each| each.name == column)
    }

    /// Check a row read from either store against the column types and the
    /// bounds PostgreSQL enforces, so a value one store cannot hold is
    /// refused before anything is written.
    pub fn check(&self, row: &[Value]) -> Result<(), Error> {
        let invalid = |column: &Column, reason: &'static str| Error::Invalid {
            table: self.name,
            column: column.name,
            reason,
        };
        if row.len() != self.columns.len() {
            return Err(Error::Invalid {
                table: self.name,
                column: "*",
                reason: "wrong column count",
            });
        }
        for (column, value) in self.columns.iter().zip(row) {
            match (column.kind, value) {
                (_, Value::Null) if column.nullable => {}
                (_, Value::Null) => return Err(invalid(column, "NULL in a NOT NULL column")),
                (Kind::Int(max), Value::Int(int)) if (0..=max).contains(int) => {}
                (Kind::Bool, Value::Int(0 | 1)) => {}
                (Kind::Int(_) | Kind::Bool, Value::Int(_)) => {
                    return Err(invalid(column, "integer out of range"));
                }
                (Kind::Bytes(None), Value::Bytes(_)) | (Kind::Text, Value::Text(_)) => {}
                (Kind::Bytes(Some(len)), Value::Bytes(bytes)) if bytes.len() == len => {}
                (Kind::Bytes(Some(_)), Value::Bytes(_)) => {
                    return Err(invalid(column, "wrong length"));
                }
                _ => return Err(invalid(column, "wrong type")),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_refuse_what_postgresql_refuses() {
        let cutovers = &TABLES[14];
        let hash = Value::Bytes(vec![0; 32]);
        let row = |fence: Value, count: Value| {
            vec![
                hash.clone(),
                hash.clone(),
                hash.clone(),
                fence,
                Value::Null,
                count,
            ]
        };
        assert!(cutovers.check(&row(hash.clone(), Value::Null)).is_ok());
        for bad in [
            row(Value::Null, Value::Null),
            row(Value::Bytes(vec![0; 31]), Value::Null),
            row(hash.clone(), Value::Int(1 << 32)),
            row(hash.clone(), Value::Int(-1)),
            row(hash.clone(), Value::Text("1".into())),
        ] {
            assert!(matches!(cutovers.check(&bad), Err(Error::Invalid { .. })));
        }
        let collections = &TABLES[1];
        let collection = |fenced| vec![hash.clone(), Value::Bytes(vec![]), Value::Int(fenced)];
        assert!(collections.check(&collection(1)).is_ok());
        assert!(collections.check(&collection(2)).is_err());
    }
}
