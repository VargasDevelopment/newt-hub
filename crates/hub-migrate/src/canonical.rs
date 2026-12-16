//! The canonical encoding that both stores' rows are compared in.
//!
//! Each table's rows are read in primary-key byte order and encoded as
//!
//! ```text
//! row    := u8 column_count || value*
//! value  := 0x00                   NULL
//!         | 0x01 || i64 BE         INTEGER, bigint or boolean as 0|1
//!         | 0x02 || u32 BE || bytes  BLOB or bytea
//!         | 0x03 || u32 BE || utf8   TEXT
//! table  := SHA-256("newt-hub/canonical-table/v1\0" || name || 0x00 || row*)
//! total  := SHA-256("newt-hub/canonical-total/v1\0"
//!                   || (name || 0x00 || u64 BE rows || table)*)
//! ```
//!
//! Equal digests mean equal rows, byte for byte, in every table. PostgreSQL's
//! own tables (`schema_migrations`, `restore_latch`) are not Hub state and
//! are not compared. Nor is `purged_ids`: reading a database refuses any
//! purge marker, so it is empty whenever a comparison runs.

use std::fmt::Write as _;

use newt_hub_protocol::{crypto::sha256, hub::Hash};

use crate::{Error, tables::TABLES};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
}

pub type Row = Vec<Value>;

/// Every table's rows, in [`TABLES`] order and key order.
#[derive(Debug)]
pub struct Dump(pub Vec<Vec<Row>>);

impl Dump {
    pub fn rows(&self, table: &str) -> &[Row] {
        TABLES
            .iter()
            .zip(&self.0)
            .find(|(each, _)| each.name == table)
            .map_or(&[], |(_, rows)| rows.as_slice())
    }

    /// One column's values in `table`, in key order.
    pub fn column<'a>(&'a self, table: &str, column: &str) -> impl Iterator<Item = &'a Value> {
        let index = TABLES
            .iter()
            .find(|each| each.name == table)
            .and_then(|each| each.index(column));
        self.rows(table)
            .iter()
            .filter_map(move |row| row.get(index?))
    }

    /// The origin the database is bound to: `hub` holds exactly one row.
    pub fn origin(&self) -> Result<&str, Error> {
        match self.rows("hub") {
            [row] => match row.as_slice() {
                [Value::Text(origin)] => Ok(origin),
                _ => Err(Error::HubRows(1)),
            },
            rows => Err(Error::HubRows(rows.len())),
        }
    }

    /// The collection IDs, in key order.
    pub fn collections(&self) -> Result<Vec<Hash>, Error> {
        self.rows("collections")
            .iter()
            .map(|row| match row.first() {
                Some(Value::Bytes(id)) => id.as_slice().try_into().ok(),
                _ => None,
            })
            .map(|id| {
                id.ok_or(Error::Invalid {
                    table: "collections",
                    column: "id",
                    reason: "not a 32-byte ID",
                })
            })
            .collect()
    }
}

/// The digest of every table and of the whole database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub origin: String,
    pub tables: Vec<(&'static str, u64, Hash)>,
    pub total: Hash,
}

impl Manifest {
    pub fn of(dump: &Dump) -> Result<Self, Error> {
        let mut tables = Vec::with_capacity(TABLES.len());
        let mut total = b"newt-hub/canonical-total/v1\0".to_vec();
        for (table, rows) in TABLES.iter().zip(&dump.0) {
            let mut bytes = b"newt-hub/canonical-table/v1\0".to_vec();
            bytes.extend_from_slice(table.name.as_bytes());
            bytes.push(0);
            for row in rows {
                encode(row, &mut bytes)?;
            }
            let digest = sha256(&bytes);
            let count = rows.len() as u64;
            total.extend_from_slice(table.name.as_bytes());
            total.push(0);
            total.extend_from_slice(&count.to_be_bytes());
            total.extend_from_slice(&digest);
            tables.push((table.name, count, digest));
        }
        Ok(Self {
            origin: dump.origin()?.to_owned(),
            tables,
            total: sha256(&total),
        })
    }

    /// Require `other` to hold the same rows, naming the first table that
    /// differs.
    pub fn require_equal(&self, other: &Self) -> Result<(), Error> {
        for (mine, theirs) in self.tables.iter().zip(&other.tables) {
            if mine != theirs {
                return Err(Error::Mismatch(mine.0));
            }
        }
        if self != other {
            return Err(Error::Mismatch("total"));
        }
        Ok(())
    }

    /// The manifest as JSON. `extra` adds top-level fields whose values are
    /// already JSON.
    pub fn json(&self, extra: &[(&str, String)]) -> String {
        let mut out = String::from("{\n  \"format\": \"newt-hub/canonical-table/v1\",\n");
        let _ = writeln!(out, "  \"origin\": {},", json_string(&self.origin));
        let _ = writeln!(
            out,
            "  \"schema\": {{\"sqlite\": {}, \"postgres\": {}}},",
            crate::sqlite::VERSION,
            newt_hub_server::pg::SCHEMA_VERSION
        );
        out.push_str("  \"tables\": {\n");
        for (index, (name, rows, digest)) in self.tables.iter().enumerate() {
            let comma = if index + 1 < self.tables.len() {
                ","
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "    \"{name}\": {{\"rows\": {rows}, \"sha256\": \"{}\"}}{comma}",
                hex(digest)
            );
        }
        out.push_str("  },\n");
        for (key, value) in extra {
            let _ = writeln!(out, "  {}: {value},", json_string(key));
        }
        let _ = writeln!(out, "  \"total_sha256\": \"{}\"\n}}", hex(&self.total));
        out
    }
}

fn encode(row: &[Value], out: &mut Vec<u8>) -> Result<(), Error> {
    out.push(u8::try_from(row.len()).map_err(|_| Error::TooLarge)?);
    for value in row {
        let (tag, bytes) = match value {
            Value::Null => {
                out.push(0x00);
                continue;
            }
            Value::Int(int) => {
                out.push(0x01);
                out.extend_from_slice(&int.to_be_bytes());
                continue;
            }
            Value::Bytes(bytes) => (0x02, bytes.as_slice()),
            Value::Text(text) => (0x03, text.as_bytes()),
        };
        out.push(tag);
        let len = u32::try_from(bytes.len()).map_err(|_| Error::TooLarge)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    }
    Ok(())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

pub fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for char in text.chars() {
        match char {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            char if u32::from(char) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(char));
            }
            char => out.push(char),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // The encoding is the migration's proof; pin it so a change is deliberate.
    #[test]
    fn rows_encode_as_specified() {
        let mut out = Vec::new();
        let row = [
            Value::Null,
            Value::Int(-2),
            Value::Bytes(vec![0xab]),
            Value::Text("é".into()),
        ];
        encode(&row, &mut out).unwrap();
        assert_eq!(
            out,
            [
                &[4, 0x00, 0x01][..],
                &(-2_i64).to_be_bytes(),
                &[0x02, 0, 0, 0, 1, 0xab, 0x03, 0, 0, 0, 2, 0xc3, 0xa9],
            ]
            .concat()
        );
    }

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(json_string("a\"b\\c\n"), r#""a\"b\\c\u000a""#);
    }
}
