//! The Hub core's audit of every collection, over either store: PostgreSQL
//! through its storage transaction, SQLite through the rows already read.

use std::fmt::Write as _;

use newt_hub_protocol::hub::{
    self, Audit, AuditError, Hash, Id, audit::AuditSource, storage::Collection,
};

use crate::{
    Error,
    canonical::{Dump, Value, hex},
};

/// Audit every collection in `dump` with `each`, as the serving Hub would
/// verify it, and require it unfenced and within `max_records`.
pub fn collections(
    dump: &Dump,
    max_records: u32,
    mut each: impl FnMut(&Hash) -> Result<Audit, AuditError>,
) -> Result<Vec<(Hash, Audit)>, Error> {
    let mut audits = Vec::new();
    for id in dump.collections()? {
        let audit = each(&id).map_err(|error| Error::Audit(id, error))?;
        if audit.fenced {
            return Err(Error::Fenced(id));
        }
        if audit.records > max_records as usize {
            return Err(Error::Records(id, audit.records));
        }
        audits.push((id, audit));
    }
    Ok(audits)
}

/// The audits as a JSON array, one object per collection.
pub fn json(audits: &[(Hash, Audit)]) -> String {
    let mut out = String::from("[");
    for (index, (id, audit)) in audits.iter().enumerate() {
        let comma = if index > 0 { ", " } else { "" };
        let _ = write!(
            out,
            "{comma}{{\"id\": \"{}\", \"epoch\": {}, \"version\": {}, \"suite\": {}, \
             \"min_suite\": {}, \"devices\": {}, \"records\": {}}}",
            hex(id),
            audit.head.epoch,
            audit.head.version,
            audit.suite as u8,
            audit.min_suite as u8,
            audit.devices,
            audit.records,
        );
    }
    out.push(']');
    out
}

/// A dump's rows as the stored state the audit reads, so a SQLite database
/// is audited before anything is copied. [`Dump`] rows were checked against
/// the table description when read, so the column types are known.
pub struct Rows<'a>(pub &'a Dump);

impl Rows<'_> {
    /// The rows of `table` whose leading key columns equal `key`.
    fn matching<'r>(&'r self, table: &str, key: &[&[u8]]) -> impl Iterator<Item = &'r [Value]> {
        self.0
            .rows(table)
            .iter()
            .map(Vec::as_slice)
            .filter(move |row| {
                key.iter()
                    .zip(*row)
                    .all(|(want, value)| matches!(value, Value::Bytes(have) if have == want))
            })
    }
}

fn bytes(value: Option<&Value>) -> hub::Result<Vec<u8>> {
    match value {
        Some(Value::Bytes(bytes)) => Ok(bytes.clone()),
        _ => Err(hub::Error::Storage),
    }
}

impl AuditSource for Rows<'_> {
    fn collection(&mut self, id: &Hash) -> hub::Result<Option<Collection>> {
        let Some(row) = self.matching("collections", &[id]).next() else {
            return Ok(None);
        };
        // Successor rows are in key order: by collection, then position.
        let successors = self
            .matching("successors", &[id])
            .map(|successor| bytes(successor.get(2)))
            .collect::<hub::Result<_>>()?;
        Ok(Some(Collection {
            genesis: bytes(row.get(1))?,
            successors,
            fenced: row.get(2) != Some(&Value::Int(0)),
        }))
    }

    fn wrap(
        &mut self,
        collection: &Hash,
        issuing: &Hash,
        recipient: &Id,
    ) -> hub::Result<Option<Vec<u8>>> {
        self.matching("wraps", &[collection, issuing, recipient])
            .next()
            .map(|row| bytes(row.get(3)))
            .transpose()
    }

    fn record_count(&mut self, collection: &Hash) -> hub::Result<usize> {
        Ok(self.matching("records", &[collection]).count())
    }
}
