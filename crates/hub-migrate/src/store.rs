//! The PostgreSQL side: the same 19 tables, read and written inside a
//! caller's transaction, and the Hub core's audit of every collection.

use newt_hub_protocol::hub::{self, Audit, AuditError, Hash};
use newt_hub_server::pg;
use postgres::{Transaction, types::ToSql};

use crate::{
    Error, audit,
    canonical::{Dump, Value},
    tables::{Kind, TABLES},
};

/// Read every table in key order. Text keys sort by byte, as SQLite's do.
/// Refuse a database with purge markers: SQLite v8 has no table for them, and
/// a copy without them would accept the purged IDs again.
pub fn read(tx: &mut Transaction<'_>) -> Result<Dump, Error> {
    let purged: bool = tx
        .query_one("SELECT EXISTS (SELECT 1 FROM purged_ids)", &[])?
        .try_get(0)?;
    if purged {
        return Err(Error::Purged);
    }
    let mut tables = Vec::with_capacity(TABLES.len());
    for table in &TABLES {
        let key: Vec<String> = table
            .key
            .iter()
            .map(
                |name| match table.index(name).map(|index| table.columns[index].kind) {
                    Some(Kind::Text) => format!("{name} COLLATE \"C\""),
                    _ => (*name).to_owned(),
                },
            )
            .collect();
        let sql = format!(
            "SELECT {} FROM {} ORDER BY {}",
            table.select_list(),
            table.name,
            key.join(", ")
        );
        let mut out = Vec::new();
        for row in tx.query(&sql, &[])? {
            let values = table
                .columns
                .iter()
                .enumerate()
                .map(|(index, column)| {
                    Ok(match column.kind {
                        Kind::Int(_) => row.try_get::<_, Option<i64>>(index)?.map(Value::Int),
                        Kind::Bool => row
                            .try_get::<_, Option<bool>>(index)?
                            .map(|flag| Value::Int(i64::from(flag))),
                        Kind::Bytes(_) => {
                            row.try_get::<_, Option<Vec<u8>>>(index)?.map(Value::Bytes)
                        }
                        Kind::Text => row.try_get::<_, Option<String>>(index)?.map(Value::Text),
                    }
                    .unwrap_or(Value::Null))
                })
                .collect::<Result<Vec<_>, postgres::Error>>()?;
            table.check(&values)?;
            out.push(values);
        }
        tables.push(out);
    }
    Ok(Dump(tables))
}

/// Insert every row of `dump` into an initialized, empty Hub database.
/// `hub` already holds the origin that initialization bound, which the
/// caller compares with the source's through the digests.
pub fn write(tx: &mut Transaction<'_>, dump: &Dump) -> Result<(), Error> {
    for (table, rows) in TABLES.iter().zip(&dump.0) {
        if table.name == "hub" {
            continue;
        }
        let placeholders: Vec<_> = (1..=table.columns.len()).map(|n| format!("${n}")).collect();
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({})",
            table.name,
            table.select_list(),
            placeholders.join(", ")
        );
        let statement = tx.prepare(&sql)?;
        for row in rows {
            table.check(row)?;
            let params: Vec<Box<dyn ToSql + Sync>> = row
                .iter()
                .zip(table.columns)
                .map(|(value, column)| -> Box<dyn ToSql + Sync> {
                    match (value, column.kind) {
                        (Value::Null, Kind::Int(_)) => Box::new(None::<i64>),
                        (Value::Null, Kind::Bool) => Box::new(None::<bool>),
                        (Value::Null, Kind::Bytes(_)) => Box::new(None::<Vec<u8>>),
                        (Value::Null, Kind::Text) => Box::new(None::<String>),
                        (Value::Int(int), Kind::Bool) => Box::new(*int != 0),
                        (Value::Int(int), _) => Box::new(*int),
                        (Value::Bytes(bytes), _) => Box::new(bytes.clone()),
                        (Value::Text(text), _) => Box::new(text.clone()),
                    }
                })
                .collect();
            let params: Vec<&(dyn ToSql + Sync)> = params.iter().map(Box::as_ref).collect();
            tx.execute(&statement, &params)?;
        }
    }
    Ok(())
}

/// Audit every collection that `tx` holds through the Hub core.
pub fn audit(
    tx: &mut Transaction<'_>,
    dump: &Dump,
    max_records: u32,
) -> Result<Vec<(Hash, Audit)>, Error> {
    audit::collections(dump, max_records, |id| {
        pg::within(tx, |storage| Ok(hub::audit(storage, id))).unwrap_or(Err(AuditError::Storage))
    })
}
