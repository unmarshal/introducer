mod community;
mod enrollment;

use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use proxeny_core::{
    crypto::{digest, hash_value, public_key, unhex},
    protocol::{self, AdminRequest, NonceState},
    tree,
};
use rand::{RngCore, rngs::OsRng};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::Value;

pub use community::ReadKind;
pub use enrollment::{active, mint_capacity};

pub type Clock = fn() -> Result<i64>;

pub fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

pub const fn utc_date(time: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(time, 0).expect("system UTC timestamp")
}

pub fn random_seed() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    OsRng.try_fill_bytes(&mut bytes)?;
    Ok(bytes)
}

pub fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON; PRAGMA cache_size = -16000; PRAGMA temp_store = MEMORY;")?;
    Ok(db)
}

pub fn immediate(db: &mut Connection) -> Result<Transaction<'_>> {
    Ok(db.transaction_with_behavior(TransactionBehavior::Immediate)?)
}

pub fn initialize(db: &mut Connection, deployment: &str) -> Result<Identity> {
    let tx = immediate(db)?;
    tx.execute_batch(include_str!("storage/schema.sql"))?;
    let has_persona_column: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('board_posts') WHERE name = 'persona_pk_hash')",
        [], |row| row.get(0),
    )?;
    if !has_persona_column {
        tx.execute_batch(
            "ALTER TABLE board_posts ADD COLUMN persona_pk_hash TEXT REFERENCES personas",
        )?;
    }
    for (name, definition) in [
        ("edit_pubkey_hash", "TEXT"),
        ("revision", "INTEGER NOT NULL DEFAULT 0"),
        ("updated_at", "INTEGER"),
    ] {
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('board_posts') WHERE name = ?)",
            [name],
            |row| row.get(0),
        )?;
        if !exists {
            tx.execute_batch(&format!(
                "ALTER TABLE board_posts ADD COLUMN {name} {definition}"
            ))?;
        }
    }
    migrate_edit_pubkey_hashes(&tx, "board_posts", "post_id")?;
    migrate_edit_pubkey_hashes(&tx, "board_comments", "comment_id")?;
    for table in ["responses", "mailbox"] {
        let has_delete_column: bool = tx.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name = 'delete_pubkey_hash')"
            ),
            [],
            |row| row.get(0),
        )?;
        if !has_delete_column {
            tx.execute_batch(&format!(
                "ALTER TABLE {table} ADD COLUMN delete_pubkey_hash TEXT"
            ))?;
        }
    }
    if setting(&tx, "deployment")?.is_none() {
        set_setting(&tx, "deployment", deployment)?;
        set_setting(&tx, "seed", &hex::encode(random_seed()?))?;
    }
    let identity = Identity::load(&tx, deployment)?;
    tx.commit()?;
    Ok(identity)
}

/// Idempotently migrates legacy raw `edit_pubkey` rows to P2PKH-style `edit_pubkey_hash`
/// and clears raw `edit_pubkey` values (which `PRAGMA secure_delete = ON` zeroes on disk).
fn migrate_edit_pubkey_hashes(tx: &Transaction<'_>, table: &str, id_column: &str) -> Result<()> {
    let has_hash_column: bool = tx.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name = 'edit_pubkey_hash')"
        ),
        [],
        |row| row.get(0),
    )?;
    if !has_hash_column {
        tx.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN edit_pubkey_hash TEXT"
        ))?;
    }
    let has_legacy_column: bool = tx.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name = 'edit_pubkey')"
        ),
        [],
        |row| row.get(0),
    )?;
    if !has_legacy_column {
        return Ok(());
    }
    let pending: Vec<(String, String)> = {
        let mut stmt = tx.prepare(&format!(
            "SELECT {id_column}, edit_pubkey FROM {table} WHERE edit_pubkey IS NOT NULL"
        ))?;
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (id, raw_key) in pending {
        let hash = unhex::<32>(&raw_key).map(|bytes| digest(&bytes));
        tx.execute(
            &format!(
                "UPDATE {table} SET edit_pubkey_hash = COALESCE(edit_pubkey_hash, ?), edit_pubkey = NULL WHERE {id_column} = ?"
            ),
            params![hash, id],
        )?;
    }
    Ok(())
}

pub struct Identity {
    pub deployment: String,
    pub public_key: String,
    pub fingerprint: String,
    seed: SigningKey,
}

impl Identity {
    pub fn load(db: &Connection, deployment: &str) -> Result<Self> {
        ensure!(
            setting(db, "deployment")?.as_deref() == Some(deployment),
            "Coordinator database deployment mismatch"
        );
        let raw = setting(db, "seed")?.context("missing coordinator seed")?;
        let seed = SigningKey::from_bytes(&unhex(&raw).context("invalid coordinator seed")?);
        let public_key = public_key(&seed);
        let fingerprint = hash_value(&tree::deployment_manifest(deployment, &public_key));
        Ok(Self {
            deployment: deployment.to_owned(),
            public_key,
            fingerprint,
            seed,
        })
    }
}

pub fn setting(db: &Connection, name: &str) -> Result<Option<String>> {
    Ok(db
        .query_row("SELECT value FROM settings WHERE name = ?", [name], |r| {
            r.get(0)
        })
        .optional()?)
}

pub fn set_setting(db: &Connection, name: &str, value: &str) -> Result<()> {
    db.execute(
        "INSERT INTO settings VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
        [name, value],
    )?;
    Ok(())
}

pub fn consume_nonce(
    db: &mut Connection,
    request: AdminRequest<'_>,
    key: &str,
    now: i64,
) -> Result<()> {
    let tx = immediate(db)?;
    let seen = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM admin_nonces WHERE scope = ? AND nonce = ? AND expires >= ?)",
        params![request.scope, request.nonce, now],
        |row| row.get(0),
    )?;
    let nonce_state = match seen {
        true => NonceState::Seen,
        false => NonceState::Fresh,
    };
    let expires = protocol::validate_signed_admin_request(request, key, now, nonce_state)?;
    tx.execute("DELETE FROM admin_nonces WHERE expires < ?", [now])?;
    tx.execute(
        "INSERT INTO admin_nonces VALUES (?, ?, ?)",
        params![request.scope, request.nonce, expires],
    )?;
    tx.commit()?;
    Ok(())
}

pub struct Community<'a> {
    pub db: &'a mut Connection,
    pub identity: &'a Identity,
    pub max_leaves: usize,
    pub clock: Clock,
}

pub struct PendingWrite<'a> {
    pub transaction: Transaction<'a>,
    pub response: Value,
    pub proof_at: Option<i64>,
}

impl PendingWrite<'_> {
    pub fn commit(self) -> Result<Value> {
        self.transaction.commit()?;
        Ok(self.response)
    }
}
