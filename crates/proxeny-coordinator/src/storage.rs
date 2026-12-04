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
    crypto::{
        MLDSA65_SEED_BYTES, Mldsa65SigningKey, digest, hash_value, public_key, sign_value, unhex,
    },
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
    if setting(&tx, "mldsa_seed")?.is_none() {
        set_setting(&tx, "mldsa_seed", &hex::encode(random_seed()?))?;
    }
    let has_checkpoint_mldsa: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('checkpoints') WHERE name = 'mldsa_sig')",
        [],
        |row| row.get(0),
    )?;
    if !has_checkpoint_mldsa {
        tx.execute_batch("ALTER TABLE checkpoints ADD COLUMN mldsa_sig TEXT")?;
    }
    let identity = Identity::load(&tx, deployment)?;
    backfill_checkpoint_mldsa(&tx, &identity)?;
    tx.commit()?;
    Ok(identity)
}

fn backfill_checkpoint_mldsa(tx: &Transaction<'_>, identity: &Identity) -> Result<()> {
    let pending: Vec<(i64, i64, String)> = {
        let mut stmt = tx.prepare(
            "SELECT epoch, sequence, envelope FROM checkpoints WHERE mldsa_sig IS NULL ORDER BY epoch, sequence",
        )?;
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (epoch, sequence, raw_envelope) in pending {
        let envelope: Value = serde_json::from_str(&raw_envelope)?;
        let payload = envelope
            .get(0)
            .context("stored checkpoint envelope missing payload")?;
        let mldsa_sig = identity.sign_mldsa(&tree::pq_checkpoint_payload(
            &identity.mldsa_public_key_hash,
            payload,
        ))?;
        tx.execute(
            "UPDATE checkpoints SET mldsa_sig = ? WHERE epoch = ? AND sequence = ?",
            params![mldsa_sig, epoch, sequence],
        )?;
    }
    Ok(())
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
    pub mldsa_public_key: String,
    pub mldsa_public_key_hash: String,
    pub pq_fingerprint: String,
    seed: SigningKey,
    mldsa_key: Mldsa65SigningKey,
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
        let raw_mldsa = setting(db, "mldsa_seed")?.context("missing coordinator mldsa seed")?;
        let mldsa_seed =
            unhex::<MLDSA65_SEED_BYTES>(&raw_mldsa).context("invalid coordinator mldsa seed")?;
        let mldsa_key = Mldsa65SigningKey::from_seed(&mldsa_seed);
        let mldsa_public_key = mldsa_key.public_key().to_owned();
        let mldsa_public_key_hash = mldsa_key.public_key_hash().to_owned();
        let pq_fingerprint = hash_value(&tree::pq_deployment_manifest(
            deployment,
            &public_key,
            &mldsa_public_key,
        ));
        Ok(Self {
            deployment: deployment.to_owned(),
            public_key,
            fingerprint,
            mldsa_public_key,
            mldsa_public_key_hash,
            pq_fingerprint,
            seed,
            mldsa_key,
        })
    }

    pub(crate) fn sign_mldsa(&self, value: &Value) -> Result<String> {
        let rnd = random_seed()?;
        Ok(self.mldsa_key.sign_value(value, &rnd)?)
    }

    // FIPS 204 deterministic signing keeps GET /manifest responses byte-identical for HTTP ETag 304 caching.
    pub(crate) fn sign_mldsa_deterministic(&self, value: &Value) -> Result<String> {
        Ok(self.mldsa_key.sign_value(value, &[0; 32])?)
    }

    pub(crate) fn pq_key_binding_signature(&self) -> String {
        sign_value(
            &self.seed,
            &tree::pq_key_binding_payload(
                &self.deployment,
                &self.fingerprint,
                &self.pq_fingerprint,
            ),
        )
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
