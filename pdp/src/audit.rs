//! Append-only, hash-chained, signed audit log (JSON lines).
//!
//! Each line: `{"seq","ts_ms","kind","body","prev","hash","sig"}`.
//! `hash` = SHA-256 of the canonical JSON of `{seq, ts_ms, kind, body, prev}` (keys sorted);
//! `prev` = the previous line's hash; `sig` = Ed25519 signature over `hash`.
//! Changing, removing or reordering any line breaks the chain; `pdp audit-verify` finds where.
//!
//! Hardened option: `checkpoint` records anchor the chain head with an ECDSA P-256 signature made
//! by a cloud key service (see `checkpoint.rs`), so the signing key never leaves the HSM.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::Path,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

struct State {
    file: File,
    prev: String,
    seq: u64,
    /// Length of the file after the last complete record: a failed write is cut back to it.
    len: u64,
}

/// What `/healthz` reports about writing audit records.
#[derive(Debug, Clone, serde::Serialize)]
pub struct WriteStatus {
    /// The last write succeeded (true before the first write).
    pub ok: bool,
    /// Failed writes since the engine started.
    pub failures: u64,
    pub last_error: Option<String>,
    pub last_error_at_ms: Option<u64>,
}

/// What `/healthz` reports about KMS checkpoints.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct CheckpointStatus {
    pub signer: Option<String>,
    pub key_id: Option<String>,
    /// Highest record sequence covered by a KMS signature.
    pub anchored_upto: Option<u64>,
    pub last_at_ms: Option<u64>,
    pub last_error: Option<String>,
    /// Sequence of the last checkpoint record itself (nothing new to anchor while it is the head).
    #[serde(skip)]
    pub last_record_seq: Option<u64>,
}

pub struct AuditLog {
    state: Mutex<State>,
    key: Option<SigningKey>,
    checkpoint: Mutex<CheckpointStatus>,
    writes: Mutex<WriteStatus>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn entry_hash(seq: u64, ts_ms: u64, kind: &str, body: &Value, prev: &str) -> String {
    // serde_json::Map is a BTreeMap without the preserve_order feature: keys are sorted.
    let canonical = json!({ "seq": seq, "ts_ms": ts_ms, "kind": kind, "body": body, "prev": prev }).to_string();
    hex(&Sha256::digest(canonical.as_bytes()))
}

pub fn signing_key_from_b64(seed: &str) -> anyhow::Result<SigningKey> {
    let bytes: [u8; 32] = B64
        .decode(seed.trim())?
        .try_into()
        .map_err(|_| anyhow::anyhow!("audit key seed must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub fn public_key_b64(key: &SigningKey) -> String {
    B64.encode(key.verifying_key().to_bytes())
}

/// New random Ed25519 seed (base64url), for `pdp keygen`.
pub fn generate_seed() -> anyhow::Result<String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| anyhow::anyhow!("random: {e}"))?;
    Ok(B64.encode(seed))
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>, key: Option<SigningKey>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let (mut prev, mut seq) = (GENESIS.to_owned(), 0);
        let mut cp = CheckpointStatus::default();
        if path.exists() {
            for line in BufReader::new(File::open(path)?).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let v: Value = serde_json::from_str(&line)?;
                prev = v["hash"].as_str().unwrap_or_default().to_owned();
                seq = v["seq"].as_u64().unwrap_or(0);
                if v["kind"] == "checkpoint" {
                    cp.anchored_upto = v["body"]["upto_seq"].as_u64();
                    cp.last_record_seq = Some(seq);
                } else {
                    cp.last_record_seq = None;
                }
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            state: Mutex::new(State { file, prev, seq, len }),
            key,
            checkpoint: Mutex::new(cp),
            writes: Mutex::new(WriteStatus {
                ok: true,
                failures: 0,
                last_error: None,
                last_error_at_ms: None,
            }),
        })
    }

    /// A log on an already open, empty file. For tests: a read-only file makes every write fail,
    /// like a full disk.
    #[doc(hidden)]
    pub fn from_file(file: File, key: Option<SigningKey>) -> anyhow::Result<Self> {
        let len = file.metadata()?.len();
        anyhow::ensure!(len == 0, "from_file needs an empty file");
        Ok(Self {
            state: Mutex::new(State {
                file,
                prev: GENESIS.to_owned(),
                seq: 0,
                len,
            }),
            key,
            checkpoint: Mutex::new(CheckpointStatus::default()),
            writes: Mutex::new(WriteStatus {
                ok: true,
                failures: 0,
                last_error: None,
                last_error_at_ms: None,
            }),
        })
    }

    /// Sequence and hash of the last record (0 and GENESIS when empty).
    pub fn head(&self) -> anyhow::Result<(u64, String)> {
        let st = self.state.lock().map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        Ok((st.seq, st.prev.clone()))
    }

    pub fn checkpoint_status(&self) -> Option<CheckpointStatus> {
        let cp = self.checkpoint.lock().ok()?;
        cp.signer.as_ref().map(|_| cp.clone())
    }

    pub fn last_checkpoint_record_seq(&self) -> Option<u64> {
        self.checkpoint.lock().ok()?.last_record_seq
    }

    pub fn write_status(&self) -> Option<WriteStatus> {
        self.writes.lock().ok().map(|w| w.clone())
    }

    pub fn update_checkpoint_status(&self, f: impl FnOnce(&mut CheckpointStatus)) {
        if let Ok(mut cp) = self.checkpoint.lock() {
            f(&mut cp);
        }
    }

    /// Append one record; returns its hash.
    pub fn append(&self, kind: &str, body: Value) -> anyhow::Result<String> {
        Ok(self.append_seq(kind, body)?.1)
    }

    /// Append one record; returns its sequence and hash. A failed write leaves the file as it was
    /// (a partly written line is cut off) and is counted in [`AuditLog::write_status`].
    pub fn append_seq(&self, kind: &str, body: Value) -> anyhow::Result<(u64, String)> {
        let result = self.try_append(kind, body);
        if let Ok(mut w) = self.writes.lock() {
            match &result {
                Ok(_) => w.ok = true,
                Err(e) => {
                    w.ok = false;
                    w.failures += 1;
                    w.last_error = Some(e.to_string());
                    w.last_error_at_ms = Some(now_ms());
                }
            }
        }
        if result.is_err() {
            crate::otel::audit_write_failed();
        }
        result
    }

    fn try_append(&self, kind: &str, body: Value) -> anyhow::Result<(u64, String)> {
        let ts_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
        let mut st = self.state.lock().map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let seq = st.seq + 1;
        let hash = entry_hash(seq, ts_ms, kind, &body, &st.prev);
        let mut line = json!({ "seq": seq, "ts_ms": ts_ms, "kind": kind, "body": body, "prev": st.prev, "hash": hash });
        if let Some(k) = &self.key {
            line["sig"] = json!(B64.encode(k.sign(hash.as_bytes()).to_bytes()));
        }
        let bytes = format!("{line}\n").into_bytes();
        if let Err(e) = st.file.write_all(&bytes).and_then(|_| st.file.flush()) {
            // Disk full mid-line: drop the partial line so the chain stays verifiable.
            let len = st.len;
            let _ = st.file.set_len(len);
            return Err(e.into());
        }
        st.len += bytes.len() as u64;
        st.prev = hash.clone();
        st.seq = seq;
        Ok((seq, hash))
    }
}

/// Result of a successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub records: u64,
    /// Checkpoints whose KMS signature verified (0 unless a checkpoint key was given).
    pub checkpoints: u64,
    /// Highest record covered by a verified checkpoint.
    pub anchored_upto: u64,
    /// Records (other than checkpoints) written after the last verified checkpoint.
    pub unanchored: u64,
}

/// Verify a whole log. Returns the number of records, or the first problem found.
pub fn verify_file(path: impl AsRef<Path>, pubkey_b64: Option<&str>) -> Result<u64, String> {
    verify_file_with(path, pubkey_b64, None).map(|r| r.records)
}

/// Verify a whole log, and with `checkpoint_key_pem` every KMS checkpoint signature and that each
/// checkpoint names the real hash of the record it anchors.
pub fn verify_file_with(
    path: impl AsRef<Path>,
    pubkey_b64: Option<&str>,
    checkpoint_key_pem: Option<&str>,
) -> Result<VerifyReport, String> {
    let cp_key = checkpoint_key_pem
        .map(crate::checkpoint::verifying_key_from_pem)
        .transpose()
        .map_err(|e| format!("checkpoint key: {e}"))?;
    // Hashes of records not yet covered by a verified checkpoint.
    let mut pending: std::collections::BTreeMap<u64, (String, bool)> = Default::default();
    let (mut checkpoints, mut anchored_upto) = (0u64, 0u64);
    let key = match pubkey_b64 {
        Some(k) => {
            let bytes: [u8; 32] = B64
                .decode(k.trim())
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("public key must be 32 bytes base64url")?;
            Some(VerifyingKey::from_bytes(&bytes).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    let file = File::open(path).map_err(|e| e.to_string())?;
    let (mut prev, mut expected_seq) = (GENESIS.to_owned(), 1u64);
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let n = i + 1;
        let v: Value = serde_json::from_str(&line).map_err(|e| format!("line {n}: not JSON: {e}"))?;
        let seq = v["seq"].as_u64().ok_or(format!("line {n}: no seq"))?;
        if seq != expected_seq {
            return Err(format!(
                "line {n}: expected seq {expected_seq}, found {seq} (record missing or reordered)"
            ));
        }
        if v["prev"].as_str() != Some(prev.as_str()) {
            return Err(format!("line {n}: chain broken (prev does not match line {})", n - 1));
        }
        let hash = entry_hash(
            seq,
            v["ts_ms"].as_u64().unwrap_or(0),
            v["kind"].as_str().unwrap_or(""),
            &v["body"],
            &prev,
        );
        if v["hash"].as_str() != Some(hash.as_str()) {
            return Err(format!("line {n}: content was modified (hash mismatch)"));
        }
        if let Some(k) = &key {
            let sig: [u8; 64] = v["sig"]
                .as_str()
                .and_then(|s| B64.decode(s).ok())
                .and_then(|b| b.try_into().ok())
                .ok_or(format!("line {n}: missing or malformed signature"))?;
            k.verify(hash.as_bytes(), &Signature::from_bytes(&sig))
                .map_err(|_| format!("line {n}: signature does not verify"))?;
        }
        if let (Some(k), Some("checkpoint")) = (&cp_key, v["kind"].as_str()) {
            let b = &v["body"];
            let upto = b["upto_seq"]
                .as_u64()
                .ok_or(format!("line {n}: checkpoint without upto_seq"))?;
            let head = b["head"].as_str().ok_or(format!("line {n}: checkpoint without head"))?;
            if pending.get(&upto).map(|p| p.0.as_str()) != Some(head) {
                return Err(format!("line {n}: checkpoint names a hash that is not record {upto}"));
            }
            let sig = b["sig"]
                .as_str()
                .and_then(|s| B64.decode(s).ok())
                .ok_or(format!("line {n}: checkpoint signature malformed"))?;
            crate::checkpoint::verify(k, upto, head, &sig)
                .map_err(|_| format!("line {n}: checkpoint signature does not verify with the KMS key"))?;
            checkpoints += 1;
            anchored_upto = anchored_upto.max(upto);
            pending = pending.split_off(&(upto + 1));
        }
        if cp_key.is_some() {
            pending.insert(seq, (hash.clone(), v["kind"] == "checkpoint"));
        }
        prev = hash;
        expected_seq += 1;
    }
    Ok(VerifyReport {
        records: expected_seq - 1,
        checkpoints,
        anchored_upto,
        unanchored: pending.values().filter(|p| !p.1).count() as u64,
    })
}
