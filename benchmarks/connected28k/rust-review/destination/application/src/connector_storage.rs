//! Test-only native counterpart of scripts/local_history_sqlite.py.
//! Caller-owned private paths only; no hostile-path, provisioning or anchor proof.
#![cfg(test)]
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior};
use std::{fs::OpenOptions, path::Path, time::Duration};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Clone, Copy)]
pub enum Slot {
    Primary,
    Watermark,
}
impl Slot {
    fn name(self) -> &'static str {
        match self {
            Self::Primary => "inclusion.json",
            Self::Watermark => ".inclusion.json.watermark",
        }
    }
}
pub struct History {
    db: Connection,
    failed: bool,
}
pub struct OwnedTransaction<'tx, 'db> {
    tx: &'tx Transaction<'db>,
}
impl OwnedTransaction<'_, '_> {
    pub fn read(&self, slot: Slot) -> Result<Option<Vec<u8>>> {
        Ok(self
            .tx
            .query_row(
                "SELECT value FROM values_store WHERE name=?1",
                [slot.name()],
                |r| r.get(0),
            )
            .optional()?)
    }
    pub fn replace(&self, slot: Slot, value: &[u8]) -> Result<()> {
        self.tx.execute("INSERT INTO values_store(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value", (slot.name(), value))?;
        Ok(())
    }
}
// Panic or uncertain COMMIT cannot silently restore access on a caught unwind.
struct FailureGuard<'a> {
    failed: &'a mut bool,
    confirmed: bool,
}
impl Drop for FailureGuard<'_> {
    fn drop(&mut self) {
        if !self.confirmed {
            *self.failed = true;
        }
    }
}
impl History {
    pub fn create(path: &Path) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(path)?);
        // Failed bootstrap files remain for inspection, never implicitly retried.
        let mut instance = Self::connect(path, true)?;
        instance.exclusive(|owned| {
            owned.tx.execute_batch(
                "CREATE TABLE values_store (name TEXT PRIMARY KEY, value BLOB NOT NULL)",
            )?;
            Ok(())
        })?;
        Ok(instance)
    }
    pub fn open(path: &Path) -> Result<Self> {
        Self::connect(path, false)
    }
    fn connect(path: &Path, bootstrap: bool) -> Result<Self> {
        // READ_WRITE without CREATE is essential for lost-state handling.
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(Duration::ZERO)?;
        db.pragma_update(None, "synchronous", "FULL")?;
        let sync: i64 = db.pragma_query_value(None, "synchronous", |r| r.get(0))?;
        if sync != 2 {
            return Err("FULL synchronization unavailable".into());
        }
        if bootstrap {
            db.pragma_update(None, "journal_mode", "WAL")?;
        }
        let mode: String = db.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
        if mode != "wal" {
            return Err("existing history is not WAL; migration is not implicit".into());
        }
        if !bootstrap {
            db.prepare("SELECT name, value FROM values_store LIMIT 0")?;
        }
        Ok(Self { db, failed: false })
    }
    pub fn exclusive<T>(
        &mut self,
        operation: impl FnOnce(&OwnedTransaction<'_, '_>) -> Result<T>,
    ) -> Result<T> {
        if self.failed {
            return Err("history uncertain; explicit recovery required".into());
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut guard = FailureGuard {
            failed: &mut self.failed,
            confirmed: false,
        };
        let result = operation(&OwnedTransaction { tx: &tx });
        match result {
            Ok(value) => {
                tx.commit()?;
                guard.confirmed = true;
                Ok(value)
            }
            Err(error) => {
                tx.rollback()?;
                guard.confirmed = true;
                Err(error)
            }
        }
    }
}

#[test]
fn sqlite_commit_error_latches_even_after_rollback() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE parent(id INTEGER PRIMARY KEY); CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)").unwrap();
    let mut history = History { db, failed: false };
    assert!(
        history
            .exclusive(|owned| {
                owned.tx.execute("INSERT INTO child VALUES(1)", [])?;
                Ok(())
            })
            .is_err()
    );
    assert!(history.failed);
    assert!(history.db.is_autocommit());
    assert!(history.exclusive(|_| Ok(())).is_err());
}

// Real SQLite SQLITE_FULL under a connection page quota; never fill the host disk.
#[test]
fn sqlite_full_preserves_both_durable_slots() {
    let root = crate::stage3_fixture::Root::new();
    let path = root.0.join("quota.db");
    let mut history = History::create(&path).unwrap();
    history
        .exclusive(|tx| {
            tx.replace(Slot::Primary, b"retained-state")?;
            tx.replace(Slot::Watermark, b"retained-floor")
        })
        .unwrap();
    let pages: i64 = history
        .db
        .pragma_query_value(None, "page_count", |r| r.get(0))
        .unwrap();
    history
        .db
        .pragma_update(None, "max_page_count", pages)
        .unwrap();
    let full = std::cell::Cell::new(false);
    let result = history.exclusive(|tx| {
        tx.replace(Slot::Watermark, b"uncommitted-floor")?;
        let result = tx.replace(Slot::Primary, &vec![42; 65536]);
        if let Err(error) = &result {
            if let Some(rusqlite::Error::SqliteFailure(code, _)) =
                error.downcast_ref::<rusqlite::Error>()
            {
                full.set(code.code == rusqlite::ErrorCode::DiskFull);
            }
        }
        result
    });
    assert!(
        full.get(),
        "must exercise SQLITE_FULL, not an injected error"
    );
    assert!(result.is_err());
    drop(history);
    let mut reopened = History::open(&path).unwrap();
    reopened
        .exclusive(|tx| {
            assert_eq!(
                tx.read(Slot::Primary)?.as_deref(),
                Some(b"retained-state".as_slice())
            );
            assert_eq!(
                tx.read(Slot::Watermark)?.as_deref(),
                Some(b"retained-floor".as_slice())
            );
            Ok(())
        })
        .unwrap();
}
