use crate::config::{AuditConfig, PolicyConfig};
use crate::model::AuditRecord;
use crate::policy::evaluate_policy;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use tokio::sync::{mpsc, oneshot};
use tracing::warn;

enum AuditJob {
    Line(Vec<u8>),
    Flush(oneshot::Sender<io::Result<()>>),
}

pub(crate) struct AuditSlot<'a>(mpsc::Permit<'a, AuditJob>);

impl AuditSlot<'_> {
    pub(crate) fn submit(self, record: AuditRecord) -> io::Result<()> {
        let mut line = serde_json::to_vec(&record).map_err(io::Error::other)?;
        line.push(b'\n');
        self.0.send(AuditJob::Line(line));
        Ok(())
    }
}

fn append_line(path: &Path, line: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Reopen for log rotation. A previous writer may have left the final
    // record (or part of it) without a terminating newline.
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    if file.metadata()?.len() != 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        if last[0] != b'\n' {
            file.write_all(b"\n")?;
        }
    }
    file.write_all(line)
}

fn writer_stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "audit writer stopped")
}

#[derive(Clone)]
pub struct AuditLogger {
    tx: Option<mpsc::Sender<AuditJob>>,
    include_subject: bool,
}

impl AuditLogger {
    pub fn spawn(cfg: &AuditConfig) -> Self {
        if !cfg.enabled {
            return Self {
                tx: None,
                include_subject: false,
            };
        }

        let path = cfg.path.clone();
        let (tx, mut rx) = mpsc::channel(512);

        // Keep blocking file operations off the async executor. The worker
        // exits after the last sender is dropped and its queue is empty.
        std::thread::spawn(move || {
            let mut first_error = None;
            while let Some(job) = rx.blocking_recv() {
                match job {
                    AuditJob::Line(line) => {
                        if let Err(err) = append_line(&path, &line) {
                            warn!(error = %err, path = %path.display(), "audit log write failed");
                            first_error.get_or_insert(err);
                        }
                    }
                    AuditJob::Flush(done) => {
                        let _ = done.send(first_error.take().map_or(Ok(()), Err));
                    }
                }
            }
        });

        Self {
            tx: Some(tx),
            include_subject: cfg.include_subject,
        }
    }

    pub fn include_subject(&self) -> bool {
        self.include_subject
    }

    pub(crate) async fn reserve(&self) -> io::Result<Option<AuditSlot<'_>>> {
        let Some(tx) = &self.tx else {
            return Ok(None);
        };
        let permit = tx.reserve().await.map_err(|_| writer_stopped())?;
        Ok(Some(AuditSlot(permit)))
    }

    pub async fn log(&self, record: AuditRecord) -> io::Result<()> {
        if let Some(slot) = self.reserve().await? {
            slot.submit(record)?;
        }
        Ok(())
    }

    /// Wait for all earlier writes and report the first failure since the
    /// previous flush. This is a queue barrier, not an fsync.
    pub async fn flush(&self) -> io::Result<()> {
        let Some(tx) = &self.tx else {
            return Ok(());
        };
        let (done, ack) = oneshot::channel();
        tx.send(AuditJob::Flush(done))
            .await
            .map_err(|_| writer_stopped())?;
        ack.await.map_err(|_| writer_stopped())?
    }
}

#[derive(Debug, Default)]
pub struct ReplayReport {
    pub total_records: usize,
    pub parse_errors: usize,
    pub verdict_counts: BTreeMap<String, usize>,
    pub symbol_counts: BTreeMap<String, usize>,
    pub would_add_score_ge_8: usize,
    pub would_add_score_ge_4: usize,
    pub would_subtract_score: usize,
    pub agreed_with_existing_gpt_spam: usize,
    pub mammoth_spam_but_gpt_low: usize,
    pub gpt_spam_but_mammoth_clean: usize,
}

/// Offline replay engine: re-evaluate every logged shadow/production email against
/// an updated `PolicyConfig` in milliseconds without calling Mammoth-1 again!
pub fn replay_audit_log(path: &Path, policy: &PolicyConfig) -> std::io::Result<ReplayReport> {
    let file = fs::File::open(path)?;
    let reader = BufReader::new(file);
    let mut report = ReplayReport::default();

    let mut active_policy = policy.clone();
    active_policy.shadow_mode = false;

    // A torn UTF-8 sequence in a damaged line must not hide later records.
    for line in reader.split(b'\n') {
        let line = line?;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(rec) = serde_json::from_slice::<AuditRecord>(&line) else {
            report.parse_errors += 1;
            continue;
        };
        report.total_records += 1;

        let dec = evaluate_policy(&rec.signals, &rec.obfuscation, &active_policy);
        *report
            .verdict_counts
            .entry(dec.verdict.clone())
            .or_insert(0) += 1;

        let mut total_score = 0.0f64;
        for sym in &dec.symbols {
            *report.symbol_counts.entry(sym.name.clone()).or_insert(0) += 1;
            total_score += sym.active_score;
        }

        if total_score >= 8.0 {
            report.would_add_score_ge_8 += 1;
        } else if total_score >= 4.0 {
            report.would_add_score_ge_4 += 1;
        } else if total_score < 0.0 {
            report.would_subtract_score += 1;
        }

        if let Some(gpt_p) = rec.existing_gpt_probability {
            let mammoth_is_spam = total_score >= 4.0;
            let gpt_is_spam = gpt_p >= 0.70;
            match (mammoth_is_spam, gpt_is_spam) {
                (true, true) => report.agreed_with_existing_gpt_spam += 1,
                (true, false) => report.mammoth_spam_but_gpt_low += 1,
                (false, true) => report.gpt_spam_but_mammoth_clean += 1,
                (false, false) => {}
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BackendSource, SignalScores};

    fn record() -> AuditRecord {
        AuditRecord {
            ts: "2026-01-01T00:00:00Z".into(),
            queue_id: None,
            content_hash: "abc".into(),
            from_domain: None,
            subject: None,
            shadow_mode: true,
            cached: false,
            backend: BackendSource::Mammoth,
            latency_ms: 10,
            verdict: "ham".into(),
            signals: SignalScores {
                phishing: 0.0,
                scam_bec: 0.0,
                spam_bulk: 0.0,
                prompt_injection: 0.0,
                legit_transactional: 0.0,
                category: "personal_business".into(),
                category_probabilities: BTreeMap::new(),
            },
            obfuscation: Default::default(),
            symbols: vec![],
            rspamd_score: None,
            existing_gpt_probability: None,
        }
    }

    #[tokio::test]
    async fn full_queue_waits_for_capacity_and_reports_a_closed_writer() {
        let (tx, mut rx) = mpsc::channel(1);
        let logger = AuditLogger {
            tx: Some(tx),
            include_subject: false,
        };
        logger.log(record()).await.unwrap();
        let second = logger.log(record());
        tokio::pin!(second);
        tokio::select! {
            biased;
            result = &mut second => panic!("unexpected send result: {result:?}"),
            () = std::future::ready(()) => {}
        }
        assert!(matches!(rx.recv().await, Some(AuditJob::Line(_))));
        second.await.unwrap();
        assert!(matches!(rx.recv().await, Some(AuditJob::Line(_))));
        drop(rx);
        assert!(logger.log(record()).await.is_err());
        assert!(logger.flush().await.is_err());
    }

    #[tokio::test]
    async fn flush_includes_all_records_after_an_unterminated_line() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AuditConfig {
            enabled: true,
            path: dir.path().join("audit.jsonl"),
            include_subject: false,
        };
        fs::write(&cfg.path, serde_json::to_vec(&record()).unwrap()).unwrap();
        let logger = AuditLogger::spawn(&cfg);
        for _ in 0..513 {
            logger.log(record()).await.unwrap();
        }
        logger.flush().await.unwrap();
        let replay = replay_audit_log(&cfg.path, &PolicyConfig::default()).unwrap();
        assert_eq!((replay.total_records, replay.parse_errors), (514, 0));
        assert_eq!(fs::read_to_string(&cfg.path).unwrap().lines().count(), 514);

        fs::write(&cfg.path, b"{\"subject\":\"\xc3").unwrap();
        logger.log(record()).await.unwrap();
        logger.flush().await.unwrap();
        let replay = replay_audit_log(&cfg.path, &PolicyConfig::default()).unwrap();
        assert_eq!((replay.total_records, replay.parse_errors), (1, 1));
    }

    #[tokio::test]
    async fn flush_propagates_write_failures() {
        let dir = tempfile::tempdir().unwrap();
        let logger = AuditLogger::spawn(&AuditConfig {
            enabled: true,
            path: dir.path().to_owned(),
            include_subject: false,
        });
        logger.log(record()).await.unwrap();
        assert!(logger.flush().await.is_err());
    }
}
