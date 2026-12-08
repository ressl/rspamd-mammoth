use crate::config::{AuditConfig, PolicyConfig};
use crate::model::AuditRecord;
use crate::policy::evaluate_policy;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use tokio::sync::mpsc;
use tracing::warn;

#[derive(Clone)]
pub struct AuditLogger {
    tx: Option<mpsc::Sender<AuditRecord>>,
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
        let (tx, mut rx) = mpsc::channel::<AuditRecord>(512);

        tokio::spawn(async move {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            while let Some(rec) = rx.recv().await {
                if let Ok(line) = serde_json::to_string(&rec) {
                    let write_res = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                        .and_then(|mut f| writeln!(f, "{line}"));
                    if let Err(err) = write_res {
                        warn!(error = %err, path = %path.display(), "audit log write failed");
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

    pub fn log(&self, record: AuditRecord) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(record);
        }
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

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(rec) = serde_json::from_str::<AuditRecord>(trimmed) else {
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
