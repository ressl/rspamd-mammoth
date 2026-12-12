use crate::config::PolicyConfig;
use crate::model::{ObfuscationTelemetry, SignalScores, SymbolHit};

pub const SYM_PHISHING: &str = "MAMMOTH_PHISHING";
pub const SYM_SCAM_BEC: &str = "MAMMOTH_SCAM_BEC";
pub const SYM_SPAM_BULK: &str = "MAMMOTH_SPAM_BULK";
pub const SYM_PROMPT_INJ: &str = "MAMMOTH_PROMPT_INJ";
pub const SYM_LEGIT_TX: &str = "MAMMOTH_LEGIT_TX";
pub const SYM_NEWSLETTER: &str = "MAMMOTH_NEWSLETTER";
pub const SYM_UNCERTAIN: &str = "MAMMOTH_UNCERTAIN";
pub const SYM_OBFUSCATION: &str = "MAMMOTH_OBFUSCATION";

#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub verdict: String,
    pub symbols: Vec<SymbolHit>,
    pub summary: String,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn scale_weight(base_weight: f64, prob: f64, threshold: f64) -> f64 {
    // Scale gently from 0.70x at threshold up to 1.00x at prob=1.0 so higher
    // calibrated certainty produces proportionally stronger Rspamd scores.
    let frac = if threshold == 1.0 {
        // A hit at this threshold is already at full confidence.
        1.0
    } else {
        ((prob - threshold) / (1.0 - threshold)).clamp(0.0, 1.0)
    };
    round2(base_weight * (0.70 + 0.30 * frac))
}

fn make_hit(
    name: &str,
    active_score: f64,
    probability: f64,
    option: impl FnOnce(f64) -> String,
    shadow_mode: bool,
) -> SymbolHit {
    let probability = round2(probability);
    SymbolHit {
        name: name.to_string(),
        score: if shadow_mode { 0.0 } else { active_score },
        active_score,
        probability,
        option: option(probability),
    }
}

pub fn evaluate_policy(
    signals: &SignalScores,
    obf: &ObfuscationTelemetry,
    cfg: &PolicyConfig,
) -> PolicyDecision {
    let mut symbols = Vec::new();
    let mut malicious_hit = false;
    let with_category = |p: f64| format!("p={p:.2};cat={}", signals.category);

    if signals.phishing >= cfg.phishing_threshold {
        malicious_hit = true;
        let w = scale_weight(
            cfg.phishing_weight,
            signals.phishing,
            cfg.phishing_threshold,
        );
        symbols.push(make_hit(
            SYM_PHISHING,
            w,
            signals.phishing,
            with_category,
            cfg.shadow_mode,
        ));
    }

    if signals.scam_bec >= cfg.scam_bec_threshold {
        malicious_hit = true;
        let w = scale_weight(
            cfg.scam_bec_weight,
            signals.scam_bec,
            cfg.scam_bec_threshold,
        );
        symbols.push(make_hit(
            SYM_SCAM_BEC,
            w,
            signals.scam_bec,
            with_category,
            cfg.shadow_mode,
        ));
    }

    if signals.spam_bulk >= cfg.spam_bulk_threshold {
        malicious_hit = true;
        let w = scale_weight(
            cfg.spam_bulk_weight,
            signals.spam_bulk,
            cfg.spam_bulk_threshold,
        );
        symbols.push(make_hit(
            SYM_SPAM_BULK,
            w,
            signals.spam_bulk,
            with_category,
            cfg.shadow_mode,
        ));
    }

    if signals.prompt_injection >= cfg.prompt_injection_threshold {
        malicious_hit = true;
        let w = scale_weight(
            cfg.prompt_injection_weight,
            signals.prompt_injection,
            cfg.prompt_injection_threshold,
        );
        symbols.push(make_hit(
            SYM_PROMPT_INJ,
            w,
            signals.prompt_injection,
            |p| format!("p={p:.2}"),
            cfg.shadow_mode,
        ));
    }

    let obf_total = obf.zero_width_chars + obf.bidi_override_chars;
    if obf_total >= cfg.obfuscation_min_chars
        || obf.bidi_override_chars > 0
        || obf.mixed_script_in_subject_or_from
    {
        let active_w = if malicious_hit { 2.0 } else { 0.5 };
        symbols.push(make_hit(
            SYM_OBFUSCATION,
            active_w,
            1.0,
            |_| {
                format!(
                    "zw={};bidi={};mix={}",
                    obf.zero_width_chars,
                    obf.bidi_override_chars,
                    obf.mixed_script_in_subject_or_from
                )
            },
            cfg.shadow_mode,
        ));
    }

    let newsletter_prob = signals
        .category_probabilities
        .get("newsletter")
        .copied()
        .map(|p| p.clamp(0.0, 1.0));
    if !malicious_hit
        && (signals.category == "newsletter"
            || newsletter_prob.is_some_and(|p| p >= cfg.newsletter_threshold))
    {
        symbols.push(make_hit(
            SYM_NEWSLETTER,
            0.0,
            newsletter_prob.unwrap_or(0.0),
            |p| match newsletter_prob {
                Some(_) => format!("cat=newsletter;p={p:.2}"),
                None => "cat=newsletter".to_owned(),
            },
            cfg.shadow_mode,
        ));
    }

    // Protective transactional score ONLY fires if NO malicious signal crossed threshold.
    if !malicious_hit && signals.legit_transactional >= cfg.legit_tx_threshold {
        let w = scale_weight(
            cfg.legit_tx_weight,
            signals.legit_transactional,
            cfg.legit_tx_threshold,
        );
        symbols.push(make_hit(
            SYM_LEGIT_TX,
            w,
            signals.legit_transactional,
            with_category,
            cfg.shadow_mode,
        ));
    }

    let max_malicious = signals
        .phishing
        .max(signals.scam_bec)
        .max(signals.spam_bulk)
        .max(signals.prompt_injection);

    if !malicious_hit && max_malicious >= cfg.uncertain_low && max_malicious < cfg.uncertain_high {
        symbols.push(make_hit(
            SYM_UNCERTAIN,
            0.0,
            max_malicious,
            |p| format!("max_mal={p:.2};cat={}", signals.category),
            cfg.shadow_mode,
        ));
    }

    let verdict = if signals.phishing >= cfg.phishing_threshold {
        "phishing"
    } else if signals.scam_bec >= cfg.scam_bec_threshold {
        "scam_bec"
    } else if signals.prompt_injection >= cfg.prompt_injection_threshold {
        "prompt_injection"
    } else if signals.spam_bulk >= cfg.spam_bulk_threshold {
        "spam_bulk"
    } else if signals.legit_transactional >= cfg.legit_tx_threshold {
        "legit_transactional"
    } else if signals.category == "newsletter" {
        "newsletter"
    } else if max_malicious >= cfg.uncertain_low {
        "uncertain"
    } else {
        "ham"
    }
    .to_string();

    let summary = format!(
        "verdict={verdict} cat={} phish={:.2} bec={:.2} spam={:.2} inj={:.2} legit={:.2}{}",
        signals.category,
        round2(signals.phishing),
        round2(signals.scam_bec),
        round2(signals.spam_bulk),
        round2(signals.prompt_injection),
        round2(signals.legit_transactional),
        if cfg.shadow_mode { " [shadow]" } else { "" }
    );

    PolicyDecision {
        verdict,
        symbols,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn weights_reach_full_strength_even_for_high_thresholds() {
        for threshold in [0.65, 0.95, 0.99, 1.0] {
            assert_eq!(scale_weight(10.0, 1.0, threshold), 10.0);
            assert_eq!(scale_weight(-2.5, 1.0, threshold), -2.5);
        }
        assert_eq!(scale_weight(10.0, 0.99, 0.99), 7.0);
        assert_eq!(scale_weight(10.0, 0.995, 0.99), 8.5);
    }

    #[test]
    fn newsletter_reports_only_the_probability_actually_supplied() {
        let mut signals = SignalScores {
            phishing: 0.0,
            scam_bec: 0.0,
            spam_bulk: 0.0,
            prompt_injection: 0.0,
            legit_transactional: 0.0,
            category: "newsletter".into(),
            category_probabilities: BTreeMap::new(),
        };
        let evaluate = |s: &SignalScores| {
            evaluate_policy(
                s,
                &ObfuscationTelemetry::default(),
                &PolicyConfig::default(),
            )
            .symbols
            .into_iter()
            .find(|sym| sym.name == SYM_NEWSLETTER)
            .unwrap()
        };
        let missing = evaluate(&signals);
        assert_eq!(missing.probability, 0.0);
        assert_eq!(missing.option, "cat=newsletter");
        signals
            .category_probabilities
            .insert("newsletter".into(), 0.0);
        assert_eq!(evaluate(&signals).option, "cat=newsletter;p=0.00");
        signals
            .category_probabilities
            .insert("newsletter".into(), 0.72);
        let measured = evaluate(&signals);
        assert_eq!(measured.probability, 0.72);
        assert_eq!(measured.option, "cat=newsletter;p=0.72");
    }

    #[test]
    fn display_rounding_agrees_across_fields_without_changing_thresholds() {
        let signals = SignalScores {
            phishing: 0.625,
            scam_bec: 0.0,
            spam_bulk: 0.0,
            prompt_injection: 0.0,
            legit_transactional: 0.0,
            category: "personal_business".into(),
            category_probabilities: BTreeMap::new(),
        };
        let cfg = PolicyConfig {
            phishing_threshold: 0.63,
            ..Default::default()
        };
        let decision = evaluate_policy(&signals, &ObfuscationTelemetry::default(), &cfg);
        assert_eq!(decision.verdict, "uncertain");
        assert_eq!(decision.symbols[0].probability, 0.63);
        assert_eq!(
            decision.symbols[0].option,
            "max_mal=0.63;cat=personal_business"
        );
        assert!(decision.summary.contains("phish=0.63 "));
    }

    #[test]
    fn shadow_mode_zeroes_scores_but_preserves_active_scores() {
        let signals = SignalScores {
            phishing: 0.95,
            scam_bec: 0.20,
            spam_bulk: 0.80,
            prompt_injection: 0.05,
            legit_transactional: 0.01,
            category: "phishing".into(),
            category_probabilities: BTreeMap::new(),
        };
        let cfg = PolicyConfig {
            shadow_mode: true,
            ..Default::default()
        };
        let dec = evaluate_policy(&signals, &ObfuscationTelemetry::default(), &cfg);
        assert_eq!(dec.verdict, "phishing");
        assert!(dec.symbols.iter().all(|s| s.score == 0.0));
        let phish = dec.symbols.iter().find(|s| s.name == SYM_PHISHING).unwrap();
        assert!(phish.active_score >= 9.0);
    }

    #[test]
    fn active_mode_emits_negative_score_for_legit_transactional_only_when_clean() {
        let signals = SignalScores {
            phishing: 0.02,
            scam_bec: 0.01,
            spam_bulk: 0.03,
            prompt_injection: 0.01,
            legit_transactional: 0.96,
            category: "transactional".into(),
            category_probabilities: BTreeMap::new(),
        };
        let cfg = PolicyConfig {
            shadow_mode: false,
            ..Default::default()
        };
        let dec = evaluate_policy(&signals, &ObfuscationTelemetry::default(), &cfg);
        assert_eq!(dec.verdict, "legit_transactional");
        let tx = dec.symbols.iter().find(|s| s.name == SYM_LEGIT_TX).unwrap();
        assert!(tx.score < 0.0);
    }

    #[test]
    fn malicious_signal_blocks_protective_legit_credit() {
        let signals = SignalScores {
            phishing: 0.90,
            scam_bec: 0.10,
            spam_bulk: 0.20,
            prompt_injection: 0.05,
            legit_transactional: 0.92,
            category: "phishing".into(),
            category_probabilities: BTreeMap::new(),
        };
        let cfg = PolicyConfig {
            shadow_mode: false,
            ..Default::default()
        };
        let dec = evaluate_policy(&signals, &ObfuscationTelemetry::default(), &cfg);
        assert!(dec.symbols.iter().all(|s| s.name != SYM_LEGIT_TX));
    }
}
