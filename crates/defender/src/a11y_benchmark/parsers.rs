//! Pure-Rust parsers converting public mouse, keystroke, and atypical-motor
//! datasets into [`BehaviorSummary`] via [`humanymous_collector::behavior::Recorder`].

use super::BenchmarkCohort;
use humanymous_collector::behavior::{KeySample, PointerSample, Recorder};
use humanymous_core::signals::report::BehaviorSummary;
use std::fmt;

/// Deterministic failure returned when an input dataset record is malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "a11y benchmark parse error: {}", self.0)
    }
}

impl std::error::Error for ParseError {}

/// Parsed UCSF Parkinson's remote assessment participant session.
#[derive(Debug, Clone)]
pub struct UcsfSession {
    /// Participant session identifier from `Session_ID`.
    pub session_id: String,
    /// Upstream clinical label (`pd`, `suspectedpd`, `nonpd`).
    pub status: String,
    /// Assigned benchmark cohort (`AtypicalMotor` for `pd`/`suspectedpd`, `Keyboard` for `nonpd`).
    pub cohort: BenchmarkCohort,
    /// Reduced behavioral summary emitted by the production collector reducer.
    pub behavior: BehaviorSummary,
}

/// Parse one Balabit Mouse Dynamics Challenge session file
/// (`record timestamp,client timestamp,button,state,x,y`) into a [`BehaviorSummary`].
///
/// Per `sot:root/a11y-offline-benchmark`, `mouse.coalesced_ratio` is cleared to
/// `0.0` (unobserved) because OS/RDP mouse logs lack browser `getCoalescedEvents()`.
pub fn parse_balabit_session(csv: &str) -> Result<BehaviorSummary, ParseError> {
    let mut lines = csv.lines().filter(|l| !l.trim().is_empty());
    let header = lines
        .next()
        .ok_or_else(|| ParseError("empty balabit session".into()))?;
    if !header.to_ascii_lowercase().contains("timestamp") {
        return Err(ParseError("missing balabit CSV header".into()));
    }

    let mut recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
    let mut base_s: Option<f64> = None;
    let mut last_ms = 0.0_f64;
    let mut parsed_rows = 0usize;

    for raw in lines {
        let cols: Vec<&str> = raw.split(',').map(str::trim).collect();
        if cols.len() < 6 {
            continue;
        }
        let Ok(record_s) = cols[0].parse::<f64>() else {
            continue;
        };
        let client_s = cols[1].parse::<f64>().unwrap_or(record_s);
        let t_s = if client_s.is_finite() && client_s >= 0.0 {
            client_s
        } else if record_s.is_finite() && record_s >= 0.0 {
            record_s
        } else {
            continue;
        };
        let Ok(x) = cols[4].parse::<f64>() else {
            continue;
        };
        let Ok(y) = cols[5].parse::<f64>() else {
            continue;
        };
        if !x.is_finite() || !y.is_finite() {
            continue;
        }
        let origin = *base_s.get_or_insert(t_s);
        let candidate_ms = ((t_s - origin) * 1000.0).max(0.0);
        let time_ms = candidate_ms.max(last_ms);
        last_ms = time_ms;
        parsed_rows += 1;

        let state = cols[3];
        if state.eq_ignore_ascii_case("Move") || state.eq_ignore_ascii_case("Drag") {
            let sample = PointerSample { x, y, time_ms };
            recorder
                .pointer_move(sample, time_ms, time_ms, 1.0, true)
                .map_err(|e| ParseError(e.into()))?;
        } else if state.eq_ignore_ascii_case("Pressed") {
            recorder
                .pointer_down(time_ms, time_ms, true)
                .map_err(|e| ParseError(e.into()))?;
        }
    }

    if parsed_rows == 0 {
        return Err(ParseError("no usable rows in balabit session".into()));
    }

    let mut summary = recorder
        .summary(last_ms)
        .map_err(|e| ParseError(e.into()))?;
    // Non-browser OS/RDP log: coalesced sub-event count is unobserved.
    summary.mouse.coalesced_ratio = 0.0;
    Ok(summary)
}

/// Parse one raw SapiMouse CSV (`timestamp,button,state,x,y`) into a [`BehaviorSummary`].
pub fn parse_sapimouse_raw_session(csv: &str) -> Result<BehaviorSummary, ParseError> {
    let mut lines = csv.lines().filter(|l| !l.trim().is_empty());
    let first = lines
        .next()
        .ok_or_else(|| ParseError("empty sapimouse session".into()))?;
    let has_header = first.to_ascii_lowercase().contains("timestamp");
    let rows: Vec<&str> = if has_header {
        lines.collect()
    } else {
        std::iter::once(first).chain(lines).collect()
    };

    let mut recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
    let mut base_t: Option<f64> = None;
    let mut last_ms = 0.0_f64;
    let mut parsed_rows = 0usize;

    for raw in rows {
        let cols: Vec<&str> = raw.split(',').map(str::trim).collect();
        if cols.len() < 5 {
            continue;
        }
        let Ok(ts) = cols[0].parse::<f64>() else {
            continue;
        };
        let Ok(x) = cols[3].parse::<f64>() else {
            continue;
        };
        let Ok(y) = cols[4].parse::<f64>() else {
            continue;
        };
        if !ts.is_finite() || !x.is_finite() || !y.is_finite() {
            continue;
        }
        let origin = *base_t.get_or_insert(ts);
        // SapiMouse raw timestamps are milliseconds; handle small fractional second values safely.
        let delta = (ts - origin).max(0.0);
        let time_ms = delta.max(last_ms);
        last_ms = time_ms;
        parsed_rows += 1;

        let state = cols[2];
        if state.eq_ignore_ascii_case("Move") || state.eq_ignore_ascii_case("Drag") {
            recorder
                .pointer_move(PointerSample { x, y, time_ms }, time_ms, time_ms, 1.0, true)
                .map_err(|e| ParseError(e.into()))?;
        } else if state.eq_ignore_ascii_case("Pressed") {
            recorder
                .pointer_down(time_ms, time_ms, true)
                .map_err(|e| ParseError(e.into()))?;
        }
    }

    if parsed_rows == 0 {
        return Err(ParseError("no usable rows in sapimouse session".into()));
    }
    let mut summary = recorder
        .summary(last_ms)
        .map_err(|e| ParseError(e.into()))?;
    summary.mouse.coalesced_ratio = 0.0;
    Ok(summary)
}

/// Parse an RFC-4180 CSV line supporting quoted fields and escaped `""` quotes.
fn parse_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            fields.push(std::mem::take(&mut current));
        } else if ch != '\r' {
            current.push(ch);
        }
    }
    fields.push(current);
    fields
}

fn parse_json_ms_array(cell: &str) -> Vec<f64> {
    let trimmed = cell.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<f64>>(trimmed)
        .unwrap_or_default()
        .into_iter()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect()
}

/// Parse the UCSF Parkinson's remote assessment `01_raw_dataset.csv` into
/// per-participant [`UcsfSession`] records.
///
/// The dataset captures inter-keystroke intervals (`timestamps.round1..3`) across
/// 3 typing rounds without separate key-up hold timings; this parser preserves
/// that exact observation boundary without fabricating key-up hold durations.
pub fn parse_ucsf_raw_dataset(csv: &str) -> Result<Vec<UcsfSession>, ParseError> {
    let mut lines = csv.lines().filter(|l| !l.trim().is_empty());
    let header_line = lines
        .next()
        .ok_or_else(|| ParseError("empty UCSF raw dataset".into()))?;
    let headers = parse_csv_row(header_line);
    let idx = |name: &str| {
        headers
            .iter()
            .position(|h| h.trim() == name)
            .ok_or_else(|| ParseError(format!("missing UCSF column {name}")))
    };

    let session_col = idx("Session_ID")?;
    let status_col = idx("status")?;
    let ts1_col = idx("timestamps.round1")?;
    let ts2_col = idx("timestamps.round2")?;
    let ts3_col = idx("timestamps.round3")?;

    let mut sessions = Vec::new();
    for raw in lines {
        let fields = parse_csv_row(raw);
        if fields.len() <= status_col.max(ts3_col) {
            continue;
        }
        let session_id = fields[session_col].trim().to_owned();
        let status = fields[status_col].trim().to_ascii_lowercase();
        if session_id.is_empty() || status.is_empty() {
            continue;
        }
        let cohort = match status.as_str() {
            "pd" | "suspectedpd" => BenchmarkCohort::AtypicalMotor,
            "nonpd" => BenchmarkCohort::Keyboard,
            _ => continue,
        };

        let mut recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
        let mut cursor_ms = 0.0_f64;
        let mut token = 1u32;

        for (round_idx, col) in [ts1_col, ts2_col, ts3_col].into_iter().enumerate() {
            let intervals = parse_json_ms_array(&fields[col]);
            if round_idx > 0 && !intervals.is_empty() && cursor_ms > 0.0 {
                // Separate rounds with a natural 2s prompt transition pause.
                cursor_ms += 2000.0;
            }
            for delta in intervals {
                cursor_ms += delta.max(1.0);
                recorder
                    .key_down(
                        KeySample {
                            token,
                            time_ms: cursor_ms,
                        },
                        cursor_ms,
                        true,
                    )
                    .map_err(|e| ParseError(e.into()))?;
                token = token.wrapping_add(1).max(1);
            }
        }

        let summary = recorder
            .summary(cursor_ms)
            .map_err(|e| ParseError(e.into()))?;
        sessions.push(UcsfSession {
            session_id,
            status,
            cohort,
            behavior: summary,
        });
    }

    if sessions.is_empty() {
        return Err(ParseError("no usable rows in UCSF raw dataset".into()));
    }
    Ok(sessions)
}

/// Parse PhysioNet-style keystroke hold/flight CSV or TSV records
/// (`hold_ms,flight_ms`) into a [`BehaviorSummary`] with real dwell and flight timing.
pub fn parse_physionet_keystroke(text: &str) -> Result<BehaviorSummary, ParseError> {
    let mut recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
    let mut cursor_ms = 0.0_f64;
    let mut token = 1u32;
    let mut count = 0usize;

    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = if trimmed.contains('\t') {
            trimmed.split('\t').map(str::trim).collect()
        } else {
            trimmed.split(',').map(str::trim).collect()
        };
        if cols.len() < 2 {
            continue;
        }
        let (Ok(hold_ms), Ok(flight_ms)) = (cols[0].parse::<f64>(), cols[1].parse::<f64>()) else {
            // Skip header row.
            continue;
        };
        if !hold_ms.is_finite() || !flight_ms.is_finite() || hold_ms < 0.0 || flight_ms < 0.0 {
            continue;
        }
        let down_ms = cursor_ms;
        let up_ms = down_ms + hold_ms;
        recorder
            .key_down(
                KeySample {
                    token,
                    time_ms: down_ms,
                },
                down_ms,
                true,
            )
            .map_err(|e| ParseError(e.into()))?;
        recorder
            .key_up(KeySample {
                token,
                time_ms: up_ms,
            })
            .map_err(|e| ParseError(e.into()))?;
        cursor_ms = down_ms + flight_ms.max(hold_ms).max(1.0);
        token = token.wrapping_add(1).max(1);
        count += 1;
    }

    if count == 0 {
        return Err(ParseError("no usable keystroke rows".into()));
    }
    recorder
        .summary(cursor_ms)
        .map_err(|e| ParseError(e.into()))
}

/// Construct a zero-motor assistive session summary (screen reader / switch / voice)
/// with zero pointer movement and zero raw keystrokes over `duration_s` seconds.
pub fn zero_motor_summary(duration_s: f64) -> Result<BehaviorSummary, ParseError> {
    if !duration_s.is_finite() || duration_s < 0.0 {
        return Err(ParseError("invalid duration_s".into()));
    }
    let recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
    recorder
        .summary(duration_s * 1000.0)
        .map_err(|e| ParseError(e.into()))
}

/// Construct a synthetic browser bot summary (straight-line, constant-velocity,
/// `coalesced_ratio = 1.0`, untrusted events) used as a positive control.
pub fn synthetic_browser_bot_summary() -> Result<BehaviorSummary, ParseError> {
    let mut recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
    for step in 0..30 {
        let t = (step as f64) * 20.0;
        let x = 100.0 + (step as f64) * 20.0;
        let y = 200.0;
        recorder
            .pointer_move(PointerSample { x, y, time_ms: t }, t, t, 1.0, false)
            .map_err(|e| ParseError(e.into()))?;
    }
    recorder
        .pointer_down(600.0, 600.0, false)
        .map_err(|e| ParseError(e.into()))?;
    recorder.summary(650.0).map_err(|e| ParseError(e.into()))
}
