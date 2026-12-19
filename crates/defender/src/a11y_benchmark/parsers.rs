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

/// Parse one `DELBOT-Mouse` trajectory file (`resolution:W,H` header followed by
/// `time_ms,state,x,y` rows) into a [`BehaviorSummary`].
///
/// `mouse.coalesced_ratio` is cleared to `0.0` because DELBOT records raw
/// `mousemove`/`mousedown` coordinates without `getCoalescedEvents()`.
pub fn parse_delbot_session(text: &str) -> Result<BehaviorSummary, ParseError> {
    let mut recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
    let mut base_ms: Option<f64> = None;
    let mut last_ms = 0.0_f64;
    let mut parsed_rows = 0usize;

    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("resolution:") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if cols.len() < 4 {
            continue;
        }
        let (Ok(ts), Ok(x), Ok(y)) = (
            cols[0].parse::<f64>(),
            cols[2].parse::<f64>(),
            cols[3].parse::<f64>(),
        ) else {
            continue;
        };
        if !ts.is_finite() || !x.is_finite() || !y.is_finite() {
            continue;
        }
        let origin = *base_ms.get_or_insert(ts);
        let time_ms = (ts - origin).max(0.0).max(last_ms);
        last_ms = time_ms;
        parsed_rows += 1;

        let state = cols[1];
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
        return Err(ParseError("no usable rows in DELBOT session".into()));
    }
    let mut summary = recorder
        .summary(last_ms)
        .map_err(|e| ParseError(e.into()))?;
    summary.mouse.coalesced_ratio = 0.0;
    Ok(summary)
}

/// Parse one PhysioNet `neuroQWERTY` MIT-CSXPD keystroke CSV
/// (`"key",hold_time_s,release_time_s,press_time_s`) following `nqDataLoader.py`:
/// skips `"mouse..."` tokens, negative/epoch timestamps, hold durations >= 5s,
/// and non-monotonic press times, feeding exact real key-down and key-up timings
/// into [`Recorder`].
pub fn parse_neuroqwerty_csv(csv: &str) -> Result<BehaviorSummary, ParseError> {
    let mut recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
    let mut base_s: Option<f64> = None;
    let mut last_press_s = 0.0_f64;
    let mut last_event_ms = 0.0_f64;
    let mut token = 1u32;
    let mut count = 0usize;

    for raw in csv.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields = parse_csv_row(trimmed);
        if fields.len() < 4 {
            continue;
        }
        let key_name = fields[0].trim().to_ascii_lowercase();
        if key_name.starts_with("mouse") {
            continue;
        }
        let (Ok(hold_s), Ok(release_s), Ok(press_s)) = (
            fields[1].trim().parse::<f64>(),
            fields[2].trim().parse::<f64>(),
            fields[3].trim().parse::<f64>(),
        ) else {
            continue;
        };
        if !hold_s.is_finite()
            || !release_s.is_finite()
            || !press_s.is_finite()
            || press_s <= 0.0
            || release_s <= 0.0
            || !(0.0..5.0).contains(&hold_s)
        {
            continue;
        }
        if count > 0 && press_s < last_press_s {
            continue;
        }
        let origin = *base_s.get_or_insert(press_s);
        let down_ms = ((press_s - origin) * 1000.0).max(0.0);
        let up_ms = (down_ms + hold_s * 1000.0).max(down_ms);
        last_press_s = press_s;
        last_event_ms = last_event_ms.max(up_ms);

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
        token = token.wrapping_add(1).max(1);
        count += 1;
    }

    if count == 0 {
        return Err(ParseError("no usable rows in neuroQWERTY CSV".into()));
    }
    recorder
        .summary(last_event_ms)
        .map_err(|e| ParseError(e.into()))
}

/// Parsed clinical labels from a PhysioNet `Tappy` user metadata file (`User_<ID>.txt`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TappyUserMetadata {
    /// True when `Parkinsons: True`.
    pub parkinsons: bool,
    /// True when `Tremors: True`.
    pub tremors: bool,
    /// Self-reported motor impact level (`Mild`, `Medium`, `Severe`, etc.).
    pub impact: String,
}

impl TappyUserMetadata {
    /// Map participant clinical labels to a [`BenchmarkCohort`].
    pub fn cohort(&self) -> BenchmarkCohort {
        if self.parkinsons || self.tremors {
            BenchmarkCohort::AtypicalMotor
        } else {
            BenchmarkCohort::Keyboard
        }
    }
}

/// Parse one PhysioNet `Tappy` user metadata file (`Key: Value` lines).
pub fn parse_tappy_user_metadata(text: &str) -> TappyUserMetadata {
    let mut meta = TappyUserMetadata::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "parkinsons" => meta.parkinsons = val.eq_ignore_ascii_case("true"),
            "tremors" => meta.tremors = val.eq_ignore_ascii_case("true"),
            "impact" => meta.impact = val.to_owned(),
            _ => {}
        }
    }
    meta
}

/// Parse one PhysioNet `Tappy` tab-delimited keystroke log
/// (`UserKey\tDate\tHH:MM:SS.mmm\tHand\tHoldMs\tDirection\tLatencyMs\tFlightMs`)
/// into a [`BehaviorSummary`] using measured hold and latency timings.
pub fn parse_tappy_keystroke_log(tsv: &str) -> Result<BehaviorSummary, ParseError> {
    let mut recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
    let mut cursor_ms = 0.0_f64;
    let mut last_event_ms = 0.0_f64;
    let mut token = 1u32;
    let mut count = 0usize;

    for raw in tsv.lines() {
        if count >= humanymous_collector::behavior::MAX_SAMPLES {
            break;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').map(str::trim).collect();
        if cols.len() < 8 {
            continue;
        }
        let (Ok(hold_ms), Ok(latency_ms)) = (cols[4].parse::<f64>(), cols[6].parse::<f64>()) else {
            continue;
        };
        if !hold_ms.is_finite()
            || !latency_ms.is_finite()
            || !(0.0..5000.0).contains(&hold_ms)
            || !(0.0..10_000.0).contains(&latency_ms)
        {
            continue;
        }
        if count > 0 {
            cursor_ms += latency_ms.max(1.0);
        }
        let down_ms = cursor_ms;
        let up_ms = down_ms + hold_ms;
        last_event_ms = last_event_ms.max(up_ms);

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
        token = token.wrapping_add(1).max(1);
        count += 1;
    }

    if count == 0 {
        return Err(ParseError("no usable rows in Tappy keystroke log".into()));
    }
    recorder
        .summary(last_event_ms)
        .map_err(|e| ParseError(e.into()))
}

/// Construct a deterministic assistive pointer summary matching the firmware
/// constants of `third_party/a11y-research/single-switch-mouse/SingleSwitchMouseControl.ino`
/// (`MOUSE_SPEED = 1`, `LOOP_INTERVAL = 7ms`, `DIR_CHANGE_TIME = 300ms`,
/// `LEFT_CLICK_TIME = 2000ms`): axis-aligned horizontal + vertical scan followed
/// by a dwell-triggered click.
pub fn single_switch_mouse_summary() -> Result<BehaviorSummary, ParseError> {
    let mut recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
    let mut t = 0.0_f64;
    let mut x = 200.0_f64;
    let mut y = 200.0_f64;

    // Segment 1: RIGHT scan at 1 px per 7 ms (80 steps).
    for _ in 0..80 {
        t += 7.0;
        x += 1.0;
        recorder
            .pointer_move(PointerSample { x, y, time_ms: t }, t, t, 1.0, true)
            .map_err(|e| ParseError(e.into()))?;
    }
    // Direction-change switch dwell (300 ms).
    t += 300.0;
    // Segment 2: DOWN scan at 1 px per 7 ms (60 steps).
    for _ in 0..60 {
        t += 7.0;
        y += 1.0;
        recorder
            .pointer_move(PointerSample { x, y, time_ms: t }, t, t, 1.0, true)
            .map_err(|e| ParseError(e.into()))?;
    }
    // Left-click hold trigger (2000 ms).
    t += 2000.0;
    recorder
        .pointer_down(t, t, true)
        .map_err(|e| ParseError(e.into()))?;

    let mut summary = recorder
        .summary(t + 100.0)
        .map_err(|e| ParseError(e.into()))?;
    summary.mouse.coalesced_ratio = 0.0;
    Ok(summary)
}

/// Parse an Aalto 136M Keystrokes TSV export
/// (`PARTICIPANT_ID\tTEST_SECTION_ID\tSENTENCE\tUSER_INPUT\tKEYSTROKE_ID\tPRESS_TIME\tRELEASE_TIME\tLETTER\tKEYCODE`)
/// into a [`BehaviorSummary`] using exact millisecond press and release timestamps.
pub fn parse_aalto_keystroke_tsv(tsv: &str) -> Result<BehaviorSummary, ParseError> {
    let mut lines = tsv.lines().filter(|l| !l.trim().is_empty());
    let header = lines
        .next()
        .ok_or_else(|| ParseError("empty Aalto keystroke TSV".into()))?;
    let cols: Vec<&str> = header.split('\t').map(str::trim).collect();
    let press_idx = cols
        .iter()
        .position(|c| c.eq_ignore_ascii_case("PRESS_TIME"))
        .ok_or_else(|| ParseError("missing PRESS_TIME column in Aalto TSV".into()))?;
    let release_idx = cols
        .iter()
        .position(|c| c.eq_ignore_ascii_case("RELEASE_TIME"))
        .ok_or_else(|| ParseError("missing RELEASE_TIME column in Aalto TSV".into()))?;

    let mut recorder = Recorder::new(0.0).map_err(|e| ParseError(e.into()))?;
    let mut base_ms: Option<f64> = None;
    let mut last_down_ms = 0.0_f64;
    let mut last_event_ms = 0.0_f64;
    let mut token = 1u32;
    let mut count = 0usize;

    for raw in lines {
        if count >= humanymous_collector::behavior::MAX_SAMPLES {
            break;
        }
        let fields: Vec<&str> = raw.split('\t').map(str::trim).collect();
        if fields.len() <= press_idx.max(release_idx) {
            continue;
        }
        let (Ok(press_raw), Ok(release_raw)) = (
            fields[press_idx].parse::<f64>(),
            fields[release_idx].parse::<f64>(),
        ) else {
            continue;
        };
        if !press_raw.is_finite()
            || !release_raw.is_finite()
            || release_raw < press_raw
            || (release_raw - press_raw) > 5000.0
        {
            continue;
        }
        let origin = *base_ms.get_or_insert(press_raw);
        let down_ms = (press_raw - origin).max(0.0).max(last_down_ms);
        let dwell_ms = (release_raw - press_raw).max(0.0);
        let up_ms = down_ms + dwell_ms;
        last_down_ms = down_ms;
        last_event_ms = last_event_ms.max(up_ms);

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
        token = token.wrapping_add(1).max(1);
        count += 1;
    }

    if count == 0 {
        return Err(ParseError("no usable rows in Aalto keystroke TSV".into()));
    }
    recorder
        .summary(last_event_ms)
        .map_err(|e| ParseError(e.into()))
}
