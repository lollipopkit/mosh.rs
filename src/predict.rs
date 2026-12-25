use std::collections::{BTreeMap, VecDeque};

/// Controls when local echo predictions are displayed in the terminal overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PredictionMode {
    /// Never display speculative local echo.
    Never,
    /// Show predictions when latency or unacknowledged echo delay warrants it.
    #[default]
    Adaptive,
    /// Always display predictions for eligible printable input.
    Always,
}

/// A single speculative character cell to overlay on top of the terminal grid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredictedCell {
    /// 0-based viewport row.
    pub row: u16,
    /// 0-based column.
    pub col: u16,
    /// Predicted Unicode scalar value (or `' '` for a predicted backspace erasure).
    pub ch: char,
    /// Whether the renderer should draw an underline to indicate tentative status.
    pub underline: bool,
}

/// Immutable overlay snapshot intended for terminal renderers (such as `xterm`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PredictionOverlay {
    /// Predicted cells to draw above the authoritative terminal buffer (deduplicated per cell).
    pub cells: Vec<PredictedCell>,
    /// Predicted cursor position `(row, col)` when predictions are active.
    pub cursor: Option<(u16, u16)>,
}

impl PredictionOverlay {
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty() && self.cursor.is_none()
    }
}

/// Authoritative terminal cursor and viewport state supplied by the host renderer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalCursorState {
    pub row: u16,
    pub col: u16,
    pub cols: u16,
    pub rows: u16,
    pub in_alt_screen: bool,
}

impl Default for TerminalCursorState {
    fn default() -> Self {
        Self {
            row: 0,
            col: 0,
            cols: 80,
            rows: 24,
            in_alt_screen: false,
        }
    }
}

/// Latency threshold (SRTT ms) above which `Adaptive` mode displays predictions immediately.
const ADAPTIVE_SRTT_THRESHOLD_MS: u32 = 30;
/// Delay threshold (ms) after which unconfirmed input becomes visible in `Adaptive` mode.
const ADAPTIVE_DISPLAY_DELAY_MS: u64 = 50;
/// Delay threshold (ms) after which tentative predictions receive an underline cue.
const UNDERLINE_DELAY_MS: u64 = 100;
/// Cap on simultaneously tracked speculative entries.
const MAX_PENDING_PREDICTIONS: usize = 256;

#[derive(Debug, Clone)]
struct PendingEntry {
    state_num: u64,
    sent_ms: u64,
    output_epoch: u64,
    row: u16,
    col: u16,
    ch: char,
    is_backspace: bool,
}

/// Persistent VT escape-sequence parser across `HostBytes` chunks.
///
/// Tracks alternate screen transitions (`DECSET/DECRST 47/1047/1049`, `ESC c`) and accurately
/// distinguishes visible text from escape/control payloads without re-matching old bytes.
#[derive(Debug, Default)]
struct VtScanner {
    state: VtState,
    csi_private: bool,
    csi_params: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum VtState {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    Csi,
    Osc,
    OscEsc,
    Dcs,
    DcsEsc,
}

#[derive(Debug, Default)]
struct ScanReport {
    saw_visible_text: bool,
    saw_newline: bool,
    alt_screen_changed: Option<bool>,
}

impl VtScanner {
    fn feed(&mut self, bytes: &[u8]) -> ScanReport {
        let mut report = ScanReport::default();
        for &b in bytes {
            match self.state {
                VtState::Ground => match b {
                    0x1B => self.state = VtState::Escape,
                    b'\r' | b'\n' => report.saw_newline = true,
                    0x20..=0x7E | 0x80..=0xFF => report.saw_visible_text = true,
                    _ => {}
                },
                VtState::Escape => match b {
                    b'[' => {
                        self.state = VtState::Csi;
                        self.csi_private = false;
                        self.csi_params.clear();
                    }
                    b']' => self.state = VtState::Osc,
                    b'P' | b'^' | b'_' => self.state = VtState::Dcs,
                    b'c' => {
                        // RIS (Full Reset) exits alternate screen.
                        report.alt_screen_changed = Some(false);
                        self.state = VtState::Ground;
                    }
                    0x20..=0x2F => self.state = VtState::EscapeIntermediate,
                    _ => self.state = VtState::Ground,
                },
                VtState::EscapeIntermediate => {
                    if !(0x20..=0x2F).contains(&b) {
                        self.state = VtState::Ground;
                    }
                }
                VtState::Csi => match b {
                    b'?' if self.csi_params.is_empty() && !self.csi_private => {
                        self.csi_private = true;
                    }
                    0x30..=0x3F => {
                        if self.csi_params.len() < 64 {
                            self.csi_params.push(b);
                        }
                    }
                    0x20..=0x2F => {}
                    0x40..=0x7E => {
                        if self.csi_private && (b == b'h' || b == b'l') {
                            let enter = b == b'h';
                            if let Ok(param_str) = std::str::from_utf8(&self.csi_params) {
                                for token in param_str.split(';') {
                                    if matches!(token, "47" | "1047" | "1049") {
                                        report.alt_screen_changed = Some(enter);
                                    }
                                }
                            }
                        }
                        self.csi_private = false;
                        self.csi_params.clear();
                        self.state = VtState::Ground;
                    }
                    0x1B => self.state = VtState::Escape,
                    _ => {
                        self.csi_private = false;
                        self.csi_params.clear();
                        self.state = VtState::Ground;
                    }
                },
                VtState::Osc => match b {
                    0x07 => self.state = VtState::Ground,
                    0x1B => self.state = VtState::OscEsc,
                    _ => {}
                },
                VtState::OscEsc => {
                    if b == b'\\' {
                        self.state = VtState::Ground;
                    } else if b != 0x1B {
                        self.state = VtState::Osc;
                    }
                }
                VtState::Dcs => {
                    if b == 0x1B {
                        self.state = VtState::DcsEsc;
                    }
                }
                VtState::DcsEsc => {
                    if b == b'\\' {
                        self.state = VtState::Ground;
                    } else if b != 0x1B {
                        self.state = VtState::Dcs;
                    }
                }
            }
        }
        report
    }
}

/// Clean-room local echo prediction engine.
///
/// Tracks tentative single-line printable keystrokes and backspaces against server
/// `EchoAck` state numbers without mutating the authoritative terminal buffer.
/// Automatically backs off in alternate-screen applications, on control sequences,
/// on terminal resizes, at the right margin, and during password / no-echo prompts.
#[derive(Debug)]
pub struct PredictionEngine {
    mode: PredictionMode,
    terminal: TerminalCursorState,
    pending: VecDeque<PendingEntry>,
    /// Logical predicted cursor `(row, col)`, where `col` may equal `cols` right after filling the last column.
    predicted_cursor: Option<(u16, u16)>,
    confirmed_state: u64,
    /// Suppresses prediction after a confirmed printable keystroke produced no echo (e.g., password).
    no_echo_suppressed: bool,
    /// Monotonic counter bumped whenever visible host text arrives, used to verify whether
    /// any echo arrived after a given keystroke was queued.
    host_output_epoch: u64,
    vt_scanner: VtScanner,
}

impl PredictionEngine {
    pub fn new(mode: PredictionMode, cols: u16, rows: u16) -> Self {
        Self {
            mode,
            terminal: TerminalCursorState {
                row: 0,
                col: 0,
                cols: cols.max(1),
                rows: rows.max(1),
                in_alt_screen: false,
            },
            pending: VecDeque::new(),
            predicted_cursor: None,
            confirmed_state: 0,
            no_echo_suppressed: false,
            host_output_epoch: 0,
            vt_scanner: VtScanner::default(),
        }
    }

    pub fn mode(&self) -> PredictionMode {
        self.mode
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub fn set_mode(&mut self, mode: PredictionMode) {
        self.mode = mode;
        if mode == PredictionMode::Never {
            self.reset_predictions();
        }
    }

    /// Updates the authoritative cursor and alt-screen state from the terminal renderer.
    pub fn sync_terminal(&mut self, mut state: TerminalCursorState) {
        state.cols = state.cols.max(1);
        state.rows = state.rows.max(1);
        let prev = self.terminal;
        let resized = state.cols != prev.cols || state.rows != prev.rows;

        let unexpected_cursor_jump = if let Some((pred_row, pred_col)) = self.predicted_cursor {
            let min_col = prev.col.min(pred_col);
            let max_col = prev.col.max(pred_col);
            state.row != pred_row || state.col < min_col || state.col > max_col
        } else {
            false
        };

        self.terminal = state;
        if state.in_alt_screen || resized || unexpected_cursor_jump {
            self.reset_predictions();
        }
    }

    pub fn on_resize(&mut self, cols: u16, rows: u16) {
        self.terminal.cols = cols.max(1);
        self.terminal.rows = rows.max(1);
        self.reset_predictions();
    }

    /// Records outgoing user keystrokes associated with SSP `state_num`.
    pub fn on_user_input(&mut self, state_num: u64, bytes: &[u8], now_ms: u64) {
        if self.mode == PredictionMode::Never || self.terminal.in_alt_screen {
            return;
        }

        // Enter, Ctrl-C, or Ctrl-D ends password / no-echo suppression for the next prompt.
        if bytes
            .iter()
            .any(|&b| matches!(b, b'\r' | b'\n' | 0x03 | 0x04))
        {
            self.no_echo_suppressed = false;
            self.reset_predictions();
            return;
        }

        if self.no_echo_suppressed {
            return;
        }

        if bytes == [0x7F] || bytes == [0x08] {
            self.predict_backspace(state_num, now_ms);
            return;
        }

        // Reject control bytes, escape sequences, and multi-line pastes.
        let Ok(text) = std::str::from_utf8(bytes) else {
            self.reset_predictions();
            return;
        };
        if text.is_empty() || text.chars().any(|c| !is_safe_ascii_printable(c)) {
            self.reset_predictions();
            return;
        }

        for ch in text.chars() {
            if self.pending.len() >= MAX_PENDING_PREDICTIONS {
                break;
            }
            let (row, col) = self.current_predicted_cursor();
            // Do not speculate past the right margin; line wrapping differs by shell/mode.
            if col >= self.terminal.cols {
                self.reset_predictions();
                return;
            }
            self.pending.push_back(PendingEntry {
                state_num,
                sent_ms: now_ms,
                output_epoch: self.host_output_epoch,
                row,
                col,
                ch,
                is_backspace: false,
            });
            self.predicted_cursor = Some((row, col + 1));
        }
    }

    /// Inspects incoming server `HostBytes` for alt-screen toggles and visible echo confirmation.
    pub fn on_host_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let report = self.vt_scanner.feed(bytes);
        if let Some(in_alt) = report.alt_screen_changed {
            self.terminal.in_alt_screen = in_alt;
        }
        if self.terminal.in_alt_screen {
            self.reset_predictions();
            return;
        }

        if report.saw_newline {
            self.no_echo_suppressed = false;
        }
        if report.saw_visible_text {
            self.host_output_epoch = self.host_output_epoch.wrapping_add(1);
        }
    }

    /// Reconciles pending predictions when `mosh-server` confirms `echo_ack_num`.
    pub fn on_echo_ack(&mut self, echo_ack_num: u64) {
        if echo_ack_num <= self.confirmed_state {
            return;
        }
        self.confirmed_state = echo_ack_num;

        let mut silent_printable = false;
        while let Some(front) = self.pending.front() {
            if front.state_num <= echo_ack_num {
                if !front.is_backspace && front.output_epoch == self.host_output_epoch {
                    silent_printable = true;
                }
                self.pending.pop_front();
            } else {
                break;
            }
        }

        // If the server confirmed printable keystrokes without emitting any visible text since
        // they were sent, assume echo is disabled (e.g., password entry) and suppress predictions.
        if silent_printable {
            self.no_echo_suppressed = true;
            self.reset_predictions();
        }

        if self.pending.is_empty() {
            self.predicted_cursor = None;
        }
    }

    /// Produces the current deduplicated overlay snapshot for rendering.
    pub fn overlay(&self, now_ms: u64, srtt_ms: Option<u32>) -> PredictionOverlay {
        if self.mode == PredictionMode::Never
            || self.terminal.in_alt_screen
            || self.no_echo_suppressed
            || self.pending.is_empty()
        {
            return PredictionOverlay::default();
        }

        let oldest_age_ms = self
            .pending
            .front()
            .map(|e| now_ms.saturating_sub(e.sent_ms))
            .unwrap_or(0);

        let visible = match self.mode {
            PredictionMode::Never => false,
            PredictionMode::Always => true,
            PredictionMode::Adaptive => {
                srtt_ms.is_some_and(|rtt| rtt >= ADAPTIVE_SRTT_THRESHOLD_MS)
                    || oldest_age_ms >= ADAPTIVE_DISPLAY_DELAY_MS
            }
        };

        if !visible {
            return PredictionOverlay::default();
        }

        let show_underline = self.mode == PredictionMode::Always
            || oldest_age_ms >= UNDERLINE_DELAY_MS
            || srtt_ms.is_some_and(|rtt| rtt >= UNDERLINE_DELAY_MS as u32);

        // Deduplicate by `(row, col)` keeping the newest speculative write (e.g. char then backspace).
        let mut by_pos: BTreeMap<(u16, u16), PredictedCell> = BTreeMap::new();
        for entry in &self.pending {
            by_pos.insert(
                (entry.row, entry.col),
                PredictedCell {
                    row: entry.row,
                    col: entry.col,
                    ch: entry.ch,
                    underline: show_underline && !entry.is_backspace,
                },
            );
        }

        let cursor = self
            .predicted_cursor
            .map(|(r, c)| (r, c.min(self.terminal.cols.saturating_sub(1))));

        PredictionOverlay {
            cells: by_pos.into_values().collect(),
            cursor,
        }
    }

    /// Clears all tentative predictions while preserving mode and terminal dimensions.
    pub fn reset_predictions(&mut self) {
        self.pending.clear();
        self.predicted_cursor = None;
    }

    fn current_predicted_cursor(&self) -> (u16, u16) {
        self.predicted_cursor
            .unwrap_or((self.terminal.row, self.terminal.col))
    }

    fn predict_backspace(&mut self, state_num: u64, now_ms: u64) {
        let (row, col) = self.current_predicted_cursor();
        if col == 0 || self.pending.len() >= MAX_PENDING_PREDICTIONS {
            self.reset_predictions();
            return;
        }
        let target_col = col - 1;
        // Record the backspace with its own `state_num` so earlier characters do not flash back
        // between `EchoAck(char_state)` and `EchoAck(backspace_state)`.
        self.pending.push_back(PendingEntry {
            state_num,
            sent_ms: now_ms,
            output_epoch: self.host_output_epoch,
            row,
            col: target_col,
            ch: ' ',
            is_backspace: true,
        });
        self.predicted_cursor = Some((row, target_col));
    }
}

#[inline]
fn is_safe_ascii_printable(ch: char) -> bool {
    // Restrict single-cell predictions to fixed 1-column printable ASCII so column math
    // never diverges from wcwidth across platforms.
    ch.is_ascii() && (0x20..=0x7E).contains(&(ch as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_prediction_shows_under_latency_and_clears_on_ack() {
        let mut engine = PredictionEngine::new(PredictionMode::Adaptive, 80, 24);
        engine.sync_terminal(TerminalCursorState {
            row: 2,
            col: 4,
            cols: 80,
            rows: 24,
            in_alt_screen: false,
        });

        engine.on_user_input(1, b"h", 100);
        engine.on_user_input(2, b"i", 110);

        assert!(engine.overlay(120, Some(10)).is_empty());

        let overlay = engine.overlay(120, Some(120));
        assert_eq!(overlay.cells.len(), 2);
        assert_eq!(overlay.cells[0].col, 4);
        assert_eq!(overlay.cells[0].ch, 'h');
        assert!(overlay.cells[0].underline);
        assert_eq!(overlay.cells[1].col, 5);
        assert_eq!(overlay.cells[1].ch, 'i');
        assert_eq!(overlay.cursor, Some((2, 6)));

        engine.on_host_bytes(b"hi");
        engine.on_echo_ack(2);
        assert!(engine.overlay(150, Some(120)).is_empty());
    }

    #[test]
    fn password_no_echo_suppresses_even_after_password_prompt_output() {
        let mut engine = PredictionEngine::new(PredictionMode::Always, 80, 24);
        // Server prints prompt before password input.
        engine.on_host_bytes(b"Password: ");

        // First password character arrives with silent EchoAck -> must immediately suppress!
        engine.on_user_input(1, b"s", 100);
        assert_eq!(engine.overlay(100, None).cells.len(), 1);
        engine.on_echo_ack(1);

        // Second character must be suppressed.
        engine.on_user_input(2, b"e", 120);
        assert!(engine.overlay(120, None).is_empty());

        // Ctrl-C cancels prompt and re-enables prediction.
        engine.on_user_input(3, &[0x03], 140);
        engine.on_user_input(4, b"l", 160);
        assert_eq!(engine.overlay(160, None).cells.len(), 1);
    }

    #[test]
    fn alt_screen_pauses_prediction_including_combined_params_and_no_rematch() {
        let mut engine = PredictionEngine::new(PredictionMode::Always, 80, 24);
        engine.on_host_bytes(b"hello\x1b[?10");
        engine.on_host_bytes(b"49;2004hworld");
        engine.on_user_input(1, b"j", 100);
        assert!(engine.overlay(100, None).is_empty());

        // Authoritative sync leaves alt screen; subsequent plain text must NOT re-trigger old escape.
        engine.sync_terminal(TerminalCursorState {
            row: 0,
            col: 0,
            cols: 80,
            rows: 24,
            in_alt_screen: false,
        });
        engine.on_host_bytes(b"ok");
        engine.on_user_input(2, b"k", 120);
        assert_eq!(engine.overlay(120, None).cells.len(), 1);
    }

    #[test]
    fn right_margin_stops_prediction_without_stacking_last_column() {
        let mut engine = PredictionEngine::new(PredictionMode::Always, 5, 24);
        engine.sync_terminal(TerminalCursorState {
            row: 0,
            col: 3,
            cols: 5,
            rows: 24,
            in_alt_screen: false,
        });
        engine.on_user_input(1, b"a", 100);
        engine.on_user_input(2, b"b", 110);
        assert_eq!(engine.overlay(110, None).cells.len(), 2);

        // Next char crosses right margin (col == 5 == cols) -> clears predictions cleanly.
        engine.on_user_input(3, b"c", 120);
        assert!(engine.overlay(120, None).is_empty());
    }

    #[test]
    fn backspace_deduplicates_cell_and_survives_partial_echo_ack() {
        let mut engine = PredictionEngine::new(PredictionMode::Always, 80, 24);
        engine.on_user_input(1, b"a", 100);
        engine.on_user_input(2, b"b", 110);
        engine.on_user_input(3, &[0x7F], 120);

        let overlay = engine.overlay(120, None);
        assert_eq!(overlay.cells.len(), 2);
        assert_eq!(overlay.cells[0].ch, 'a');
        assert_eq!(overlay.cells[1].col, 1);
        assert_eq!(overlay.cells[1].ch, ' ');
        assert!(!overlay.cells[1].underline);
        assert_eq!(overlay.cursor, Some((0, 1)));

        // Server acknowledges 'a' and 'b' before acknowledging backspace -> erased cell stays blank.
        engine.on_host_bytes(b"ab");
        engine.on_echo_ack(2);
        let overlay2 = engine.overlay(130, None);
        assert_eq!(overlay2.cells.len(), 1);
        assert_eq!(overlay2.cells[0].col, 1);
        assert_eq!(overlay2.cells[0].ch, ' ');

        // Server acknowledges backspace -> cleared completely.
        engine.on_echo_ack(3);
        assert!(engine.overlay(140, None).is_empty());
    }

    #[test]
    fn batched_echo_with_separate_echo_acks_does_not_suppress_predictions() {
        let mut engine = PredictionEngine::new(PredictionMode::Always, 80, 24);
        // Fast typing of two printable keys before echoes arrive.
        engine.on_user_input(2, b"a", 100);
        engine.on_user_input(3, b"b", 110);

        // Server echoes both keys together in one screen update with EchoAck(2),
        // then sends EchoAck(3) with 0 HostBytes because the screen already shows "ab".
        engine.on_host_bytes(b"ab");
        engine.on_echo_ack(2);
        engine.on_echo_ack(3);

        // Predictions must remain active for subsequent typing.
        engine.on_user_input(4, b"c", 130);
        let overlay = engine.overlay(130, None);
        assert_eq!(overlay.cells.len(), 1);
        assert_eq!(overlay.cells[0].ch, 'c');
    }

    #[test]
    fn password_prompt_still_suppresses_with_multiple_queued_keys() {
        let mut engine = PredictionEngine::new(PredictionMode::Always, 80, 24);
        engine.on_host_bytes(b"Password: ");

        engine.on_user_input(2, b"s", 100);
        engine.on_user_input(3, b"e", 110);

        // Silent EchoAck(2) for 's' must suppress remaining and future predictions.
        engine.on_echo_ack(2);
        assert!(engine.overlay(120, None).is_empty());

        engine.on_user_input(4, b"c", 130);
        assert!(engine.overlay(130, None).is_empty());
    }
}
