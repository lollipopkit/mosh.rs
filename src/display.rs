//! What a server state looks like on a terminal.

use std::borrow::Cow;
use std::num::NonZeroU16;
use std::sync::Arc;

use vt100::{Parser, Screen};

/// The most cells a side of a display has here, whatever size a server names.
const MAX_SIDE: NonZeroU16 = NonZeroU16::new(1000).unwrap();
/// The most cells a display holds across its grid, bounding memory across retained snapshots.
const MAX_CELLS: u32 = 100_000;

/// A server state as drawn, and what else its output has said.
///
/// The server sends the difference from a state it knows the client has, which
/// need not be the one on the terminal. Drawn on the display of that state it
/// gives the new one, and [`Display::since`] what the terminal is told then.
///
/// `mosh-server` leaves no margins set after an update and has no alternate
/// screen, which [`Screen::state_diff`] does not tell. Blinking and hidden text
/// is drawn as plain by it.
#[derive(Clone)]
pub(crate) struct Display {
    screen: Screen,
    extras: Extras,
}

/// Modes `mosh-server` sets and [`Screen`] does not know: reverse video, two
/// kinds of mouse reports, and focus reports. One left on after its program has
/// gone types those into the shell.
const OTHER_MODES: [u16; 4] = [5, 1001, 1004, 1015];

/// What stands for U+FFFD, a character of any other kind that is not in use:
/// [`Screen`] leaves that one out, and the rest of its line is a cell off.
const REPLACEMENT: char = '\u{10fffd}';

#[derive(Clone, Debug, PartialEq, Eq)]
struct Clipboard {
    selection: Arc<[u8]>,
    data: Arc<[u8]>,
}

/// What a terminal is told that is no part of its screen.
#[derive(Clone, Default)]
struct Extras {
    /// Bitmask of [`OTHER_MODES`] that are on (bit `i` corresponds to `OTHER_MODES[i]`).
    modes: u8,
    bells: u64,
    icon: Option<Arc<[u8]>>,
    title: Option<Arc<[u8]>>,
    clipboard: Option<Clipboard>,
}

impl vt100::Callbacks for Extras {
    fn audible_bell(&mut self, _: &mut Screen) {
        self.bells += 1;
    }

    fn set_window_icon_name(&mut self, _: &mut Screen, name: &[u8]) {
        self.icon = Some(restore_replacement(name));
    }

    fn set_window_title(&mut self, _: &mut Screen, title: &[u8]) {
        self.title = Some(restore_replacement(title));
    }

    fn copy_to_clipboard(&mut self, _: &mut Screen, selection: &[u8], data: &[u8]) {
        self.clipboard = Some(Clipboard {
            selection: restore_replacement(selection),
            data: restore_replacement(data),
        });
    }

    fn unhandled_csi(
        &mut self,
        _: &mut Screen,
        i1: Option<u8>,
        _: Option<u8>,
        params: &[&[u16]],
        c: char,
    ) {
        if i1 != Some(b'?') || !matches!(c, 'h' | 'l') {
            return;
        }
        for mode in params.iter().filter_map(|p| p.first()) {
            let Some(idx) = OTHER_MODES.iter().position(|m| m == mode) else {
                continue;
            };
            if c == 'h' {
                self.modes |= 1 << idx;
            } else {
                self.modes &= !(1 << idx);
            }
        }
    }

    /// A title with a `;` in it, which the parser takes for a separator.
    fn unhandled_osc(&mut self, _: &mut Screen, params: &[&[u8]]) {
        let [command, text @ ..] = params else {
            return;
        };
        if !matches!(*command, b"0" | b"1" | b"2") {
            return;
        }
        let restored = restore_replacement(&text.join(&b';'));
        if matches!(*command, b"0" | b"1") {
            self.icon = Some(Arc::clone(&restored));
        }
        if matches!(*command, b"0" | b"2") {
            self.title = Some(restored);
        }
    }
}

impl Default for Display {
    /// The state both sides start from.
    fn default() -> Self {
        Self {
            screen: Parser::default().screen().clone(),
            extras: Extras::default(),
        }
    }
}

impl Display {
    /// Columns and rows.
    pub(crate) fn size(&self) -> (u16, u16) {
        let (rows, cols) = self.screen.size();
        (cols.get(), rows.get())
    }

    pub(crate) fn resize(&mut self, cols: NonZeroU16, rows: NonZeroU16) {
        let (cols, rows) = clamp_size(cols, rows);
        self.screen.set_size(rows, cols);
    }

    /// Draws `output`, whole escape sequences, on this.
    pub(crate) fn draw(&mut self, output: &[u8]) {
        let (rows, cols) = self.screen.size();
        let extras = std::mem::take(&mut self.extras);
        let mut parser = Parser::new_with_callbacks(rows, cols, 0, extras);
        std::mem::swap(parser.screen_mut(), &mut self.screen);
        parser.process(&replace(output, '\u{fffd}', REPLACEMENT));
        std::mem::swap(parser.screen_mut(), &mut self.screen);
        self.extras = std::mem::take(parser.callbacks_mut());
    }

    /// The output that makes a terminal showing `shown` show this.
    pub(crate) fn since(&self, shown: &Self) -> Vec<u8> {
        let mut output = Vec::new();
        let (extras, shown_extras) = (&self.extras, &shown.extras);

        // Disable mutually exclusive modes (e.g. ?1015, ?1001) before `screen`
        // enables replacements (e.g. ?1006, ?1002).
        let disabled_modes = shown_extras.modes & !extras.modes;
        for (idx, mode) in OTHER_MODES.iter().enumerate() {
            if disabled_modes & (1 << idx) != 0 {
                output.extend_from_slice(format!("\x1b[?{mode}l").as_bytes());
            }
        }

        let screen_diff = if self.size() == shown.size() {
            self.screen.state_diff(&shown.screen)
        } else {
            self.screen.contents_formatted() + &self.screen.input_mode_diff(&shown.screen)
        };
        output.extend_from_slice(&replace(screen_diff.as_bytes(), REPLACEMENT, '\u{fffd}'));

        let enabled_modes = extras.modes & !shown_extras.modes;
        for (idx, mode) in OTHER_MODES.iter().enumerate() {
            if enabled_modes & (1 << idx) != 0 {
                output.extend_from_slice(format!("\x1b[?{mode}h").as_bytes());
            }
        }

        let mut osc = |command: &[u8], args: &[&[u8]]| {
            output.extend_from_slice(b"\x1b]");
            output.extend_from_slice(command);
            for arg in args {
                output.push(b';');
                output.extend_from_slice(arg);
            }
            output.push(b'\x07');
        };
        let icon = extras
            .icon
            .as_ref()
            .filter(|_| extras.icon != shown_extras.icon);
        let title = extras
            .title
            .as_ref()
            .filter(|_| extras.title != shown_extras.title);
        if let Some(both) = icon
            && icon == title
        {
            osc(b"0", &[both.as_ref()]);
        } else {
            if let Some(icon) = icon {
                osc(b"1", &[icon.as_ref()]);
            }
            if let Some(title) = title {
                osc(b"2", &[title.as_ref()]);
            }
        }
        if let Some(clipboard) = &extras.clipboard
            && extras.clipboard != shown_extras.clipboard
        {
            osc(
                b"52",
                &[clipboard.selection.as_ref(), clipboard.data.as_ref()],
            );
        }
        if extras.bells > shown_extras.bells {
            output.push(b'\x07');
        }
        output
    }
}

fn clamp_size(cols: NonZeroU16, rows: NonZeroU16) -> (NonZeroU16, NonZeroU16) {
    let cols = cols.min(MAX_SIDE).get();
    let rows = rows.min(MAX_SIDE).get();
    let area = u32::from(cols) * u32::from(rows);
    if area <= MAX_CELLS {
        return (
            NonZeroU16::new(cols).unwrap(),
            NonZeroU16::new(rows).unwrap(),
        );
    }
    let scale = (f64::from(MAX_CELLS) / f64::from(area)).sqrt();
    let cols = ((f64::from(cols) * scale) as u16)
        .max(1)
        .min(MAX_SIDE.get());
    let max_rows = (MAX_CELLS / u32::from(cols)).min(u32::from(MAX_SIDE.get())) as u16;
    let rows = ((f64::from(rows) * scale) as u16).max(1).min(max_rows);
    (
        NonZeroU16::new(cols).unwrap(),
        NonZeroU16::new(rows).unwrap(),
    )
}

fn restore_replacement(bytes: &[u8]) -> Arc<[u8]> {
    Arc::from(replace(bytes, REPLACEMENT, '\u{fffd}').as_ref())
}

fn replace(text: &[u8], from: char, to: char) -> Cow<'_, [u8]> {
    let (mut a, mut b) = ([0; 4], [0; 4]);
    let (from, to) = (from.encode_utf8(&mut a), to.encode_utf8(&mut b));
    let finds = |at: usize| text[at..].starts_with(from.as_bytes());
    let Some(first) = (0..text.len()).find(|&at| finds(at)) else {
        return Cow::Borrowed(text);
    };
    let mut out = text[..first].to_vec();
    let mut at = first;
    while at < text.len() {
        if finds(at) {
            out.extend_from_slice(to.as_bytes());
            at += from.len();
        } else {
            out.push(text[at]);
            at += 1;
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drawn(output: &[u8]) -> Display {
        let mut display = Display::default();
        display.draw(output);
        display
    }

    /// `to` reached from `from` is `to` in everything a terminal shows.
    fn check(from: &Display, to: &Display) -> Vec<u8> {
        let output = to.since(from);
        let mut shown = from.clone();
        shown.draw(&output);
        assert_eq!(
            shown.screen.state_formatted(),
            to.screen.state_formatted(),
            "{:?}",
            String::from_utf8_lossy(&output)
        );
        assert_eq!(shown.extras.title, to.extras.title);
        output
    }

    #[test]
    fn only_what_differs_is_drawn() {
        let base = drawn(b"\x1b[31mred\x1b[0m\r\n$ ");
        let (mut a, mut b) = (base.clone(), base.clone());
        a.draw(b"l");
        b.draw(b"ls");
        let output = check(&a, &b);
        assert!(output.len() < 10, "{:?}", String::from_utf8_lossy(&output));
        assert!(b.since(&b).is_empty());
    }

    #[test]
    fn any_state_is_reached_from_any_other() {
        let states = [
            Display::default(),
            drawn("你好 \x1b[1;44mworld\x1b[0m\r\n".repeat(30).as_bytes()),
            drawn(b"\x1b[?25l\x1b[?2004h\x1b[?1002h\x1b[?1006hvim\x1b[24;80Hx"),
            drawn(&[b'x'; 200]),
            drawn(b"\x1b[?1h\x1b=\x1b[10;10H\x1b[7mhere\x1b[3;1H"),
        ];
        for from in &states {
            for to in &states {
                check(from, to);
            }
        }
    }

    #[test]
    fn what_was_said_once_is_not_said_again() {
        let base = drawn(b"$ ");
        let mut shown = base.clone();
        shown.draw(b"\x1b]0;first\x07\x07\x1b]52;c;Zm9v\x07");
        // The same again and a new title, from before either.
        let mut next = base.clone();
        next.draw(b"\x1b]0;second\x07\x07\x1b]52;c;Zm9v\x07");
        assert_eq!(next.since(&shown), b"\x1b]0;second\x07");
        assert_eq!(next.since(&base).last(), Some(&b'\x07'));
        next.draw(b"\x07");
        assert!(next.since(&shown).ends_with(b"\x07\x07"));
    }

    #[test]
    fn modes_the_screen_does_not_know_are_told() {
        let shown = drawn(b"\x1b[?1004h\x1b[?5h");
        let next = drawn(b"\x1b[?5;1015h");
        assert_eq!(next.since(&shown), b"\x1b[?1004l\x1b[?1015h");
        assert_eq!(shown.since(&next), b"\x1b[?1015l\x1b[?1004h");
        assert!(shown.since(&shown).is_empty());
    }

    #[test]
    fn other_mode_disable_precedes_screen_mode_enable() {
        let urxvt = drawn(b"\x1b[?1002h\x1b[?1015h");
        let sgr = drawn(b"\x1b[?1002h\x1b[?1006h");
        assert_eq!(sgr.since(&urxvt), b"\x1b[?1015l\x1b[?1006h");
        assert_eq!(urxvt.since(&sgr), b"\x1b[?1006l\x1b[?1015h");
    }

    #[test]
    fn replacement_character_survives_in_osc_extras() {
        let base = drawn(b"");

        let mut osc0 = base.clone();
        osc0.draw("\x1b]0;bad\u{fffd}title\x07".as_bytes());
        assert_eq!(
            osc0.extras.icon.as_deref(),
            Some("bad\u{fffd}title".as_bytes())
        );
        assert_eq!(
            osc0.extras.title.as_deref(),
            Some("bad\u{fffd}title".as_bytes())
        );
        assert_eq!(osc0.since(&base), "\x1b]0;bad\u{fffd}title\x07".as_bytes());

        let mut osc1 = base.clone();
        osc1.draw("\x1b]1;ic\u{fffd}on\x07".as_bytes());
        assert_eq!(osc1.extras.icon.as_deref(), Some("ic\u{fffd}on".as_bytes()));
        assert_eq!(osc1.since(&base), "\x1b]1;ic\u{fffd}on\x07".as_bytes());

        let mut osc2 = base.clone();
        osc2.draw("\x1b]2;a;\u{fffd};b\x07".as_bytes());
        assert_eq!(
            osc2.extras.title.as_deref(),
            Some("a;\u{fffd};b".as_bytes())
        );
        assert_eq!(osc2.since(&base), "\x1b]2;a;\u{fffd};b\x07".as_bytes());

        // Valid base64 OSC 52 payload (including base64 of U+FFFD = "77+9") round-trips,
        // and callback restoration converts any REPLACEMENT placeholder back to U+FFFD.
        let mut osc52 = base.clone();
        osc52.draw(b"\x1b]52;c;77+9\x07");
        assert_eq!(osc52.since(&base), b"\x1b]52;c;77+9\x07");

        let mut extras = Extras::default();
        let mut screen = Parser::default().screen().clone();
        let encoded = format!("clip{REPLACEMENT}data");
        vt100::Callbacks::copy_to_clipboard(
            &mut extras,
            &mut screen,
            format!("c{REPLACEMENT}").as_bytes(),
            encoded.as_bytes(),
        );
        assert_eq!(
            extras.clipboard,
            Some(Clipboard {
                selection: Arc::from("c\u{fffd}".as_bytes()),
                data: Arc::from("clip\u{fffd}data".as_bytes()),
            })
        );
    }

    #[test]
    fn extras_clone_shares_payload_storage() {
        let big = format!("\x1b]52;c;{}\x07", "AAAA".repeat(1024));
        let a = drawn(big.as_bytes());
        let b = a.clone();
        let clip_a = a.extras.clipboard.as_ref().unwrap();
        let clip_b = b.extras.clipboard.as_ref().unwrap();
        assert!(Arc::ptr_eq(&clip_a.selection, &clip_b.selection));
        assert!(Arc::ptr_eq(&clip_a.data, &clip_b.data));
    }

    #[test]
    fn resize_caps_total_cells_while_preserving_large_terminals() {
        let mut display = Display::default();
        display.resize(400.try_into().unwrap(), 200.try_into().unwrap());
        assert_eq!(display.size(), (400, 200));

        display.resize(1000.try_into().unwrap(), 1000.try_into().unwrap());
        let (cols, rows) = display.size();
        assert!(u32::from(cols) * u32::from(rows) <= MAX_CELLS);
        assert!(cols > 100 && rows > 100);
    }

    #[test]
    fn resize_diff_does_not_duplicate_input_modes() {
        let shown = drawn(b"\x1b[?25l\x1b[?2004h\x1b[31mhi");
        let mut next = shown.clone();
        next.resize(100.try_into().unwrap(), 30.try_into().unwrap());
        next.draw(b"\x1b[?1002h\x1b[?1006h");

        let diff = String::from_utf8(next.since(&shown)).unwrap();
        // Bracketed paste was already on in `shown`, so it must not be re-emitted.
        assert!(!diff.contains("\x1b[?2004h"), "{diff:?}");
        // Newly enabled mouse modes appear exactly once.
        assert_eq!(diff.matches("\x1b[?1002h").count(), 1, "{diff:?}");
        assert_eq!(diff.matches("\x1b[?1006h").count(), 1, "{diff:?}");

        let mut terminal = shown.clone();
        terminal.resize(100.try_into().unwrap(), 30.try_into().unwrap());
        terminal.draw(diff.as_bytes());
        assert_eq!(
            terminal.screen.state_formatted(),
            next.screen.state_formatted()
        );
    }

    #[test]
    fn a_title_may_have_semicolons() {
        let shown = drawn(b"\x1b]0;~\x07");
        let next = drawn(b"\x1b]0;cd x; make; ls\x07");
        assert_eq!(next.since(&shown), b"\x1b]0;cd x; make; ls\x07");
        assert_eq!(shown.since(&next), b"\x1b]0;~\x07");
    }

    /// As the server draws each byte that is no UTF-8.
    #[test]
    fn a_replacement_character_has_its_cell() {
        let base = drawn(b"");
        let mut next = base.clone();
        next.draw("caf\u{fffd}.txt".as_bytes());
        assert_eq!(next.screen.cursor_position(), (0, 8));
        let output = String::from_utf8(next.since(&base)).unwrap();
        assert!(output.contains("caf\u{fffd}.txt"), "{output:?}");
    }

    #[test]
    fn a_mode_that_ends_with_a_resize_ends() {
        let shown = drawn(b"\x1b[?1002h\x1b[?1006h\x1b[?2004h\x1b[4 q");
        let mut next = drawn(b"");
        next.resize(100.try_into().unwrap(), 30.try_into().unwrap());
        let mut terminal = shown.clone();
        terminal.resize(100.try_into().unwrap(), 30.try_into().unwrap());
        terminal.draw(&next.since(&shown));
        assert_eq!(
            terminal.screen.input_mode_formatted(),
            next.screen.input_mode_formatted()
        );
    }

    #[test]
    fn another_size_is_drawn_whole() {
        let mut shown = drawn(b"old");
        let mut next = shown.clone();
        next.resize(100.try_into().unwrap(), 30.try_into().unwrap());
        next.draw(b"\x1b[2J\x1b[30;100Hz");
        assert_eq!(next.size(), (100, 30));
        let output = next.since(&shown);
        shown.resize(100.try_into().unwrap(), 30.try_into().unwrap());
        shown.draw(&output);
        assert_eq!(shown.screen.contents(), next.screen.contents());
    }
}
