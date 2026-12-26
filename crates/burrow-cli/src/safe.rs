//! Output a guest controls, made safe for a terminal.
//!
//! A command's output, a console, a build's log, a hostname or an error a
//! guest wrote can carry escape sequences that repaint the screen, set the
//! window title, write the clipboard, plant a hyperlink or, on a terminal
//! that answers queries, type text back into this process's input. Shown on
//! a terminal, such output is filtered: printable text, newlines and tabs
//! pass; CSI, OSC, DCS, SOS, PM and APC sequences, in their 7-bit and 8-bit
//! forms, are dropped whole; any other control character becomes `?`; a
//! carriage return not followed by a newline becomes one, so a line cannot be
//! overwritten. Anything else passes byte for byte: output to a pipe or a
//! file, `--json`, an interactive session (`connect`, `exec -t`), and any
//! command run with `--raw`.

use std::borrow::Cow;
use std::io::{IsTerminal, Write};
use std::sync::OnceLock;

/// `--raw`, set once from the command line.
pub static RAW: OnceLock<bool> = OnceLock::new();

/// Whether guest output bound for `stream` is filtered.
pub fn is_filtered(stream: &impl IsTerminal) -> bool {
    !RAW.get().copied().unwrap_or(false) && stream.is_terminal()
}

/// A guest-controlled string for stdout: filtered when stdout is a
/// terminal, untouched otherwise.
pub fn out(value: &str) -> Cow<'_, str> {
    text(value, is_filtered(&std::io::stdout()))
}

/// [`out`], for stderr.
pub fn err(value: &str) -> Cow<'_, str> {
    text(value, is_filtered(&std::io::stderr()))
}

fn text(value: &str, is_filtered: bool) -> Cow<'_, str> {
    if !is_filtered {
        return Cow::Borrowed(value);
    }
    let mut filter = Filter::default();
    let mut bytes = Vec::with_capacity(value.len());
    filter.push(value.as_bytes(), &mut bytes);
    filter.finish(&mut bytes);
    match bytes == value.as_bytes() {
        true => Cow::Borrowed(value),
        false => Cow::Owned(String::from_utf8_lossy(&bytes).into_owned()),
    }
}

/// The longest string sequence (OSC, DCS and the rest) dropped before what
/// follows is shown again, so one never terminated cannot hide the rest of
/// the output.
const MAX_STRING: usize = 4096;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    Csi,
    String(usize),
    StringEscape(usize),
}

/// Filters a byte stream that may split a sequence or a character anywhere.
#[derive(Debug, Default)]
pub struct Filter {
    state: State,
    /// The start of a UTF-8 character the last chunk ended in.
    partial: Vec<u8>,
    is_return_held: bool,
}

impl Filter {
    /// Appends what `input` shows to `output`.
    pub fn push(&mut self, input: &[u8], output: &mut Vec<u8>) {
        let mut bytes = std::mem::take(&mut self.partial);
        bytes.extend_from_slice(input);
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    self.chars(valid, output);
                    break;
                }
                Err(err) => {
                    let (valid, after) = rest.split_at(err.valid_up_to());
                    self.chars(std::str::from_utf8(valid).unwrap(), output);
                    match err.error_len() {
                        Some(len) => {
                            self.char(char::REPLACEMENT_CHARACTER, output);
                            rest = &after[len..];
                        }
                        None => {
                            self.partial = after.to_vec();
                            break;
                        }
                    }
                }
            }
        }
    }

    /// Ends the stream: a character left unfinished is shown as one that
    /// could not be read, and a held carriage return as a newline.
    pub fn finish(&mut self, output: &mut Vec<u8>) {
        if !std::mem::take(&mut self.partial).is_empty() {
            self.char(char::REPLACEMENT_CHARACTER, output);
        }
        if std::mem::take(&mut self.is_return_held) {
            output.push(b'\n');
        }
    }

    fn chars(&mut self, text: &str, output: &mut Vec<u8>) {
        for c in text.chars() {
            self.char(c, output);
        }
    }

    fn char(&mut self, c: char, output: &mut Vec<u8>) {
        match self.state {
            State::Ground => self.ground(c, output),
            State::Escape => {
                self.state = match c {
                    '[' => State::Csi,
                    ']' | 'P' | 'X' | '^' | '_' => State::String(0),
                    '\x1b' => State::Escape,
                    ' '..='/' => State::EscapeIntermediate,
                    '0'..='~' => State::Ground,
                    _ => {
                        self.state = State::Ground;
                        return self.ground(c, output);
                    }
                }
            }
            State::EscapeIntermediate => match c {
                ' '..='/' => {}
                '0'..='~' => self.state = State::Ground,
                _ => {
                    self.state = State::Ground;
                    self.ground(c, output);
                }
            },
            State::Csi => match c {
                '0'..='?' | ' '..='/' => {}
                '@'..='~' => self.state = State::Ground,
                '\x1b' => self.state = State::Escape,
                _ => {
                    self.state = State::Ground;
                    self.ground(c, output);
                }
            },
            State::String(len) | State::StringEscape(len) if len >= MAX_STRING => {
                self.state = State::Ground;
                self.ground(c, output);
            }
            State::String(len) => {
                self.state = match c {
                    '\x07' | '\u{9c}' => State::Ground,
                    '\x1b' => State::StringEscape(len + 1),
                    _ => State::String(len + 1),
                }
            }
            State::StringEscape(len) => {
                self.state = match c {
                    '\\' => State::Ground,
                    '\x1b' => State::StringEscape(len + 1),
                    _ => State::String(len + 1),
                }
            }
        }
    }

    fn ground(&mut self, c: char, output: &mut Vec<u8>) {
        if std::mem::take(&mut self.is_return_held) {
            output.push(b'\n');
            if c == '\n' {
                return;
            }
        }
        match c {
            '\x1b' => self.state = State::Escape,
            '\u{9b}' => self.state = State::Csi,
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => self.state = State::String(0),
            '\r' => self.is_return_held = true,
            '\n' | '\t' => output.push(c as u8),
            c if c.is_control() => output.push(b'?'),
            c => {
                let mut buf = [0; 4];
                output.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

/// Where a stream of guest output is written: through a [`Filter`] when it
/// is to be, straight through when not.
pub struct Sink<W: Write> {
    inner: W,
    filter: Option<Filter>,
    buf: Vec<u8>,
}

impl<W: Write> Sink<W> {
    pub fn new(inner: W, is_filtered: bool) -> Self {
        Self {
            inner,
            filter: is_filtered.then(Filter::default),
            buf: Vec::new(),
        }
    }

    /// Writes `bytes`, and flushes, so output shows as it arrives.
    pub fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match &mut self.filter {
            None => self.inner.write_all(bytes)?,
            Some(filter) => {
                self.buf.clear();
                filter.push(bytes, &mut self.buf);
                self.inner.write_all(&self.buf)?;
            }
        }
        self.inner.flush()
    }

    /// Ends the stream; see [`Filter::finish`].
    pub fn finish(&mut self) -> std::io::Result<()> {
        if let Some(filter) = &mut self.filter {
            self.buf.clear();
            filter.finish(&mut self.buf);
            self.inner.write_all(&self.buf)?;
        }
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filtered(chunks: &[&[u8]]) -> String {
        let mut sink = Sink::new(Vec::new(), true);
        for chunk in chunks {
            sink.write(chunk).unwrap();
        }
        sink.finish().unwrap();
        String::from_utf8(sink.inner).unwrap()
    }

    #[test]
    fn hostile_sequences_are_dropped_and_text_kept() {
        let cases: &[(&[u8], &str)] = &[
            (b"plain text\n", "plain text\n"),
            (b"\x1b[31mred\x1b[0m\n", "red\n"),
            (b"\x1b[2J\x1b[Hcleared", "cleared"),
            (b"\x1b]0;owned title\x07after", "after"),
            (b"\x1b]2;title\x1b\\after", "after"),
            (
                b"\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\",
                "link",
            ),
            (b"\x1b]52;c;cm0gLXJmIC8=\x07clip", "clip"),
            (b"\x1bP+q544e\x1b\\dcs", "dcs"),
            (b"\x1b_apc payload\x1b\\apc", "apc"),
            (b"\x1b^pm payload\x1b\\pm", "pm"),
            (b"\x1bXsos\x1b\\sos", "sos"),
            (b"\x1b[6n\x1b[>c\x1b[21t", ""),
            (b"\x1bc\x1b7\x1b8\x1b(0x", "x"),
            ("\u{9b}31mc1\u{9d}0;t\u{9c}osc".as_bytes(), "c1osc"),
            (b"bell\x07back\x08del\x7f", "bell?back?del?"),
            (b"tab\there\r\nline", "tab\there\nline"),
            (b"secret\rcover", "secret\ncover"),
            (b"caf\xc3\xa9 \xe6\x97\xa5", "café 日"),
            (b"bad \xff byte", "bad \u{fffd} byte"),
        ];
        for (input, expected) in cases {
            assert_eq!(filtered(&[input]), *expected, "{input:?}");
        }
    }

    #[test]
    fn a_sequence_or_character_split_across_chunks_is_still_caught() {
        assert_eq!(filtered(&[b"a\x1b", b"]0;ti", b"tle\x07b"]), "ab");
        assert_eq!(filtered(&[b"\x1b[3", b"1mred"]), "red");
        assert_eq!(filtered(&[b"caf\xc3", b"\xa9"]), "café");
        assert_eq!(filtered(&[b"one\r", b"\ntwo\r"]), "one\ntwo\n");
        assert_eq!(filtered(&[b"cut \xe6\x97"]), "cut \u{fffd}");
    }

    #[test]
    fn an_unterminated_string_does_not_hide_the_rest() {
        let mut input = b"\x1b]0;".to_vec();
        input.extend(std::iter::repeat_n(b'x', MAX_STRING - 2));
        input.extend_from_slice(b"shown");
        assert_eq!(filtered(&[&input]), "shown");
    }

    #[test]
    fn unfiltered_output_is_byte_for_byte() {
        let input: Vec<u8> = (0..=255u8)
            .chain(b"\x1b]0;t\x07\r\n".iter().copied())
            .collect();
        let mut sink = Sink::new(Vec::new(), false);
        for chunk in input.chunks(7) {
            sink.write(chunk).unwrap();
        }
        sink.finish().unwrap();
        assert_eq!(sink.inner, input);
        assert_eq!(text("\x1b]0;t\x07", false), "\x1b]0;t\x07");
        assert_eq!(text("\x1b]0;t\x07host", true), "host");
        assert!(matches!(text("plain", true), Cow::Borrowed(_)));
    }
}
