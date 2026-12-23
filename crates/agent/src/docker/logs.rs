//! A container's log as Docker sends it, read into lines.

use hinoko_protocol::{AgentError, LogLine, LogSource, Timestamp};
use http_body_util::BodyExt;
use hyper::body::Incoming;

use super::{Connection, broken};
use crate::files::Failure;

/// Longest log line kept, in bytes; the rest is cut.
pub(super) const MAX_LINE: usize = 16 << 10;
/// Largest frame of a multiplexed log accepted (Docker splits long lines at 16 KiB).
const MAX_FRAME: usize = 1 << 20;

/// The last lines of a container's log, of both outputs
/// (`Docker::lines_since`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogPage {
    pub lines: Vec<LogLine>,
    /// The log held as many entries as asked, of both outputs. Docker counts
    /// them from its end, so older lines may lie between `since` and the
    /// first (see `Docker::lines_between`).
    pub full: bool,
}

/// A log read as lines, as they come.
pub struct LogReader {
    pub(super) body: Incoming,
    pub(super) decoder: LogDecoder,
    pub(super) _connection: Connection,
}

impl LogReader {
    /// The next lines; none once the log ended. Cancel-safe.
    pub async fn next(&mut self) -> Option<Result<Vec<LogLine>, Failure>> {
        loop {
            let Some(frame) = self.body.frame().await else {
                let rest = self.decoder.finish();
                return (!rest.is_empty()).then_some(Ok(rest));
            };
            let data = match frame {
                Ok(frame) => match frame.into_data() {
                    Ok(data) => data,
                    Err(_) => continue,
                },
                Err(err) => return Some(Err(broken(err))),
            };
            match self.decoder.push(&data) {
                Ok(lines) if lines.is_empty() => {}
                result => return Some(result),
            }
        }
    }
}

/// Turns the bytes of a log, as Docker sends them with timestamps, into lines.
///
/// A container without a terminal sends frames: an 8-byte header (the output,
/// then the size of the payload, big-endian, in the last four bytes) and the
/// payload. A container with a terminal (TTY) sends its output as is.
pub struct LogDecoder {
    tty: bool,
    pending: Vec<u8>,
}

impl LogDecoder {
    pub fn new(tty: bool) -> Self {
        Self {
            tty,
            pending: Vec::new(),
        }
    }

    /// The lines completed by `data`.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<LogLine>, Failure> {
        self.pending.extend_from_slice(data);
        let mut lines = Vec::new();
        let mut at = 0;
        if self.tty {
            while let Some(end) = self.pending[at..].iter().position(|b| *b == b'\n') {
                lines.push(parse_line(&self.pending[at..at + end], LogSource::Stdout));
                at += end + 1;
            }
            // A line that does not end is cut.
            if self.pending.len() - at > MAX_LINE {
                lines.push(parse_line(&self.pending[at..], LogSource::Stdout));
                at = self.pending.len();
            }
        } else {
            while self.pending.len() - at >= 8 {
                let header = &self.pending[at..at + 8];
                let size =
                    u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
                if size > MAX_FRAME {
                    return Err(Failure::new(AgentError::Docker, "malformed log stream"));
                }
                if self.pending.len() - at - 8 < size {
                    break;
                }
                // 1 stdout, 2 stderr, 3 Docker's own errors.
                let source = if matches!(header[0], 2 | 3) {
                    LogSource::Stderr
                } else {
                    LogSource::Stdout
                };
                let payload = &self.pending[at + 8..at + 8 + size];
                if !payload.is_empty() {
                    let payload = payload.strip_suffix(b"\n").unwrap_or(payload);
                    lines.extend(
                        payload
                            .split(|b| *b == b'\n')
                            .map(|l| parse_line(l, source)),
                    );
                }
                at += 8 + size;
            }
        }
        self.pending.drain(..at);
        Ok(lines)
    }

    /// What is left once the log ended: a last line without its newline.
    pub fn finish(&mut self) -> Vec<LogLine> {
        let rest = std::mem::take(&mut self.pending);
        if self.tty && !rest.is_empty() {
            vec![parse_line(&rest, LogSource::Stdout)]
        } else {
            Vec::new()
        }
    }
}

/// A line as Docker sends it: its timestamp, a space, the text.
fn parse_line(raw: &[u8], source: LogSource) -> LogLine {
    let stamped = raw.iter().position(|b| *b == b' ').and_then(|space| {
        let ts = std::str::from_utf8(&raw[..space]).ok()?;
        Some((ts.parse::<Timestamp>().ok()?, &raw[space + 1..]))
    });
    let (ts, text) = match stamped {
        Some((ts, text)) => (Some(ts), text),
        None => (None, raw),
    };
    LogLine {
        ts,
        source,
        text: clean(&String::from_utf8_lossy(text)),
    }
}

/// The text a terminal would show: what follows the last carriage return,
/// without escape sequences (colors…) or other control characters; cut when
/// too long.
pub(super) fn clean(text: &str) -> String {
    let text = text
        .rsplit('\r')
        .find(|part| !part.is_empty())
        .unwrap_or_default();
    let mut out = String::with_capacity(text.len().min(MAX_LINE));
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.next() {
                // CSI: parameters, then a final byte from @ to ~.
                Some('[') => {
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC: up to BEL or ESC \.
                Some(']') => {
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' {
                            chars.next_if_eq(&'\\');
                            break;
                        }
                    }
                }
                // Intermediate bytes, then a final one (e.g. ESC ( B).
                Some(c) if (' '..='/').contains(&c) => {
                    while chars.next_if(|c| (' '..='/').contains(c)).is_some() {}
                    chars.next();
                }
                _ => {}
            },
            '\t' => out.push(c),
            c if c.is_control() => {}
            c => out.push(c),
        }
        if out.len() > MAX_LINE {
            let mut cut = MAX_LINE;
            while !out.is_char_boundary(cut) {
                cut -= 1;
            }
            out.truncate(cut);
            out.push('…');
            break;
        }
    }
    out
}
