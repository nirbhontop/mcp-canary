//! Splitting a byte stream into newline-delimited messages with bounded memory.
//!
//! MCP's stdio transport sends one JSON-RPC message per line. [`LineAssembler`] buffers at
//! most `max_line` bytes of the current line. When a line is longer, it stops buffering and
//! switches to a streaming exact search for canary values (keeping only a small carry-over
//! between chunks), so an attacker cannot hide a canary by padding a message past the limit,
//! and memory stays bounded regardless of input.

/// One unit produced by the assembler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// A complete line, without its `\n` (and without a trailing `\r`).
    Line(Vec<u8>),
    /// A line longer than the limit; only streaming exact matching was applied.
    Oversized {
        /// Total length of the line in bytes.
        len: u64,
        /// Exact occurrence count for each canary value, in manifest order.
        hits: Vec<u64>,
    },
}

/// Incremental newline splitter with a hard per-line memory cap.
#[derive(Debug)]
pub struct LineAssembler {
    max_line: usize,
    needles: Vec<Vec<u8>>,
    carry_len: usize,
    buf: Vec<u8>,
    overflow: Option<Overflow>,
}

#[derive(Debug)]
struct Overflow {
    len: u64,
    carry: Vec<u8>,
    hits: Vec<u64>,
}

impl LineAssembler {
    /// Creates an assembler that buffers at most `max_line` bytes per line and searches
    /// oversized lines for `needles`.
    pub fn new(max_line: usize, needles: &[String]) -> Self {
        let needles: Vec<Vec<u8>> = needles.iter().map(|n| n.as_bytes().to_vec()).collect();
        let carry_len = needles
            .iter()
            .map(Vec::len)
            .max()
            .unwrap_or(1)
            .saturating_sub(1);
        Self {
            max_line: max_line.max(1),
            needles,
            carry_len,
            buf: Vec::new(),
            overflow: None,
        }
    }

    /// Feeds a chunk of bytes and appends every completed item to `out`.
    pub fn push(&mut self, chunk: &[u8], out: &mut Vec<Item>) {
        let mut rest = chunk;
        while !rest.is_empty() {
            match rest.iter().position(|b| *b == b'\n') {
                Some(pos) => {
                    self.absorb(&rest[..pos]);
                    out.push(self.take_item());
                    rest = &rest[pos + 1..];
                }
                None => {
                    self.absorb(rest);
                    rest = &[];
                }
            }
        }
    }

    /// Flushes a final line that had no trailing newline.
    pub fn finish(&mut self, out: &mut Vec<Item>) {
        if !self.buf.is_empty() || self.overflow.is_some() {
            out.push(self.take_item());
        }
    }

    fn absorb(&mut self, segment: &[u8]) {
        if self.overflow.is_none() && self.buf.len() + segment.len() > self.max_line {
            let mut overflow = Overflow {
                len: 0,
                carry: Vec::new(),
                hits: vec![0; self.needles.len()],
            };
            let buffered = std::mem::take(&mut self.buf);
            self.stream_search(&mut overflow, &buffered);
            self.overflow = Some(overflow);
        }
        match self.overflow.take() {
            Some(mut overflow) => {
                self.stream_search(&mut overflow, segment);
                self.overflow = Some(overflow);
            }
            None => self.buf.extend_from_slice(segment),
        }
    }

    fn stream_search(&self, overflow: &mut Overflow, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        overflow.len += data.len() as u64;
        let mut window = std::mem::take(&mut overflow.carry);
        let carried = window.len();
        window.extend_from_slice(data);
        for (needle, hits) in self.needles.iter().zip(overflow.hits.iter_mut()) {
            if needle.is_empty() || window.len() < needle.len() {
                continue;
            }
            // Count matches that end inside the new data, so none is counted twice.
            *hits += window
                .windows(needle.len())
                .enumerate()
                .filter(|(i, w)| {
                    i + needle.len() > carried && w[0] == needle[0] && *w == needle.as_slice()
                })
                .count() as u64;
        }
        let keep = window.len().min(self.carry_len);
        overflow.carry = window[window.len() - keep..].to_vec();
    }

    fn take_item(&mut self) -> Item {
        match self.overflow.take() {
            Some(overflow) => Item::Oversized {
                len: overflow.len,
                hits: overflow.hits,
            },
            None => {
                let mut line = std::mem::take(&mut self.buf);
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                Item::Line(line)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEEDLE: &str = "CANARY-0096EA65359B88151061B9782F5B355F";

    fn run(input: &[u8], chunk: usize, max: usize) -> Vec<Item> {
        let mut asm = LineAssembler::new(max, &[NEEDLE.to_string()]);
        let mut out = Vec::new();
        for piece in input.chunks(chunk) {
            asm.push(piece, &mut out);
        }
        asm.finish(&mut out);
        out
    }

    #[test]
    fn splits_lines_regardless_of_chunking() {
        let input = b"{\"a\":1}\r\n{\"b\":2}\nlast";
        for chunk in [1, 2, 3, 7, 100] {
            assert_eq!(
                run(input, chunk, 1024),
                vec![
                    Item::Line(b"{\"a\":1}".to_vec()),
                    Item::Line(b"{\"b\":2}".to_vec()),
                    Item::Line(b"last".to_vec())
                ],
                "chunk {chunk}"
            );
        }
    }

    #[test]
    fn oversized_line_is_searched_in_streaming_mode() {
        let mut input = vec![b'x'; 5000];
        input.extend_from_slice(NEEDLE.as_bytes());
        input.extend(vec![b'y'; 3000]);
        input.extend_from_slice(NEEDLE.as_bytes());
        input.extend_from_slice(b"\nok\n");
        for chunk in [1, 13, 64, 4096] {
            let items = run(&input, chunk, 1024);
            assert_eq!(
                items,
                vec![
                    Item::Oversized {
                        len: 5000 + 3000 + 2 * NEEDLE.len() as u64,
                        hits: vec![2]
                    },
                    Item::Line(b"ok".to_vec())
                ],
                "chunk {chunk}"
            );
        }
    }

    #[test]
    fn memory_stays_bounded_for_huge_lines() {
        let mut asm = LineAssembler::new(1024, &[NEEDLE.to_string()]);
        let mut out = Vec::new();
        let block = vec![b'z'; 1 << 16];
        for _ in 0..64 {
            asm.push(&block, &mut out);
            assert!(asm.buf.len() <= 1024);
            assert!(asm.overflow.as_ref().map_or(0, |o| o.carry.len()) < NEEDLE.len());
        }
        asm.finish(&mut out);
        assert_eq!(
            out,
            vec![Item::Oversized {
                len: 64 << 16,
                hits: vec![0]
            }]
        );
    }
}
