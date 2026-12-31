//! Raw snappy of bytes that come in pieces. `snap` has only the framed format as a stream, and its raw
//! encoder takes the whole input at once.
//!
//! A raw snappy value is the length of the whole input as a varint, and then the elements of each block of
//! 64 KiB. An encoder looks for matches only in the block, so each block compresses apart. The bytes are
//! those of `snap::raw::Encoder::compress_vec` on the whole input.

use std::io::{self, Write};

use snap::raw::{max_compress_len, Encoder};

/// The block of the snappy format.
const BLOCK: usize = 1 << 16;

/// A [`Write`] that compresses what it gets. It holds one block and the compressed bytes.
pub(crate) struct RawSnappy {
    encoder: Encoder,
    /// The input that is not compressed yet: less than one block between two writes.
    block: Vec<u8>,
    /// One compressed block, with a header of its own.
    scratch: Vec<u8>,
    out: Vec<u8>,
    /// How much [`Self::out`] grows at once: a doubling of a large value wastes up to its size.
    step: usize,
    /// The input that is still to come, from the length in the header.
    left: usize,
}

impl RawSnappy {
    /// For an input of `len` bytes.
    ///
    /// # Errors
    ///
    /// `len` is over the 32 bits of the format.
    pub(crate) fn new(len: usize) -> io::Result<Self> {
        let mut rest = u32::try_from(len).map_err(io::Error::other)?;
        let mut out = Vec::new();
        while rest >= 0x80 {
            out.push(rest.to_le_bytes()[0] | 0x80);
            rest >>= 7;
        }
        out.push(rest.to_le_bytes()[0]);
        Ok(Self {
            encoder: Encoder::new(),
            block: Vec::with_capacity(BLOCK),
            scratch: vec![0; max_compress_len(BLOCK)],
            out,
            step: len / 8,
            left: len,
        })
    }

    /// The compressed value.
    ///
    /// # Errors
    ///
    /// The input was shorter than the length in the header.
    pub(crate) fn finish(mut self) -> io::Result<Vec<u8>> {
        self.end_block()?;
        if self.left > 0 {
            let why = format!("{} bytes of the input are missing", self.left);
            return Err(io::Error::other(why));
        }
        Ok(self.out)
    }

    /// Compresses the block, if it has bytes, and adds its elements without the header.
    fn end_block(&mut self) -> io::Result<()> {
        if self.block.is_empty() {
            return Ok(());
        }
        let len = self.encoder.compress(&self.block, &mut self.scratch)?;
        // The last byte of a varint has no high bit.
        let header = self.scratch.iter().take_while(|byte| **byte >= 0x80);
        let start = header.count() + 1;
        let elements = &self.scratch[start..len];
        if self.out.capacity() - self.out.len() < elements.len() {
            self.out.reserve_exact(self.step.max(elements.len()));
        }
        self.out.extend_from_slice(elements);
        self.block.clear();
        Ok(())
    }
}

impl Write for RawSnappy {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let taken = bytes.len().min(BLOCK - self.block.len());
        self.left = self
            .left
            .checked_sub(taken)
            .ok_or_else(|| io::Error::other("the input is longer than its header says"))?;
        self.block.extend_from_slice(&bytes[..taken]);
        if self.block.len() == BLOCK {
            self.end_block()?;
        }
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A [`Write`] that cuts what it gets into pieces of `part` bytes, and gives the raw snappy of each piece.
pub(crate) struct Pieces {
    part: usize,
    /// The input after the piece that is written now.
    left: usize,
    now: RawSnappy,
    done: Vec<Vec<u8>>,
}

impl Pieces {
    /// For an input of `len` bytes.
    ///
    /// # Errors
    ///
    /// `part` is 0, or is over the 32 bits of the format.
    pub(crate) fn new(len: usize, part: usize) -> io::Result<Self> {
        if part == 0 {
            return Err(io::Error::other("a piece of no bytes"));
        }
        let first = len.min(part);
        Ok(Self {
            part,
            left: len - first,
            now: RawSnappy::new(first)?,
            done: Vec::new(),
        })
    }

    /// The value of each piece, in order. An empty input has one piece.
    ///
    /// # Errors
    ///
    /// The input was shorter than its length.
    pub(crate) fn finish(mut self) -> io::Result<Vec<Vec<u8>>> {
        if self.left > 0 {
            let why = format!("{} bytes of the input are missing", self.left);
            return Err(io::Error::other(why));
        }
        self.done.push(self.now.finish()?);
        Ok(self.done)
    }
}

impl Write for Pieces {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.now.left == 0 && self.left > 0 {
            let next = self.left.min(self.part);
            self.left -= next;
            let full = std::mem::replace(&mut self.now, RawSnappy::new(next)?);
            self.done.push(full.finish()?);
        }
        // An input that is too long goes to the last piece, which refuses it.
        let most = if self.left > 0 {
            self.now.left
        } else {
            bytes.len()
        };
        self.now.write(&bytes[..bytes.len().min(most)])
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// `len` bytes in runs of 48: a run of noise, then two that repeat the one before.
    fn input(len: usize) -> Vec<u8> {
        let mut x = 0x1234_5678_9abc_def0_u64;
        let mut noise = [0; 48];
        let runs = (0..len.div_ceil(48)).flat_map(|run| {
            if run % 3 == 0 {
                noise = std::array::from_fn(|_| {
                    x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    x.to_be_bytes()[0]
                });
            }
            noise
        });
        runs.take(len).collect()
    }

    /// The value for each length around the edges of a block, from pieces that do not fit the block, is
    /// the one of the encoder of the whole input. The decoder gives the input back.
    #[test]
    fn the_value_is_the_one_of_the_whole_input() {
        let edges = [1, 2, 3, 4, 5].map(|blocks| blocks * BLOCK);
        let near = edges
            .iter()
            .flat_map(|edge| [edge - 1, *edge, edge + 1, edge + 17]);
        for len in [0, 1, 16, 17, 127, 128, 16_383, 16_384]
            .into_iter()
            .chain(near)
        {
            let input = input(len);
            let whole = Encoder::new().compress_vec(&input).unwrap();
            for piece in [977, BLOCK, len.max(1)] {
                let mut out = RawSnappy::new(len).unwrap();
                input
                    .chunks(piece)
                    .for_each(|bytes| out.write_all(bytes).unwrap());
                let value = out.finish().unwrap();
                assert!(value == whole, "{len} bytes in pieces of {piece}");
                let back = snap::raw::Decoder::new().decompress_vec(&value).unwrap();
                assert!(back == input, "{len} bytes in pieces of {piece}");
            }
        }
    }

    /// Each piece but the last has `part` bytes, and its value is the one of the encoder of that piece.
    #[test]
    fn the_pieces_are_the_input_cut_at_each_part() {
        let part = BLOCK + 5;
        for len in [0, 1, part - 1, part, part + 1, 3 * part, 3 * part + 77] {
            let input = input(len);
            for step in [977, BLOCK, len.max(1)] {
                let mut out = Pieces::new(len, part).unwrap();
                for bytes in input.chunks(step) {
                    out.write_all(bytes).unwrap();
                }
                let want: Vec<_> = if len == 0 {
                    vec![vec![0]]
                } else {
                    let encode = |piece| Encoder::new().compress_vec(piece).unwrap();
                    input.chunks(part).map(encode).collect()
                };
                assert!(
                    out.finish().unwrap() == want,
                    "{len} bytes in steps of {step}"
                );
            }
        }
        for given in [part, part + 1, 2 * part + 1] {
            let mut out = Pieces::new(2 * part, part).unwrap();
            let wrote = out.write_all(&input(given));
            assert!(wrote.is_err() || out.finish().is_err(), "{given} bytes");
        }
        assert!(Pieces::new(1, 0).is_err());
    }

    /// The header comes first, so an input of another length than that is an error.
    #[test]
    fn an_input_of_another_length_is_refused() {
        let mut short = RawSnappy::new(BLOCK + 1).unwrap();
        short.write_all(&[7; BLOCK]).unwrap();
        assert!(short.finish().is_err());
        let mut long = RawSnappy::new(BLOCK).unwrap();
        assert!(long.write_all(&[7; BLOCK + 1]).is_err());
        assert!(RawSnappy::new(1 << 32).is_err());
    }
}
