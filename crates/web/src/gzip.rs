//! Zero-dependency, zero-`unsafe`, bounded pure-Rust RFC 1952 (Gzip) + RFC 1951 (DEFLATE)
//! decompressor.
//!
//! Enforces strict output-byte cap (`max_output`, defending against zip bombs), rejects trailing
//! garbage, and validates CRC-32 and ISIZE trailers.

use crate::error::{WebError, WebResult};

/// Maximum wire bytes and maximum decoded bytes allowed for any web response (2 MiB).
pub const BODY_LIMIT: usize = 2 * 1024 * 1024;

const GZIP_FLAG_FHCRC: u8 = 0x02;
const GZIP_FLAG_FEXTRA: u8 = 0x04;
const GZIP_FLAG_FNAME: u8 = 0x08;
const GZIP_FLAG_FCOMMENT: u8 = 0x10;
const GZIP_FLAG_RESERVED: u8 = 0xE0;

const MAX_BITS: usize = 15;
const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Decode a bounded RFC 1952 gzip payload with strict output-size cap (defending against zip bombs).
pub fn gunzip_bounded(input: &[u8], max_output: usize) -> WebResult<Vec<u8>> {
    if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 0x08 {
        return Err(WebError::new("protocol_error"));
    }
    let flg = input[3];
    if (flg & GZIP_FLAG_RESERVED) != 0 {
        return Err(WebError::new("protocol_error"));
    }
    let mut pos = 10usize;
    if (flg & GZIP_FLAG_FEXTRA) != 0 {
        if pos + 2 > input.len() {
            return Err(WebError::new("protocol_error"));
        }
        let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos = pos.saturating_add(2).saturating_add(xlen);
        if pos > input.len() {
            return Err(WebError::new("protocol_error"));
        }
    }
    if (flg & GZIP_FLAG_FNAME) != 0 {
        pos = skip_zero_terminated(input, pos)?;
    }
    if (flg & GZIP_FLAG_FCOMMENT) != 0 {
        pos = skip_zero_terminated(input, pos)?;
    }
    if (flg & GZIP_FLAG_FHCRC) != 0 {
        if pos + 2 > input.len() {
            return Err(WebError::new("protocol_error"));
        }
        let expected_hcrc = u16::from_le_bytes([input[pos], input[pos + 1]]);
        let actual_hcrc = (crc32_ieee(&input[..pos]) & 0xFFFF) as u16;
        if expected_hcrc != actual_hcrc {
            return Err(WebError::new("protocol_error"));
        }
        pos += 2;
    }
    if pos + 8 > input.len() {
        return Err(WebError::new("protocol_error"));
    }

    let mut reader = BitReader::new(&input[pos..]);
    let out = inflate_raw_bounded(&mut reader, max_output)?;
    let consumed = reader.align_and_position();
    let trailer_pos = pos.saturating_add(consumed);
    if input.len().saturating_sub(trailer_pos) != 8 {
        return Err(WebError::new("protocol_error"));
    }
    let expected_crc = u32::from_le_bytes([
        input[trailer_pos],
        input[trailer_pos + 1],
        input[trailer_pos + 2],
        input[trailer_pos + 3],
    ]);
    let expected_isize = u32::from_le_bytes([
        input[trailer_pos + 4],
        input[trailer_pos + 5],
        input[trailer_pos + 6],
        input[trailer_pos + 7],
    ]);
    if expected_crc != crc32_ieee(&out) || expected_isize != (out.len() as u32) {
        return Err(WebError::new("protocol_error"));
    }
    Ok(out)
}

fn skip_zero_terminated(input: &[u8], start: usize) -> WebResult<usize> {
    let rel = input[start..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| WebError::new("protocol_error"))?;
    Ok(start + rel + 1)
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn ensure_bits(&mut self, n: u8) -> WebResult<()> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(WebError::new("protocol_error"));
            }
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> WebResult<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bit_count & 7;
        if discard > 0 {
            self.bit_buf >>= discard;
            self.bit_count -= discard;
        }
    }

    fn read_aligned_u16(&mut self) -> WebResult<u16> {
        self.align_to_byte();
        let lo = self.read_bits(8)? as u8;
        let hi = self.read_bits(8)? as u8;
        Ok(u16::from_le_bytes([lo, hi]))
    }

    fn read_aligned_bytes(
        &mut self,
        len: usize,
        out: &mut Vec<u8>,
        max_output: usize,
    ) -> WebResult<()> {
        if out.len().saturating_add(len) > max_output {
            return Err(WebError::new("response_too_large"));
        }
        self.align_to_byte();
        let mut remaining = len;
        while remaining > 0 && self.bit_count >= 8 {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            remaining -= 1;
        }
        if remaining > 0 {
            if self.byte_pos.saturating_add(remaining) > self.data.len() {
                return Err(WebError::new("protocol_error"));
            }
            out.extend_from_slice(&self.data[self.byte_pos..self.byte_pos + remaining]);
            self.byte_pos += remaining;
        }
        Ok(())
    }

    fn align_and_position(&mut self) -> usize {
        self.align_to_byte();
        let buffered_bytes = (self.bit_count / 8) as usize;
        self.byte_pos.saturating_sub(buffered_bytes)
    }
}

struct HuffmanTree {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> WebResult<Self> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            if usize::from(len) > MAX_BITS {
                return Err(WebError::new("protocol_error"));
            }
            if len > 0 {
                counts[usize::from(len)] = counts[usize::from(len)].saturating_add(1);
            }
        }
        // Verify Huffman tree is not over-subscribed.
        let mut left: i32 = 1;
        for &cnt in &counts[1..] {
            left = (left << 1) - i32::from(cnt);
            if left < 0 {
                return Err(WebError::new("protocol_error"));
            }
        }
        let mut offsets = [0usize; MAX_BITS + 1];
        let mut total = 0usize;
        for bits in 1..=MAX_BITS {
            offsets[bits] = total;
            total = total.saturating_add(usize::from(counts[bits]));
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[usize::from(len)];
                symbols[idx] = sym as u16;
                offsets[usize::from(len)] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> WebResult<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for bits in 1..=MAX_BITS {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[bits]);
            if code - count < first {
                let sym_idx = index.saturating_add((code - first) as usize);
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or_else(|| WebError::new("protocol_error"));
            }
            index = index.saturating_add(count as usize);
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(WebError::new("protocol_error"))
    }
}

fn fixed_trees() -> WebResult<(HuffmanTree, HuffmanTree)> {
    let mut lit_lengths = [0u8; 288];
    for len in &mut lit_lengths[..144] {
        *len = 8;
    }
    for len in &mut lit_lengths[144..256] {
        *len = 9;
    }
    for len in &mut lit_lengths[256..280] {
        *len = 7;
    }
    for len in &mut lit_lengths[280..288] {
        *len = 8;
    }
    let dist_lengths = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_lengths)?,
        HuffmanTree::from_lengths(&dist_lengths)?,
    ))
}

fn read_dynamic_trees(reader: &mut BitReader<'_>) -> WebResult<(HuffmanTree, HuffmanTree)> {
    let hlit = (reader.read_bits(5)? as usize) + 257;
    let hdist = (reader.read_bits(5)? as usize) + 1;
    let hclen = (reader.read_bits(4)? as usize) + 4;
    if hlit > 286 || hdist > 30 {
        return Err(WebError::new("protocol_error"));
    }
    let mut code_len_lens = [0u8; 19];
    for &idx in CODE_LEN_ORDER.iter().take(hclen) {
        code_len_lens[idx] = reader.read_bits(3)? as u8;
    }
    let code_tree = HuffmanTree::from_lengths(&code_len_lens)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = code_tree.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or_else(|| WebError::new("protocol_error"))?;
                let repeat = (reader.read_bits(2)? as usize) + 3;
                if lengths.len() + repeat > total {
                    return Err(WebError::new("protocol_error"));
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = (reader.read_bits(3)? as usize) + 3;
                if lengths.len() + repeat > total {
                    return Err(WebError::new("protocol_error"));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = (reader.read_bits(7)? as usize) + 11;
                if lengths.len() + repeat > total {
                    return Err(WebError::new("protocol_error"));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(WebError::new("protocol_error")),
        }
    }
    let lit_tree = HuffmanTree::from_lengths(&lengths[..hlit])?;
    let dist_tree = HuffmanTree::from_lengths(&lengths[hlit..])?;
    Ok((lit_tree, dist_tree))
}

fn inflate_raw_bounded(reader: &mut BitReader<'_>, max_output: usize) -> WebResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                let len = reader.read_aligned_u16()?;
                let nlen = reader.read_aligned_u16()?;
                if len != !nlen {
                    return Err(WebError::new("protocol_error"));
                }
                reader.read_aligned_bytes(usize::from(len), &mut out, max_output)?;
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_trees()?
                } else {
                    read_dynamic_trees(reader)?
                };
                inflate_huffman_block(reader, &lit_tree, &dist_tree, &mut out, max_output)?;
            }
            _ => return Err(WebError::new("protocol_error")),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

fn inflate_huffman_block(
    reader: &mut BitReader<'_>,
    lit_tree: &HuffmanTree,
    dist_tree: &HuffmanTree,
    out: &mut Vec<u8>,
    max_output: usize,
) -> WebResult<()> {
    loop {
        let sym = lit_tree.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= max_output {
                    return Err(WebError::new("response_too_large"));
                }
                out.push(sym as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let len_idx = usize::from(sym - 257);
                let extra_len = reader.read_bits(LENGTH_EXTRA[len_idx])? as usize;
                let copy_len = LENGTH_BASE[len_idx].saturating_add(extra_len);

                let dist_sym = dist_tree.decode(reader)? as usize;
                if dist_sym >= DIST_BASE.len() {
                    return Err(WebError::new("protocol_error"));
                }
                let extra_dist = reader.read_bits(DIST_EXTRA[dist_sym])? as usize;
                let distance = DIST_BASE[dist_sym].saturating_add(extra_dist);
                if distance == 0 || distance > out.len() {
                    return Err(WebError::new("protocol_error"));
                }
                if out.len().saturating_add(copy_len) > max_output {
                    return Err(WebError::new("response_too_large"));
                }
                for _ in 0..copy_len {
                    let b = out[out.len() - distance];
                    out.push(b);
                }
            }
            _ => return Err(WebError::new("protocol_error")),
        }
    }
}

pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gzip_stored(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
        let mut offset = 0usize;
        while offset < payload.len() || payload.is_empty() {
            let chunk_len = (payload.len() - offset).min(65535);
            let is_final = offset + chunk_len >= payload.len();
            out.push(if is_final { 0x01 } else { 0x00 });
            let l = chunk_len as u16;
            out.extend_from_slice(&l.to_le_bytes());
            out.extend_from_slice(&(!l).to_le_bytes());
            out.extend_from_slice(&payload[offset..offset + chunk_len]);
            offset += chunk_len;
            if payload.is_empty() {
                break;
            }
        }
        out.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn decodes_stored_and_fixed_huffman_gzip_and_enforces_limits() {
        let sample = b"hello world! ".repeat(200);
        let gz = gzip_stored(&sample);
        assert_eq!(gunzip_bounded(&gz, BODY_LIMIT).unwrap(), sample);

        // Size cap enforced
        assert_eq!(
            gunzip_bounded(&gz, 128).unwrap_err().code,
            "response_too_large"
        );

        // Trailing garbage rejected
        let mut trailing = gz.clone();
        trailing.push(0x00);
        assert_eq!(
            gunzip_bounded(&trailing, BODY_LIMIT).unwrap_err().code,
            "protocol_error"
        );

        // Corrupt CRC rejected
        let mut corrupt = gz;
        let idx = corrupt.len() - 6;
        corrupt[idx] ^= 0xFF;
        assert_eq!(
            gunzip_bounded(&corrupt, BODY_LIMIT).unwrap_err().code,
            "protocol_error"
        );

        // Real gzip-compressed "hello world\n" (dynamic/fixed Huffman generated by standard gzip)
        let real_gz: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9,
            0xc9, 0x57, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0xe1, 0x02, 0x00, 0x2d, 0x3b, 0x08, 0xaf,
            0x0c, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            gunzip_bounded(real_gz, BODY_LIMIT).unwrap(),
            b"hello world\n"
        );
    }
}
