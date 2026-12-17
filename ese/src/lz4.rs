// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of this
// file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent versions as
// allowed by the RPL, and You may not copy or use this file in either source code or executable
// form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT WARRANTY
// OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH WARRANTIES,
// INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing rights
// and limitations under the RPL.

//! LZ4 blocks (the block format of the LZ4 specification), which ESE uses
//! from Windows 11 (`JET_efvLz4Compression`) for compressed values and for
//! the page images of split and merge log records.
//!
//! A block is a series of sequences: a token (literal count in its high
//! four bits, match length minus four in its low four, either continued by
//! bytes of 255 and a last one), the literals, then a 16-bit little-endian
//! offset back into the output and the match; the last sequence has
//! literals only. Decoding is bounds-checked and stops at `size` bytes.

/// The `size` bytes LZ4 block `input` decodes to.
pub(crate) fn decompress(input: &[u8], size: usize) -> Result<Vec<u8>, String> {
    let mut output = Vec::with_capacity(size);
    let mut at = 0usize;
    let cut = || "LZ4 block cut short".to_owned();
    let length = |at: &mut usize, mut value: usize| -> Result<usize, String> {
        if value == 15 {
            loop {
                let byte = *input.get(*at).ok_or_else(cut)?;
                *at += 1;
                value += usize::from(byte);
                if byte != 255 {
                    break;
                }
            }
        }
        Ok(value)
    };
    while output.len() < size {
        let token = *input.get(at).ok_or_else(cut)?;
        at += 1;
        let literals = length(&mut at, usize::from(token >> 4))?;
        let bytes = input.get(at..at + literals).ok_or_else(cut)?;
        if output.len() + literals > size {
            return Err(format!("LZ4 block longer than its {size} bytes"));
        }
        output.extend_from_slice(bytes);
        at += literals;
        if at == input.len() || output.len() == size {
            break;
        }
        let offset = usize::from(u16::from_le_bytes([
            *input.get(at).ok_or_else(cut)?,
            *input.get(at + 1).ok_or_else(cut)?,
        ]));
        at += 2;
        if offset == 0 || offset > output.len() {
            return Err(format!(
                "LZ4 match {offset} bytes back, {} written",
                output.len()
            ));
        }
        let matched = length(&mut at, usize::from(token & 0x0f))? + 4;
        if output.len() + matched > size {
            return Err(format!("LZ4 block longer than its {size} bytes"));
        }
        let start = output.len() - offset;
        for index in 0..matched {
            let byte = output[start + index];
            output.push(byte);
        }
    }
    if output.len() != size {
        return Err(format!(
            "LZ4 block of {} bytes, {size} expected",
            output.len()
        ));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_and_overlapping_matches_decode() {
        // "abc" then a match 3 back of 9 bytes: "abcabcabcabc", then "!".
        let block = [0x35, b'a', b'b', b'c', 3, 0, 0x10, b'!'];
        assert_eq!(decompress(&block, 13).unwrap(), b"abcabcabcabc!");
    }

    #[test]
    fn long_lengths_continue_with_255() {
        // 20 literals (15 + 5), then a match of 4 + 15 + 255 + 1 = 275 bytes.
        let mut block = vec![0xff, 5];
        block.extend(std::iter::repeat_n(b'x', 20));
        block.extend([1, 0, 255, 1]);
        let out = decompress(&block, 295).unwrap();
        assert_eq!(out.len(), 295);
        assert!(out.iter().all(|&byte| byte == b'x'));
    }

    #[test]
    fn damage_is_an_error() {
        assert!(decompress(&[0x10], 1).is_err());
        assert!(
            decompress(&[0x11, b'a', 9, 0], 10).is_err(),
            "offset past the output"
        );
        assert!(decompress(&[0x10, b'a'], 2).is_err(), "too short");
        assert!(decompress(&[0x20, b'a', b'b'], 1).is_err(), "too long");
    }
}
