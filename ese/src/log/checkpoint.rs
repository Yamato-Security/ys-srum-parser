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
//
// Portions derived from Microsoft's Extensible Storage Engine,
// https://github.com/microsoft/Extensible-Storage-Engine, Copyright (c) Microsoft Corporation,
// MIT License (LICENSE-MIT-ESE).

//! The checkpoint file (`<base>.chk`, `CHECKPOINT`): where soft recovery
//! starts replaying, the log signature, and the databases attached. ESE
//! writes it twice, the second copy (the shadow) 4 KiB in; a damaged first
//! copy gives way to the shadow.

use super::{
    Attachment, FILE_TYPE_CHECKPOINT, FILE_TYPE_OFFSET, HEADER_SIZE, LogError, LogPosition,
    Signature, attachments,
};
use crate::bytes::u32_at;
use crate::checksum;

/// Field offsets (`CHECKPOINT_FIXED`).
const CHECKPOINT: usize = 12;
const SIGNATURE: usize = 20;
const DB_CONSISTENCY: usize = 648;
const ATTACHMENTS: usize = 679;

/// A checkpoint file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// Where redo starts (`lgposCheckpoint`): every change before it is in
    /// the databases.
    pub checkpoint: LogPosition,
    /// Where every attached database was consistent (`lgposDbConsistency`),
    /// unset in older versions.
    pub db_consistency: LogPosition,
    /// The log signature.
    pub signature: Signature,
    /// The attached databases.
    pub attachments: Vec<Attachment>,
    /// Whether it was read from the shadow copy, the first being damaged.
    pub from_shadow: bool,
}

impl Checkpoint {
    /// Parse a checkpoint file.
    ///
    /// # Errors
    /// When neither copy is a checkpoint header with a valid checksum.
    pub fn parse(bytes: &[u8]) -> Result<Self, LogError> {
        let first = Self::parse_copy(bytes.get(..HEADER_SIZE).ok_or(LogError::TooShort {
            found: bytes.len(),
            needed: HEADER_SIZE,
        })?);
        match first {
            Ok(checkpoint) => Ok(checkpoint),
            Err(error) => {
                let shadow = bytes
                    .get(HEADER_SIZE..2 * HEADER_SIZE)
                    .ok_or_else(|| error.clone())?;
                let mut checkpoint = Self::parse_copy(shadow).map_err(|_| error)?;
                checkpoint.from_shadow = true;
                Ok(checkpoint)
            }
        }
    }

    fn parse_copy(header: &[u8]) -> Result<Self, LogError> {
        let file_type = u32_at(header, FILE_TYPE_OFFSET).unwrap_or_default();
        if file_type != FILE_TYPE_CHECKPOINT {
            return Err(LogError::WrongFileType(file_type));
        }
        let stored = u32_at(header, 0).unwrap_or_default();
        let computed = checksum::header(header);
        if stored != computed {
            return Err(LogError::HeaderChecksum { stored, computed });
        }
        Ok(Self {
            checkpoint: LogPosition::at(header, CHECKPOINT).unwrap_or_default(),
            db_consistency: LogPosition::at(header, DB_CONSISTENCY).unwrap_or_default(),
            signature: Signature::at(header, SIGNATURE).ok_or(LogError::TooShort {
                found: header.len(),
                needed: HEADER_SIZE,
            })?,
            attachments: attachments(header.get(ATTACHMENTS..).unwrap_or_default())
                .map_err(LogError::BadHeader)?,
            from_shadow: false,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A checkpoint file with its shadow, checkpoint at `(generation, 1, 0)`.
    pub(crate) fn checkpoint_file(generation: u32, signature: u32) -> Vec<u8> {
        let mut header = vec![0u8; HEADER_SIZE];
        header[CHECKPOINT + 2] = 1;
        header[CHECKPOINT + 4..CHECKPOINT + 8].copy_from_slice(&generation.to_le_bytes());
        header[SIGNATURE..SIGNATURE + 4].copy_from_slice(&signature.to_le_bytes());
        header[FILE_TYPE_OFFSET..FILE_TYPE_OFFSET + 4]
            .copy_from_slice(&FILE_TYPE_CHECKPOINT.to_le_bytes());
        let sum = checksum::header(&header);
        header[..4].copy_from_slice(&sum.to_le_bytes());
        let mut file = header.clone();
        file.extend(header);
        file
    }

    #[test]
    fn a_damaged_first_copy_gives_way_to_the_shadow() {
        let mut file = checkpoint_file(7, 0x1234);
        let checkpoint = Checkpoint::parse(&file).unwrap();
        assert_eq!(checkpoint.checkpoint.generation, 7);
        assert_eq!(checkpoint.signature.random, 0x1234);
        assert!(!checkpoint.from_shadow);
        file[100] ^= 1;
        assert!(Checkpoint::parse(&file).unwrap().from_shadow);
        file[HEADER_SIZE + 100] ^= 1;
        assert!(matches!(
            Checkpoint::parse(&file),
            Err(LogError::HeaderChecksum { .. })
        ));
        assert!(Checkpoint::parse(&file[..10]).is_err());
    }
}
