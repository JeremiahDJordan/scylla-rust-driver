//! CQL protocol-level representation of a CEP-57 `TRIE_MUTATION` (opcode 17) request.

use bytes::BufMut;
use uuid::Uuid;

use crate::frame::ProtocolVersion;
use crate::frame::frame_errors::{CqlRequestSerializationError, TrieMutationSerializationError};
use crate::frame::request::{RequestOpcode, SerializableRequest};
use crate::frame::trie::vint::{compute_unsigned_vint_size, write_unsigned_vint_u32};
use crate::frame::trie::{
    TRIE_MUTATION_FLAG_HAS_CLIENT_TIMESTAMP, TRIE_MUTATION_FLAG_HAS_NOW_IN_SEC,
    TRIE_MUTATION_FLAG_HAS_SERIAL_CONSISTENCY, TRIE_MUTATION_FLAG_LOGGED_BATCH,
};
use crate::frame::types::{self, Consistency, SerialConsistency};

/// One partition-update entry inside a `TRIE_MUTATION` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrieMutationEntry<'a> {
    /// Prepared statement ID (MD5 digest).
    pub statement_id: &'a [u8],
    /// Schema fingerprint from `TrieWriteTemplate`.
    pub template_schema_fingerprint: i64,
    /// Target table UUID.
    pub table_id: Uuid,
    /// Pre-encoded `TriePartitionUpdateSerializer` payload bytes.
    pub trie_partition_update_bytes: &'a [u8],
}

/// Native-protocol `TRIE_MUTATION` (opcode 17) request frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrieMutation<'a> {
    /// Write consistency level.
    pub consistency: Consistency,
    /// Request flags (`TRIE_MUTATION_FLAG_*`).
    pub flags: i32,
    /// Optional client timestamp (written when `TRIE_MUTATION_FLAG_HAS_CLIENT_TIMESTAMP` is set).
    pub default_timestamp: Option<i64>,
    /// Optional client `now_in_sec` (written when `TRIE_MUTATION_FLAG_HAS_NOW_IN_SEC` is set).
    pub now_in_sec: Option<i64>,
    /// Optional serial consistency (written when `TRIE_MUTATION_FLAG_HAS_SERIAL_CONSISTENCY` is set).
    pub serial_consistency: Option<SerialConsistency>,
    /// Entries to apply.
    pub entries: &'a [TrieMutationEntry<'a>],
}

impl SerializableRequest for TrieMutation<'_> {
    const OPCODE: RequestOpcode = RequestOpcode::TrieMutation;

    fn serialize(&self, buf: &mut Vec<u8>) -> Result<(), CqlRequestSerializationError> {
        if self.entries.is_empty() || self.entries.len() > usize::from(u16::MAX) {
            return Err(
                TrieMutationSerializationError::InvalidEntryCount(self.entries.len()).into(),
            );
        }
        let known_flags = TRIE_MUTATION_FLAG_HAS_CLIENT_TIMESTAMP
            | TRIE_MUTATION_FLAG_HAS_NOW_IN_SEC
            | TRIE_MUTATION_FLAG_HAS_SERIAL_CONSISTENCY
            | TRIE_MUTATION_FLAG_LOGGED_BATCH;
        if (self.flags & !known_flags) != 0 {
            return Err(TrieMutationSerializationError::InconsistentFlags.into());
        }
        let has_ts = (self.flags & TRIE_MUTATION_FLAG_HAS_CLIENT_TIMESTAMP) != 0;
        let has_now = (self.flags & TRIE_MUTATION_FLAG_HAS_NOW_IN_SEC) != 0;
        let has_serial = (self.flags & TRIE_MUTATION_FLAG_HAS_SERIAL_CONSISTENCY) != 0;
        if has_ts != self.default_timestamp.is_some()
            || has_now != self.now_in_sec.is_some()
            || has_serial != self.serial_consistency.is_some()
        {
            return Err(TrieMutationSerializationError::InconsistentFlags.into());
        }
        for e in self.entries {
            if e.trie_partition_update_bytes.is_empty() {
                return Err(TrieMutationSerializationError::EmptyPayload.into());
            }
        }
        types::write_consistency(self.consistency, buf);
        buf.put_i32(self.flags);
        if has_ts {
            buf.put_i64(self.default_timestamp.unwrap());
        }
        if has_now {
            buf.put_i64(self.now_in_sec.unwrap());
        }
        if has_serial {
            types::write_serial_consistency(self.serial_consistency.unwrap(), buf);
        }
        let entry_count = u32::try_from(self.entries.len())
            .map_err(TrieMutationSerializationError::FieldSerialization)?;
        write_unsigned_vint_u32(entry_count, buf);
        for e in self.entries {
            types::write_short_bytes(e.statement_id, buf)
                .map_err(TrieMutationSerializationError::FieldSerialization)?;
            buf.put_i64(e.template_schema_fingerprint);
            buf.put_slice(e.table_id.as_bytes());
            let payload_len = u32::try_from(e.trie_partition_update_bytes.len())
                .map_err(TrieMutationSerializationError::FieldSerialization)?;
            write_unsigned_vint_u32(payload_len, buf);
            buf.put_slice(e.trie_partition_update_bytes);
        }
        Ok(())
    }

    fn serialized_size_hint(&self) -> (usize, Option<usize>) {
        let mut size = size_of::<u16>() + size_of::<i32>();
        if (self.flags & TRIE_MUTATION_FLAG_HAS_CLIENT_TIMESTAMP) != 0 {
            size += size_of::<i64>();
        }
        if (self.flags & TRIE_MUTATION_FLAG_HAS_NOW_IN_SEC) != 0 {
            size += size_of::<i64>();
        }
        if (self.flags & TRIE_MUTATION_FLAG_HAS_SERIAL_CONSISTENCY) != 0
            && self.serial_consistency.is_some()
        {
            size += size_of::<u16>();
        }
        size += compute_unsigned_vint_size(self.entries.len() as u64);
        for e in self.entries {
            size += size_of::<u16>()
                + e.statement_id.len()
                + size_of::<i64>()
                + 16
                + compute_unsigned_vint_size(e.trie_partition_update_bytes.len() as u64)
                + e.trie_partition_update_bytes.len();
        }
        (size, Some(size))
    }

    fn serialize_for_version(
        &self,
        version: ProtocolVersion,
        buf: &mut Vec<u8>,
    ) -> Result<(), CqlRequestSerializationError> {
        if version < ProtocolVersion::V5 {
            return Err(TrieMutationSerializationError::UnsupportedProtocolVersion.into());
        }
        self.serialize(buf)
    }

    fn serialized_size_hint_for_version(
        &self,
        _version: ProtocolVersion,
    ) -> (usize, Option<usize>) {
        self.serialized_size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_flags_unflagged_fields_and_empty_payloads() {
        let valid_entry = TrieMutationEntry {
            statement_id: b"stmt",
            template_schema_fingerprint: 1,
            table_id: Uuid::nil(),
            trie_partition_update_bytes: &[1, 2, 3],
        };
        let mut buf = Vec::new();

        // Unknown flag bit (0x08 is LOGGED_BATCH, so test 0x10)
        let unknown_flag = TrieMutation {
            consistency: Consistency::One,
            flags: 0x10,
            default_timestamp: None,
            now_in_sec: None,
            serial_consistency: None,
            entries: &[valid_entry],
        };
        assert!(unknown_flag.serialize(&mut buf).is_err());

        // Logged batch flag (0x08) must be accepted
        let logged_batch = TrieMutation {
            consistency: Consistency::One,
            flags: TRIE_MUTATION_FLAG_LOGGED_BATCH,
            default_timestamp: None,
            now_in_sec: None,
            serial_consistency: None,
            entries: &[valid_entry],
        };
        buf.clear();
        assert!(logged_batch.serialize(&mut buf).is_ok());

        // Unflagged optional field
        let unflagged_ts = TrieMutation {
            consistency: Consistency::One,
            flags: 0,
            default_timestamp: Some(1234),
            now_in_sec: None,
            serial_consistency: None,
            entries: &[valid_entry],
        };
        assert!(unflagged_ts.serialize(&mut buf).is_err());

        // Empty payload
        let empty_entry = TrieMutationEntry {
            trie_partition_update_bytes: &[],
            ..valid_entry
        };
        let empty_payload = TrieMutation {
            consistency: Consistency::One,
            flags: 0,
            default_timestamp: None,
            now_in_sec: None,
            serial_consistency: None,
            entries: &[empty_entry],
        };
        assert!(empty_payload.serialize(&mut buf).is_err());
    }
}
