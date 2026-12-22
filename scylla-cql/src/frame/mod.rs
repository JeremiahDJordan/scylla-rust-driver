//! Abstractions of the CQL wire protocol:
//! - request and response frames' representation and ser/de;
//! - frame header and body;
//! - serialization and deserialization of low-level CQL protocol types;
//! - protocol features negotiation;
//! - compression, tracing, custom payload support;
//! - consistency levels;
//! - errors that can occur during the above operations.
//!

pub use scylla_cql_core::frame::frame_errors;
pub use scylla_cql_core::frame::protocol_features;
pub use scylla_cql_core::frame::trie;
pub mod request;
pub mod response;
pub mod segment;
pub mod server_event_type;
pub mod types;

use bytes::{BufMut, Bytes};
use frame_errors::{
    CqlRequestSerializationError, FrameBodyExtensionsParseError, FrameHeaderParseError,
    LowLevelDeserializationError,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use request::SerializableRequest;
use response::ResponseOpcode;

const HEADER_SIZE: usize = 9;

pub mod flag {
    //! Frame flags

    /// The frame contains a compressed body.
    pub const COMPRESSION: u8 = 0x01;

    /// The frame contains tracing ID.
    pub const TRACING: u8 = 0x02;

    /// The frame contains a custom payload.
    pub const CUSTOM_PAYLOAD: u8 = 0x04;

    /// The frame contains warnings.
    pub const WARNING: u8 = 0x08;
}

// Re-export stable public types from scylla-cql-core.
pub use scylla_cql_core::frame::{
    Authenticator, Compression, CompressionFromStrError, ProtocolVersion, TryFromPrimitiveError,
};

/// A serialized CQL request frame, nearly ready to be sent over the wire.
///
/// The only difference from a real frame is that it does not contain the stream number yet.
/// The stream number is set by the `set_stream` method before sending.
pub struct SerializedRequest {
    data: Vec<u8>,
}

impl SerializedRequest {
    /// Creates a new serialized request frame from a request object.
    ///
    /// # Parameters
    /// - `req`: The request object to serialize. Must implement `SerializableRequest`.
    /// - `compression`: An optional compression algorithm to use for the request body.
    /// - `tracing`: A boolean indicating whether to request tracing information in the response.
    pub fn make<R: SerializableRequest>(
        req: &R,
        compression: Option<Compression>,
        tracing: bool,
    ) -> Result<SerializedRequest, CqlRequestSerializationError> {
        Self::make_for_version(req, ProtocolVersion::V4, compression, tracing)
    }

    /// Like [`make`](Self::make), for the given protocol version. v5 compresses
    /// segments rather than messages, so `compression` applies to v4 only.
    pub fn make_for_version<R: SerializableRequest>(
        req: &R,
        version: ProtocolVersion,
        compression: Option<Compression>,
        tracing: bool,
    ) -> Result<SerializedRequest, CqlRequestSerializationError> {
        let compression = compression.filter(|_| version == ProtocolVersion::V4);
        let mut flags = 0;
        let mut data;

        if let Some(compression) = compression {
            flags |= flag::COMPRESSION;
            data = COMPRESSION_SCRATCH.with_borrow_mut(|scratch| {
                scratch.body.clear();
                let result = req
                    .serialize_for_version(version, &mut scratch.body)
                    .and_then(|()| {
                        let body = &scratch.body;
                        match compression {
                            Compression::Lz4 => {
                                let mut data = Vec::with_capacity(
                                    HEADER_SIZE
                                        + size_of::<u32>()
                                        + lz4_flex::block::get_maximum_output_size(body.len()),
                                );
                                data.resize(HEADER_SIZE, 0);
                                lz4_compress_append(body, &mut scratch.lz4_table, &mut data);
                                Ok(data)
                            }
                            Compression::Snappy => {
                                let mut data = vec![0; HEADER_SIZE];
                                compress_append(body, compression, &mut data)?;
                                Ok(data)
                            }
                        }
                    });
                // Don't keep the memory of an unusually large request.
                scratch.body.clear();
                scratch.body.shrink_to(SCRATCH_KEPT_CAPACITY);
                result
            })?;
        } else {
            let (min_body_size, max_body_size) = req.serialized_size_hint_for_version(version);
            data = Vec::with_capacity(HEADER_SIZE + min_body_size);
            data.resize(HEADER_SIZE, 0);
            req.serialize_for_version(version, &mut data)?;
            let body_size = data.len() - HEADER_SIZE;
            debug_assert!(
                min_body_size <= body_size && max_body_size.is_none_or(|max| body_size <= max),
                "serialized_size_hint() does not match the serialized body"
            );
        }

        if tracing {
            flags |= flag::TRACING;
        }

        data[0] = version.as_u8();
        data[1] = flags;
        // Leave space for the stream number
        data[4] = R::OPCODE as u8;

        let req_size = (data.len() - HEADER_SIZE) as u32;
        data[5..9].copy_from_slice(&req_size.to_be_bytes());

        Ok(Self { data })
    }

    /// Sets the stream number for this request frame.
    /// Intended to be called before sending the request,
    /// once a stream ID has been assigned.
    pub fn set_stream(&mut self, stream: i16) {
        self.data[2..4].copy_from_slice(&stream.to_be_bytes());
    }

    /// Returns the serialized frame data, including the header and body.
    pub fn get_data(&self) -> &[u8] {
        &self.data[..]
    }
}

/// Parts of the frame header which are not determined by the request/response type.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct FrameParams {
    /// The version of the frame protocol: 4 or 5.
    /// The most significant bit (0x80) is treated specially:
    /// it indicates whether the frame is from the client or server.
    pub version: u8,

    /// Flags for the frame, indicating features like compression, tracing, etc.
    pub flags: u8,

    /// The stream ID for this frame, which allows matching requests and responses
    /// in a multiplexed connection.
    pub stream: i16,
}

impl Default for FrameParams {
    fn default() -> Self {
        Self {
            version: 0x04,
            flags: 0x00,
            stream: 0,
        }
    }
}

/// Reads a response frame from the provided reader (usually, a socket).
/// Then parses and validates the frame header and extracts the body.
pub async fn read_response_frame(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<(FrameParams, ResponseOpcode, Bytes), FrameHeaderParseError> {
    let mut raw_header = [0u8; HEADER_SIZE];
    reader
        .read_exact(&mut raw_header[..])
        .await
        .map_err(FrameHeaderParseError::HeaderIoError)?;

    let (frame_params, opcode, length) = parse_envelope_header(raw_header)?;

    // Every successful write gets a RESULT Void response, so serving its body
    // from a static buffer saves an allocation per write.
    let body = if opcode == ResponseOpcode::Result && length == VOID_RESULT_BODY.len() {
        let mut raw_body = [0u8; VOID_RESULT_BODY.len()];
        read_response_body(reader, &mut raw_body[..], length).await?;
        if raw_body == VOID_RESULT_BODY {
            Bytes::from_static(&VOID_RESULT_BODY)
        } else {
            Bytes::copy_from_slice(&raw_body)
        }
    } else {
        let mut raw_body = Vec::with_capacity(length).limit(length);
        read_response_body(reader, &mut raw_body, length).await?;
        raw_body.into_inner().into()
    };

    Ok((frame_params, opcode, body))
}

/// Parses and validates a response envelope's header; returns its parameters,
/// opcode and body length.
pub(crate) fn parse_envelope_header(
    raw_header: [u8; HEADER_SIZE],
) -> Result<(FrameParams, ResponseOpcode, usize), FrameHeaderParseError> {
    let [version, flags, stream_hi, stream_lo, opcode, length @ ..] = raw_header;

    if version & 0x80 != 0x80 {
        return Err(FrameHeaderParseError::FrameFromClient);
    }
    if ProtocolVersion::from_u8(version & 0x7F).is_none() {
        return Err(FrameHeaderParseError::VersionNotSupported(version & 0x7f));
    }

    let frame_params = FrameParams {
        version,
        flags,
        stream: i16::from_be_bytes([stream_hi, stream_lo]),
    };
    let opcode = ResponseOpcode::try_from(opcode)?;
    let length = u32::from_be_bytes(length) as usize;
    Ok((frame_params, opcode, length))
}

/// Body of a RESULT response of kind Void.
static VOID_RESULT_BODY: [u8; 4] = 0x0001_i32.to_be_bytes();

/// Fills `body` from `reader`. `length` is the length of the whole body.
async fn read_response_body(
    reader: &mut (impl AsyncRead + Unpin),
    mut body: impl BufMut,
    length: usize,
) -> Result<(), FrameHeaderParseError> {
    while body.has_remaining_mut() {
        let n = reader
            .read_buf(&mut body)
            .await
            .map_err(|err| FrameHeaderParseError::BodyChunkIoError(body.remaining_mut(), err))?;
        if n == 0 {
            // EOF, too early
            return Err(FrameHeaderParseError::ConnectionClosed(
                body.remaining_mut(),
                length,
            ));
        }
    }
    Ok(())
}

/// Represents the already parsed response body extensions,
/// including trace ID, warnings, and custom payload,
/// and the remaining body raw data.
pub struct ResponseBodyWithExtensions {
    /// The trace ID if tracing was requested in the request.
    ///
    /// This can be used to issue a follow-up request to the server
    /// to get detailed tracing information about the request.
    pub trace_id: Option<Uuid>,

    /// Warnings returned by the server, if any.
    pub warnings: Vec<String>,

    /// Custom payload (see [the CQL protocol description of the feature](https://github.com/apache/cassandra/blob/a39f3b066f010d465a1be1038d5e06f1e31b0391/doc/native_protocol_v4.spec#L276))
    /// returned by the server, if any.
    pub custom_payload: Option<HashMap<String, Bytes>>,

    /// The remaining body data after parsing the extensions.
    pub body: Bytes,
}

/// Decompresses the response body if compression is enabled,
/// and parses any extensions like trace ID, warnings, and custom payload.
pub fn parse_response_body_extensions(
    flags: u8,
    compression: Option<Compression>,
    mut body: Bytes,
) -> Result<ResponseBodyWithExtensions, FrameBodyExtensionsParseError> {
    if flags & flag::COMPRESSION != 0 {
        if let Some(compression) = compression {
            body = decompress(&body, compression)?.into();
        } else {
            return Err(FrameBodyExtensionsParseError::NoCompressionNegotiated);
        }
    }

    let trace_id = if flags & flag::TRACING != 0 {
        let trace_id = types::parse_prefix(&mut body, types::read_uuid)
            .map_err(FrameBodyExtensionsParseError::TraceIdParse)?;
        Some(trace_id)
    } else {
        None
    };

    let warnings = if flags & flag::WARNING != 0 {
        types::parse_prefix(&mut body, types::read_string_list)
            .map_err(FrameBodyExtensionsParseError::WarningsListParse)?
    } else {
        Vec::new()
    };

    let custom_payload = if flags & flag::CUSTOM_PAYLOAD != 0 {
        let payload_map = types::parse_prefix(&mut body, types::read_bytes_map)
            .map_err(FrameBodyExtensionsParseError::CustomPayloadMapParse)?;
        Some(payload_map)
    } else {
        None
    };

    Ok(ResponseBodyWithExtensions {
        trace_id,
        warnings,
        custom_payload,
        body,
    })
}

/// Per-thread buffers for compressing request bodies, reused across requests.
struct CompressionScratch {
    body: Vec<u8>,
    lz4_table: lz4_flex::block::CompressTable,
}

const SCRATCH_KEPT_CAPACITY: usize = 64 * 1024;

thread_local! {
    static COMPRESSION_SCRATCH: RefCell<CompressionScratch> = RefCell::new(CompressionScratch {
        body: Vec::new(),
        lz4_table: lz4_flex::block::CompressTable::default(),
    });
}

/// Appends the v4 LZ4 encoding of `input` (its length, then the compressed
/// block) to `out`, compressing in place with a reused hash table.
fn lz4_compress_append(
    input: &[u8],
    table: &mut lz4_flex::block::CompressTable,
    out: &mut Vec<u8>,
) {
    out.put_u32(input.len() as u32);
    let start = out.len();
    out.resize(
        start + lz4_flex::block::get_maximum_output_size(input.len()),
        0,
    );
    // lz4_flex switches a table to its larger variant for inputs of 65535 bytes
    // or more. Those get a table of their own, so that the reused one stays small.
    let len = if input.len() < u16::MAX as usize {
        lz4_flex::block::compress_into_with_table(input, &mut out[start..], table)
    } else {
        lz4_flex::block::compress_into(input, &mut out[start..])
    }
    .expect("the output has the maximum compressed size");
    out.truncate(start + len);
}

/// Maximum expansion ratio of an LZ4 block.
const LZ4_MAX_RATIO: usize = 255;

/// Decompresses an LZ4 block of at most `uncomp_len` bytes.
///
/// Uses an unzeroed allocation plus explicit zero-fill instead of
/// `lz4_flex::decompress` because for allocations over 32 KiB, jemalloc returns
/// zeroed-allocation pages to the OS, causing page faults when decompressing
/// into them. Because the buffer is zeroed eagerly, its size is capped at the
/// maximum output `block` can produce regardless of `uncomp_len`.
#[expect(clippy::slow_vector_initialization)]
pub(crate) fn lz4_decompress(
    block: &[u8],
    uncomp_len: usize,
) -> Result<Vec<u8>, lz4_flex::block::DecompressError> {
    let max_len = uncomp_len.min(block.len().saturating_mul(LZ4_MAX_RATIO));
    let mut out = Vec::with_capacity(max_len);
    out.resize(max_len, 0);
    let len = lz4_flex::block::decompress_into(block, &mut out)?;
    out.truncate(len);
    Ok(out)
}

/// Compresses the request body using the specified compression algorithm,
/// appending the compressed data to the provided output buffer.
pub fn compress_append(
    uncomp_body: &[u8],
    compression: Compression,
    out: &mut Vec<u8>,
) -> Result<(), CqlRequestSerializationError> {
    match compression {
        Compression::Lz4 => {
            COMPRESSION_SCRATCH.with_borrow_mut(|scratch| {
                lz4_compress_append(uncomp_body, &mut scratch.lz4_table, out)
            });
            Ok(())
        }
        Compression::Snappy => {
            let old_size = out.len();
            out.resize(old_size + snap::raw::max_compress_len(uncomp_body.len()), 0);
            let compressed_size = snap::raw::Encoder::new()
                .compress(uncomp_body, &mut out[old_size..])
                .map_err(|err| CqlRequestSerializationError::SnapCompressError(Arc::new(err)))?;
            out.truncate(old_size + compressed_size);
            Ok(())
        }
    }
}

/// Deompresses the response body using the specified compression algorithm
/// and returns the decompressed data as an owned buffer.
pub fn decompress(
    comp_body: &[u8],
    compression: Compression,
) -> Result<Vec<u8>, FrameBodyExtensionsParseError> {
    match compression {
        Compression::Lz4 => {
            let (uncomp_len, comp_body) = comp_body.split_first_chunk::<4>().ok_or_else(|| {
                FrameBodyExtensionsParseError::Lz4DecompressError(Arc::new(
                    LowLevelDeserializationError::IoError(Arc::new(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "lz4 frame body is shorter than its 4-byte size prefix",
                    ))),
                ))
            })?;
            let uncomp_len = u32::from_be_bytes(*uncomp_len) as usize;
            let uncomp_body = lz4_decompress(comp_body, uncomp_len)
                .map_err(|err| FrameBodyExtensionsParseError::Lz4DecompressError(Arc::new(err)))?;
            Ok(uncomp_body)
        }
        Compression::Snappy => snap::raw::Decoder::new()
            .decompress_vec(comp_body)
            .map_err(|err| FrameBodyExtensionsParseError::SnapDecompressError(Arc::new(err))),
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_lz4_compress() {
        let mut out = Vec::from(&b"Hello"[..]);
        let uncomp_body = b", World!";
        let compression = Compression::Lz4;
        let expect = vec![
            72, 101, 108, 108, 111, 0, 0, 0, 8, 128, 44, 32, 87, 111, 114, 108, 100, 33,
        ];

        compress_append(uncomp_body, compression, &mut out).unwrap();
        assert_eq!(expect, out);
    }

    #[test]
    fn test_lz4_compressed_request_round_trip() {
        let query = request::Query {
            contents: "abcd".repeat(1000).into(),
            parameters: Default::default(),
        };
        let body = query.to_bytes().unwrap();
        let frame = SerializedRequest::make(&query, Some(Compression::Lz4), false).unwrap();
        let data = frame.get_data();
        // The scratch buffer doesn't keep the memory of a large body.
        let large = request::Query {
            contents: "x".repeat(2 * SCRATCH_KEPT_CAPACITY).into(),
            parameters: Default::default(),
        };
        SerializedRequest::make(&large, Some(Compression::Lz4), false).unwrap();
        COMPRESSION_SCRATCH
            .with_borrow(|scratch| assert!(scratch.body.capacity() <= SCRATCH_KEPT_CAPACITY));
        assert_eq!(data[1] & flag::COMPRESSION, flag::COMPRESSION);
        assert_eq!(
            u32::from_be_bytes(data[5..9].try_into().unwrap()) as usize,
            data.len() - HEADER_SIZE
        );
        assert_eq!(
            decompress(&data[HEADER_SIZE..], Compression::Lz4).unwrap(),
            body
        );
    }

    #[test]
    fn test_v5_messages_are_not_compressed() {
        let query = request::Query {
            contents: "a".repeat(1000).into(),
            parameters: Default::default(),
        };
        let make = |compression| {
            SerializedRequest::make_for_version(&query, ProtocolVersion::V5, compression, false)
                .unwrap()
        };
        assert_eq!(
            make(Some(Compression::Lz4)).get_data(),
            make(None).get_data()
        );
    }

    #[test]
    fn test_lz4_reused_table_stays_small() {
        // Only 4-byte sequences repeat in `small`: lz4_flex's larger table hashes
        // 5 bytes and would compress it differently.
        let small: Vec<u8> = (b' '..=b'~')
            .flat_map(|c| [b'a', b'b', b'c', b'd', c])
            .collect();
        let mut table = lz4_flex::block::CompressTable::default();
        for input in [65534, 65535, 65536]
            .map(|len| vec![b'x'; len])
            .iter()
            .chain([&small])
        {
            let mut out = Vec::new();
            lz4_compress_append(input, &mut table, &mut out);
            assert_eq!(out[4..], lz4_flex::compress(input));
            assert!(matches!(table, lz4_flex::block::CompressTable::Small(_)));
        }
    }

    #[test]
    fn test_lz4_decompress() {
        let mut comp_body = Vec::new();
        let uncomp_body = "Hello, World!".repeat(100);
        let compression = Compression::Lz4;
        compress_append(uncomp_body.as_bytes(), compression, &mut comp_body).unwrap();
        let result = decompress(&comp_body[..], compression).unwrap();
        assert_eq!(32, comp_body.len());
        assert_eq!(uncomp_body.as_bytes(), result);
    }

    #[test]
    fn test_lz4_decompress_with_wrong_length() {
        for body in [vec![b'x'; 100_000], b"Hello, World!".repeat(10), vec![]] {
            let block = lz4_flex::compress(&body);
            for len in [
                body.len(),
                body.len() + 1,
                2 * body.len(),
                u32::MAX as usize,
            ] {
                let decompressed = lz4_decompress(&block, len).unwrap();
                assert_eq!(decompressed, body);
                assert!(decompressed.capacity() <= LZ4_MAX_RATIO * block.len());
            }
            if let Some(len) = body.len().checked_sub(1) {
                lz4_decompress(&block, len).unwrap_err();
            }
        }
    }

    #[test]
    fn test_lz4_decompress_rejects_short_input() {
        // A frame body shorter than the 4-byte size prefix must return an error.
        for short in [&[][..], &[0x00][..], &[0x00, 0x00, 0x00][..]] {
            let err = decompress(short, Compression::Lz4)
                .expect_err("short lz4 frame must produce an error");
            assert!(matches!(
                err,
                FrameBodyExtensionsParseError::Lz4DecompressError(_)
            ));
        }
    }
}
