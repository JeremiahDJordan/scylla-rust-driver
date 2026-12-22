//! Protocol v5 framing.
//!
//! After the handshake, v5 messages ("envelopes") travel in segments: a header
//! with the payload length, a self-contained flag and a CRC24 of the header,
//! then a payload of at most [`MAX_PAYLOAD_SIZE`] bytes and its CRC32. A
//! self-contained segment holds whole envelopes; an envelope larger than a
//! payload is split over consecutive segments that aren't self-contained.
//! With LZ4, each payload is compressed on its own and the header carries both
//! lengths. All integers of the framing are little-endian. See section 2 of
//! <https://github.com/apache/cassandra/blob/trunk/doc/native_protocol_v5.spec>.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use lz4_flex::block::{CompressTable, DecompressError};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt};

use super::frame_errors::{FrameBodyExtensionsParseError, FrameHeaderParseError};
use super::response::ResponseOpcode;
use super::{
    FrameParams, HEADER_SIZE as ENVELOPE_HEADER_SIZE, VOID_RESULT_BODY, lz4_decompress,
    parse_envelope_header,
};

/// The largest payload of a segment.
pub const MAX_PAYLOAD_SIZE: usize = (1 << 17) - 1;

const HEADER_SIZE: usize = 6;
const LZ4_HEADER_SIZE: usize = 8;
const TRAILER_SIZE: usize = 4;

const CRC24_INIT: u32 = 0x875060;
const CRC24_POLY: u32 = 0x1974F0B;

/// CRC24 of the `len` low bytes of `bytes`, least significant byte first, as
/// Cassandra computes it for segment headers.
fn crc24(mut bytes: u64, len: usize) -> u32 {
    let mut crc = CRC24_INIT;
    for _ in 0..len {
        crc ^= ((bytes & 0xff) as u32) << 16;
        bytes >>= 8;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x1000000 != 0 {
                crc ^= CRC24_POLY;
            }
        }
    }
    crc
}

/// CRC32 of a payload. Cassandra starts the checksum with four extra bytes.
fn crc32(payload: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&[0xfa, 0x2d, 0x55, 0xca]);
    hasher.update(payload);
    hasher.finalize()
}

fn put_uint_le(out: &mut [u8], value: u64, len: usize) {
    out[..len].copy_from_slice(&value.to_le_bytes()[..len]);
}

/// Packs envelopes into segments, appending them to an output buffer.
pub struct SegmentEncoder {
    lz4: Option<Lz4Encoder>,
    /// Position in the output of the open uncompressed segment's header.
    open_segment: Option<usize>,
}

struct Lz4Encoder {
    /// lz4_flex switches a table to its larger variant for inputs of 65535
    /// bytes or more, so the small one is kept apart for small payloads.
    small_table: CompressTable,
    /// Created for the first large payload.
    large_table: Option<CompressTable>,
    /// The open segment's uncompressed payload.
    payload: Vec<u8>,
}

/// Maximum buffer capacity retained in `Lz4Encoder::payload` between segments.
const KEPT_PAYLOAD_CAPACITY: usize = 64 * 1024;

impl Lz4Encoder {
    fn table<'a>(
        small: &'a mut CompressTable,
        large: &'a mut Option<CompressTable>,
        input_len: usize,
    ) -> &'a mut CompressTable {
        if input_len < u16::MAX as usize {
            small
        } else {
            large.get_or_insert_with(CompressTable::large)
        }
    }
}

impl SegmentEncoder {
    /// Creates an encoder, compressing payloads with LZ4 if `lz4` is set.
    pub fn new(lz4: bool) -> Self {
        Self {
            lz4: lz4.then(|| Lz4Encoder {
                small_table: CompressTable::small(),
                large_table: None,
                payload: Vec::new(),
            }),
            open_segment: None,
        }
    }

    /// Appends a whole envelope. It goes into the open segment if it fits, into a
    /// new segment if not, and over several segments if it is larger than a
    /// payload. `out` holds whole segments only after [`finish`](Self::finish).
    pub fn push_envelope(&mut self, envelope: &[u8], out: &mut Vec<u8>) {
        if envelope.len() > MAX_PAYLOAD_SIZE {
            self.finish(out);
            for chunk in envelope.chunks(MAX_PAYLOAD_SIZE) {
                self.write_segment(chunk, false, out);
            }
            return;
        }
        if self.open_payload_len(out) + envelope.len() > MAX_PAYLOAD_SIZE {
            self.finish(out);
        }
        match &mut self.lz4 {
            Some(lz4) => lz4.payload.extend_from_slice(envelope),
            None => {
                if self.open_segment.is_none() {
                    self.open_segment = Some(out.len());
                    out.resize(out.len() + HEADER_SIZE, 0);
                }
                out.extend_from_slice(envelope);
            }
        }
    }

    /// Closes the open segment, if any.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        match &mut self.lz4 {
            Some(Lz4Encoder {
                small_table,
                large_table,
                payload,
            }) => {
                if !payload.is_empty() {
                    let table = Lz4Encoder::table(small_table, large_table, payload.len());
                    Self::write_lz4(table, payload, true, out);
                    payload.clear();
                    payload.shrink_to(KEPT_PAYLOAD_CAPACITY);
                }
            }
            None => {
                if let Some(start) = self.open_segment.take() {
                    let payload_len = out.len() - start - HEADER_SIZE;
                    Self::finish_uncompressed(out, start, payload_len, true);
                }
            }
        }
    }

    fn open_payload_len(&self, out: &[u8]) -> usize {
        match (&self.lz4, self.open_segment) {
            (Some(lz4), _) => lz4.payload.len(),
            (None, Some(start)) => out.len() - start - HEADER_SIZE,
            (None, None) => 0,
        }
    }

    /// Writes a whole segment with the given payload.
    fn write_segment(&mut self, payload: &[u8], self_contained: bool, out: &mut Vec<u8>) {
        match &mut self.lz4 {
            Some(lz4) => {
                let table =
                    Lz4Encoder::table(&mut lz4.small_table, &mut lz4.large_table, payload.len());
                Self::write_lz4(table, payload, self_contained, out)
            }
            None => {
                let start = out.len();
                out.resize(start + HEADER_SIZE, 0);
                out.extend_from_slice(payload);
                Self::finish_uncompressed(out, start, payload.len(), self_contained);
            }
        }
    }

    /// Fills in the header of the uncompressed segment at `start`, whose
    /// payload follows it, and appends the trailer.
    fn finish_uncompressed(
        out: &mut Vec<u8>,
        start: usize,
        payload_len: usize,
        self_contained: bool,
    ) {
        let mut header = payload_len as u64;
        if self_contained {
            header |= 1 << 17;
        }
        let header = header | (crc24(header, 3) as u64) << 24;
        put_uint_le(&mut out[start..], header, HEADER_SIZE);
        let crc = crc32(&out[start + HEADER_SIZE..]);
        out.extend_from_slice(&crc.to_le_bytes());
    }

    fn write_lz4(
        table: &mut CompressTable,
        payload: &[u8],
        self_contained: bool,
        out: &mut Vec<u8>,
    ) {
        let start = out.len();
        let max_len = lz4_flex::block::get_maximum_output_size(payload.len());
        out.resize(start + LZ4_HEADER_SIZE + max_len, 0);
        let compressed_len = lz4_flex::block::compress_into_with_table(
            payload,
            &mut out[start + LZ4_HEADER_SIZE..],
            table,
        )
        .expect("the output has the maximum compressed size");
        // A payload that doesn't shrink is sent as is, with an uncompressed length of 0.
        let (compressed_len, uncompressed_len) = if compressed_len < payload.len() {
            (compressed_len, payload.len())
        } else {
            out[start + LZ4_HEADER_SIZE..start + LZ4_HEADER_SIZE + payload.len()]
                .copy_from_slice(payload);
            (payload.len(), 0)
        };
        out.truncate(start + LZ4_HEADER_SIZE + compressed_len);
        let mut header = compressed_len as u64 | (uncompressed_len as u64) << 17;
        if self_contained {
            header |= 1 << 34;
        }
        let header = header | (crc24(header, 5) as u64) << 40;
        put_uint_le(&mut out[start..], header, LZ4_HEADER_SIZE);
        let crc = crc32(&out[start + LZ4_HEADER_SIZE..]);
        out.extend_from_slice(&crc.to_le_bytes());
    }
}

/// A segment payload with verified checksums.
#[derive(Debug)]
pub struct SegmentPayload {
    payload: Bytes,
    /// Uncompressed LZ4 payload length, or `None` if not compressed.
    uncompressed_len: Option<usize>,
    /// Whether the payload holds whole envelopes.
    pub self_contained: bool,
}

/// Verifies that an LZ4 segment decompressed to the exact length declared in its
/// header. `decompress_into` already fails when the output exceeds `len`, so a
/// mismatch here means the block produced fewer bytes than declared.
fn check_decompressed_len(decompressed: usize, len: usize) -> Result<(), DecompressError> {
    if decompressed == len {
        Ok(())
    } else {
        Err(DecompressError::ExpectedAnotherByte)
    }
}

impl SegmentPayload {
    /// Returns the payload bytes, decompressing them if needed.
    pub fn into_bytes(self) -> Result<Bytes, DecompressError> {
        match self.uncompressed_len {
            None => Ok(self.payload),
            Some(len) => {
                let payload = lz4_decompress(&self.payload, len)?;
                check_decompressed_len(payload.len(), len)?;
                Ok(payload.into())
            }
        }
    }

    /// Appends the payload to `out`, decompressing it if needed.
    fn append_to(&self, out: &mut BytesMut) -> Result<(), DecompressError> {
        let Some(len) = self.uncompressed_len else {
            out.extend_from_slice(&self.payload);
            return Ok(());
        };
        let start = out.len();
        out.resize(start + len, 0);
        let result = lz4_flex::block::decompress_into(&self.payload, &mut out[start..])
            .and_then(|decompressed| check_decompressed_len(decompressed, len));
        if result.is_err() {
            out.truncate(start);
        }
        result
    }

    /// Returns the header of the first envelope in the payload, if available without
    /// decompressing the segment.
    ///
    /// Returns `None` if the payload is shorter than a header or if an LZ4 block's
    /// leading literal run does not cover the full header.
    fn first_envelope_header(&self) -> Option<[u8; ENVELOPE_HEADER_SIZE]> {
        if self.uncompressed_len.is_none() {
            return self.payload.first_chunk().copied();
        }
        let (token, mut block) = self.payload.split_first()?;
        let literals = usize::from(token >> 4);
        if literals == 15 {
            // Skip extended literal-length bytes (255s terminated by a byte < 255).
            let end = block.iter().position(|&b| b != 255)?;
            block = &block[end + 1..];
        } else if literals < ENVELOPE_HEADER_SIZE {
            return None;
        }
        block.first_chunk().copied()
    }

    /// Returns the envelope header if this is a compressed self-contained segment
    /// containing a single envelope whose header is readable from the leading LZ4
    /// literals.
    fn single_envelope_header(&self) -> Option<[u8; ENVELOPE_HEADER_SIZE]> {
        let uncompressed_len = self.uncompressed_len.filter(|_| self.self_contained)?;
        let header = self.first_envelope_header()?;
        let body_len = u32::from_be_bytes(*header.last_chunk()?) as usize;
        (ENVELOPE_HEADER_SIZE + body_len == uncompressed_len).then_some(header)
    }
}

struct SegmentHeader {
    /// Payload length on the wire.
    wire_len: usize,
    /// Uncompressed LZ4 payload length, or `None` if not compressed.
    uncompressed_len: Option<usize>,
    self_contained: bool,
}

/// Reads a segment header and verifies its checksum.
async fn read_header(
    reader: &mut (impl AsyncRead + Unpin),
    lz4: bool,
) -> Result<SegmentHeader, FrameHeaderParseError> {
    let header_size = if lz4 { LZ4_HEADER_SIZE } else { HEADER_SIZE };
    let mut raw_header = [0u8; LZ4_HEADER_SIZE];
    reader
        .read_exact(&mut raw_header[..header_size])
        .await
        .map_err(FrameHeaderParseError::HeaderIoError)?;
    let header = u64::from_le_bytes(raw_header);
    let contents_len = header_size - 3;
    let contents = header & ((1 << (8 * contents_len)) - 1);
    let received_crc = (header >> (8 * contents_len)) as u32 & 0xff_ffff;
    let computed_crc = crc24(contents, contents_len);
    if received_crc != computed_crc {
        return Err(FrameHeaderParseError::SegmentHeaderChecksumMismatch {
            received: received_crc,
            computed: computed_crc,
        });
    }

    let len_at = |shift: u32| (contents >> shift) as usize & MAX_PAYLOAD_SIZE;
    // In LZ4 mode, an uncompressed length of 0 means the payload is stored uncompressed.
    let (uncompressed_len, self_contained_bit) = if lz4 { (len_at(17), 34) } else { (0, 17) };
    Ok(SegmentHeader {
        wire_len: len_at(0),
        uncompressed_len: (uncompressed_len != 0).then_some(uncompressed_len),
        self_contained: contents & (1 << self_contained_bit) != 0,
    })
}

/// Reads a payload of `len` bytes and appends it to `out` once its checksum is verified.
async fn read_payload(
    reader: &mut (impl AsyncRead + Unpin),
    out: &mut BytesMut,
    len: usize,
) -> Result<(), FrameHeaderParseError> {
    out.reserve(len + TRAILER_SIZE);
    // Read into `out`'s spare capacity via a split-off tail so `out` stays
    // unchanged on error or cancellation, and reattach it without copying once
    // the checksum passes.
    let mut tail = out.split_off(out.len());
    let mut rest = (&mut tail).limit(len + TRAILER_SIZE);
    while rest.has_remaining_mut() {
        let result = match reader.read_buf(&mut rest).await {
            Ok(0) => Err(std::io::ErrorKind::UnexpectedEof.into()),
            result => result,
        };
        result.map_err(|err| FrameHeaderParseError::BodyChunkIoError(rest.remaining_mut(), err))?;
    }
    let (payload, trailer) = tail.split_at(len);
    let received = u32::from_le_bytes(trailer.try_into().unwrap());
    let computed = crc32(payload);
    if received != computed {
        return Err(FrameHeaderParseError::SegmentPayloadChecksumMismatch { received, computed });
    }
    tail.truncate(len);
    out.unsplit(tail);
    Ok(())
}

/// Reads one segment from `reader` and verifies its checksums.
pub async fn read_segment(
    reader: &mut (impl AsyncRead + Unpin),
    lz4: bool,
) -> Result<SegmentPayload, FrameHeaderParseError> {
    let header = read_header(reader, lz4).await?;
    read_segment_payload(reader, header).await
}

async fn read_segment_payload(
    reader: &mut (impl AsyncRead + Unpin),
    header: SegmentHeader,
) -> Result<SegmentPayload, FrameHeaderParseError> {
    let mut payload = BytesMut::with_capacity(header.wire_len + TRAILER_SIZE);
    read_payload(reader, &mut payload, header.wire_len).await?;
    Ok(SegmentPayload {
        payload: payload.freeze(),
        uncompressed_len: header.uncompressed_len,
        self_contained: header.self_contained,
    })
}

/// A response envelope taken out of a segment payload.
pub type ResponseEnvelope = (FrameParams, ResponseOpcode, ResponseBody);

/// The body of a response envelope.
#[derive(Debug)]
pub enum ResponseBody {
    /// Uncompressed response body bytes.
    Bytes(Bytes),
    /// A still-compressed segment containing only this envelope.
    ///
    /// Decompression is deferred to the task awaiting the response so it does
    /// not block the connection reader from dispatching other responses.
    Segment(SegmentPayload),
}

impl ResponseBody {
    /// Returns the body bytes, decompressing the segment if needed.
    pub fn into_bytes(self) -> Result<Bytes, FrameBodyExtensionsParseError> {
        match self {
            Self::Bytes(body) => Ok(body),
            Self::Segment(segment) => {
                let mut envelope = segment.into_bytes().map_err(|err| {
                    FrameBodyExtensionsParseError::Lz4DecompressError(Arc::new(err))
                })?;
                envelope.advance(envelope.len().min(ENVELOPE_HEADER_SIZE));
                Ok(envelope)
            }
        }
    }
}

/// Takes response envelopes out of segment payloads.
#[derive(Default)]
pub struct EnvelopeAssembler {
    /// The rest of the last self-contained payload.
    payload: Bytes,
    /// The parts received so far of an envelope split over several segments.
    partial: BytesMut,
    /// An envelope whose segment is still compressed.
    compressed: Option<ResponseEnvelope>,
}

impl EnvelopeAssembler {
    /// Reads the next segment from `reader` and feeds it into the assembler.
    /// Call this once [`next_envelope`](Self::next_envelope) returns `None`.
    ///
    /// Uncompressed continuation segments of a split envelope are read directly
    /// into the assembly buffer; the first segment (which supplies the envelope
    /// length) and compressed segments are read into a separate buffer first.
    ///
    /// Not cancel-safe: if this fails or is dropped mid-read, `reader` is left
    /// at an arbitrary byte offset and must not be reused, though no unverified
    /// segment bytes are added to the assembler.
    pub async fn read_segment(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        lz4: bool,
    ) -> Result<(), FrameHeaderParseError> {
        let header = read_header(reader, lz4).await?;
        if header.self_contained || header.uncompressed_len.is_some() || self.partial.is_empty() {
            return self.push(read_segment_payload(reader, header).await?);
        }
        read_payload(reader, &mut self.partial, header.wire_len).await
    }

    /// Adds the payload of the next segment.
    fn push(&mut self, segment: SegmentPayload) -> Result<(), FrameHeaderParseError> {
        debug_assert!(self.payload.is_empty());
        if segment.self_contained {
            if !self.partial.is_empty() {
                return Err(FrameHeaderParseError::MalformedSegment(
                    "self-contained segment in the middle of a split message",
                ));
            }
            if let Some(header) = segment.single_envelope_header() {
                let (params, opcode, _) = parse_envelope_header(header)?;
                self.compressed = Some((params, opcode, ResponseBody::Segment(segment)));
                return Ok(());
            }
            self.payload = decompress(segment)?;
        } else {
            // A part of a single large envelope.
            if self.partial.is_empty()
                && let Some(header) = segment.first_envelope_header()
            {
                let (_, _, length) = parse_envelope_header(header)?;
                // Leave room for the final segment's CRC32 trailer read by `read_payload`.
                self.partial =
                    BytesMut::with_capacity(ENVELOPE_HEADER_SIZE + length + TRAILER_SIZE);
            }
            segment
                .append_to(&mut self.partial)
                .map_err(|err| FrameHeaderParseError::SegmentDecompressError(err.to_string()))?;
        }
        Ok(())
    }

    /// The next whole envelope, if the segments added so far hold one.
    pub fn next_envelope(&mut self) -> Result<Option<ResponseEnvelope>, FrameHeaderParseError> {
        if let Some(envelope) = self.compressed.take() {
            return Ok(Some(envelope));
        }
        if self.payload.has_remaining() {
            let envelope = take_envelope(&mut self.payload)?.ok_or(
                FrameHeaderParseError::MalformedSegment(
                    "self-contained segment ends with a partial message",
                ),
            )?;
            if self.payload.is_empty() {
                // Releases the segment's buffer, which the static RESULT Void body
                // doesn't hold.
                self.payload = Bytes::new();
            }
            return Ok(Some(envelope));
        }
        let Some(header) = self.partial.first_chunk::<ENVELOPE_HEADER_SIZE>() else {
            return Ok(None);
        };
        let (_, _, length) = parse_envelope_header(*header)?;
        match self.partial.len().cmp(&(ENVELOPE_HEADER_SIZE + length)) {
            std::cmp::Ordering::Less => Ok(None),
            std::cmp::Ordering::Greater => Err(FrameHeaderParseError::MalformedSegment(
                "split message followed by more data",
            )),
            std::cmp::Ordering::Equal => {
                let mut whole = std::mem::take(&mut self.partial).freeze();
                Ok(take_envelope(&mut whole)?)
            }
        }
    }
}

fn decompress(segment: SegmentPayload) -> Result<Bytes, FrameHeaderParseError> {
    segment
        .into_bytes()
        .map_err(|err| FrameHeaderParseError::SegmentDecompressError(err.to_string()))
}

/// Takes one whole envelope off the front of `buf`, or returns `None` and
/// leaves `buf` as it is if it holds only part of one.
fn take_envelope(buf: &mut Bytes) -> Result<Option<ResponseEnvelope>, FrameHeaderParseError> {
    let Some(raw_header) = buf.first_chunk::<ENVELOPE_HEADER_SIZE>() else {
        return Ok(None);
    };
    let (params, opcode, length) = parse_envelope_header(*raw_header)?;
    if buf.len() < ENVELOPE_HEADER_SIZE + length {
        return Ok(None);
    }
    buf.advance(ENVELOPE_HEADER_SIZE);
    // As for v4: a RESULT Void, the response to every write, doesn't keep the
    // segment's buffer.
    let body = if opcode == ResponseOpcode::Result && buf[..length] == VOID_RESULT_BODY {
        buf.advance(length);
        Bytes::from_static(&VOID_RESULT_BODY)
    } else {
        buf.split_to(length)
    };
    Ok(Some((params, opcode, ResponseBody::Bytes(body))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, BufReader};

    // Reference values from the Apache Cassandra Java driver's segment decoder
    // tests, which store both checksums little-endian.
    #[test]
    fn crc24_matches_reference_values() {
        assert_eq!(crc24(0x020004, 3), 0xf2f901);
        assert_eq!(crc24(0x03ffff, 3), 0x474025);
        assert_eq!(crc24(0x04_0020_0012, 5), 0x4fc991);
    }

    #[test]
    fn crc32_matches_reference_values() {
        assert_eq!(crc32(&[0, 0, 0, 1]), 0x2d02d61f);
        assert_eq!(crc32(&[1; 131071]), 0x132f5ca0);
        assert_eq!(
            crc32(&[0xf0, 0x01, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1]),
            0x907fd62b
        );
    }

    /// A response envelope with the given stream and a body of `len` bytes.
    fn envelope(stream: i16, len: usize) -> Vec<u8> {
        let mut e = vec![0x85, 0, 0, 0, ResponseOpcode::Result as u8];
        e[2..4].copy_from_slice(&stream.to_be_bytes());
        e.extend_from_slice(&(len as u32).to_be_bytes());
        e.extend((0..len).map(|i| (i % 251) as u8));
        e
    }

    async fn decode_all(wire: &[u8], lz4: bool) -> Vec<(i16, Bytes)> {
        let mut reader = BufReader::with_capacity(1000, wire);
        let mut assembler = EnvelopeAssembler::default();
        let mut decoded = Vec::new();
        while !reader.buffer().is_empty() || !reader.get_ref().is_empty() {
            assembler.read_segment(&mut reader, lz4).await.unwrap();
            while let Some((params, _, body)) = assembler.next_envelope().unwrap() {
                decoded.push((params.stream, body.into_bytes().unwrap()));
            }
        }
        decoded
    }

    async fn round_trip(sizes: &[usize], lz4: bool) -> usize {
        let envelopes: Vec<Vec<u8>> = sizes
            .iter()
            .enumerate()
            .map(|(i, &len)| envelope(i as i16, len))
            .collect();
        let mut encoder = SegmentEncoder::new(lz4);
        let mut wire = Vec::new();
        for e in &envelopes {
            encoder.push_envelope(e, &mut wire);
        }
        encoder.finish(&mut wire);

        let decoded = decode_all(&wire, lz4).await;
        assert_eq!(decoded.len(), envelopes.len());
        for ((stream, body), (i, e)) in decoded.iter().zip(envelopes.iter().enumerate()) {
            assert_eq!(*stream, i as i16);
            assert_eq!(&body[..], &e[ENVELOPE_HEADER_SIZE..]);
        }
        wire.len()
    }

    #[tokio::test]
    async fn small_envelopes_share_one_segment() {
        let wire_len = round_trip(&[0, 10, 100, 1000], false).await;
        let payload = 4 * ENVELOPE_HEADER_SIZE + 1110;
        assert_eq!(wire_len, HEADER_SIZE + payload + TRAILER_SIZE);

        let wire_len = round_trip(&[0, 10, 100, 1000], true).await;
        assert!(wire_len < LZ4_HEADER_SIZE + payload / 2, "not compressed");
    }

    #[tokio::test]
    async fn envelopes_fill_segments_up_to_the_limit() {
        // Body sizes of two envelopes that fill a payload exactly.
        let half = (MAX_PAYLOAD_SIZE - 2 * ENVELOPE_HEADER_SIZE) / 2;
        let rest = MAX_PAYLOAD_SIZE - 2 * ENVELOPE_HEADER_SIZE - half;
        let full = MAX_PAYLOAD_SIZE - ENVELOPE_HEADER_SIZE;
        for lz4 in [false, true] {
            assert_eq!(segments(&[full], lz4).await, [true]);
            assert_eq!(segments(&[full + 1], lz4).await, [false, false]);
            assert_eq!(segments(&[half, rest], lz4).await, [true]);
            assert_eq!(segments(&[half, rest + 1], lz4).await, [true, true]);
            round_trip(&[70_000, 70_000, 5], lz4).await;
        }
    }

    /// Whether each segment that `sizes` are written in is self-contained.
    async fn segments(sizes: &[usize], lz4: bool) -> Vec<bool> {
        let mut encoder = SegmentEncoder::new(lz4);
        let mut wire = Vec::new();
        for (i, &len) in sizes.iter().enumerate() {
            encoder.push_envelope(&envelope(i as i16, len), &mut wire);
        }
        encoder.finish(&mut wire);
        let mut reader = &wire[..];
        let mut self_contained = Vec::new();
        while !reader.is_empty() {
            let segment = read_segment(&mut reader, lz4).await.unwrap();
            self_contained.push(segment.self_contained);
        }
        self_contained
    }

    #[tokio::test]
    async fn large_envelopes_are_split() {
        for lz4 in [false, true] {
            round_trip(&[MAX_PAYLOAD_SIZE - ENVELOPE_HEADER_SIZE + 1], lz4).await;
            round_trip(&[3, 300_000, 7, 2 * MAX_PAYLOAD_SIZE, 1], lz4).await;
        }
    }

    #[tokio::test]
    async fn incompressible_payload_is_stored() {
        let mut body = vec![0x85, 0, 0, 1, ResponseOpcode::Result as u8, 0, 0, 0, 0];
        // xorshift bytes don't compress.
        let mut x = 0x2545f4914f6cdd1du64;
        body.extend((0..4000).map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        }));
        body[5..9].copy_from_slice(&4000u32.to_be_bytes());
        let mut encoder = SegmentEncoder::new(true);
        let mut wire = Vec::new();
        encoder.push_envelope(&body, &mut wire);
        encoder.finish(&mut wire);
        let header = u64::from_le_bytes(wire[..8].try_into().unwrap());
        assert_eq!((header >> 17) & ((1 << 17) - 1), 0, "uncompressed length");
        assert_eq!(decode_all(&wire, true).await[0].1, &body[9..]);
    }

    #[tokio::test]
    async fn corrupted_segments_are_rejected() {
        let mut encoder = SegmentEncoder::new(false);
        let mut wire = Vec::new();
        encoder.push_envelope(&envelope(1, 50), &mut wire);
        encoder.finish(&mut wire);

        let mut bad_header = wire.clone();
        bad_header[1] ^= 0x01;
        assert!(matches!(
            read_segment(&mut &bad_header[..], false).await,
            Err(FrameHeaderParseError::SegmentHeaderChecksumMismatch { .. })
        ));

        let mut bad_payload = wire.clone();
        bad_payload[HEADER_SIZE + 20] ^= 0x01;
        assert!(matches!(
            read_segment(&mut &bad_payload[..], false).await,
            Err(FrameHeaderParseError::SegmentPayloadChecksumMismatch { .. })
        ));
    }

    // Defer decompression only when a compressed segment contains a single envelope.
    #[tokio::test]
    async fn single_compressed_envelope_is_decompressed_by_its_receiver() {
        for (sizes, single) in [(&[5000][..], true), (&[5000, 10][..], false)] {
            let mut encoder = SegmentEncoder::new(true);
            let mut wire = Vec::new();
            for (i, &len) in sizes.iter().enumerate() {
                encoder.push_envelope(&envelope(i as i16, len), &mut wire);
            }
            encoder.finish(&mut wire);
            let segment = read_segment(&mut &wire[..], true).await.unwrap();
            let mut assembler = EnvelopeAssembler::default();
            assembler.push(segment).unwrap();
            let (params, _, body) = assembler.next_envelope().unwrap().unwrap();
            assert_eq!(params.stream, 0);
            assert_eq!(matches!(body, ResponseBody::Segment(_)), single);
            assert_eq!(&body.into_bytes().unwrap()[..], &envelope(0, 5000)[9..]);
            assert_eq!(assembler.next_envelope().unwrap().is_none(), single);
        }
    }

    #[test]
    fn encoder_does_not_keep_memory_of_large_payload() {
        let mut encoder = SegmentEncoder::new(true);
        let mut wire = Vec::new();
        for i in 0..5 {
            encoder.push_envelope(&envelope(i, 20_000), &mut wire);
        }
        encoder.finish(&mut wire);
        let capacity = encoder.lz4.unwrap().payload.capacity();
        assert!(capacity <= KEPT_PAYLOAD_CAPACITY, "{capacity}");
    }

    // Retaining one segment's payload must not pin memory from neighboring segments.
    #[tokio::test]
    async fn payload_has_memory_of_its_own_size() {
        let mut encoder = SegmentEncoder::new(false);
        let mut wire = Vec::new();
        for len in [100, 100_000, 300_000, 100] {
            encoder.push_envelope(&envelope(1, len), &mut wire);
            encoder.finish(&mut wire);
        }
        let mut reader = BufReader::new(&wire[..]);
        for len in [
            109,
            100_009,
            MAX_PAYLOAD_SIZE,
            MAX_PAYLOAD_SIZE,
            37_867,
            109,
        ] {
            let segment = read_segment(&mut reader, false).await.unwrap();
            let payload = segment.into_bytes().unwrap().try_into_mut().unwrap();
            assert_eq!(payload.len(), len);
            assert!(payload.capacity() <= len + TRAILER_SIZE);
        }
    }

    #[tokio::test]
    async fn bad_part_of_split_envelope_is_rejected() {
        let segment_len = HEADER_SIZE + MAX_PAYLOAD_SIZE + TRAILER_SIZE;
        let mut encoder = SegmentEncoder::new(false);
        let mut wire = Vec::new();
        encoder.push_envelope(&envelope(1, 300_000), &mut wire);

        // Reads segments up through `bad_part`, expecting `bad_part` to fail without yielding an envelope.
        async fn read_bad(wire: &[u8], bad_part: usize) -> FrameHeaderParseError {
            let mut reader = BufReader::new(wire);
            let mut assembler = EnvelopeAssembler::default();
            for _ in 0..bad_part {
                assembler.read_segment(&mut reader, false).await.unwrap();
                assert!(assembler.next_envelope().unwrap().is_none());
            }
            let err = assembler.read_segment(&mut reader, false).await;
            assert!(assembler.next_envelope().unwrap().is_none());
            err.unwrap_err()
        }
        for part in 0..3 {
            let mut bad = wire.clone();
            bad[part * segment_len + 100] ^= 0x01;
            assert!(matches!(
                read_bad(&bad, part).await,
                FrameHeaderParseError::SegmentPayloadChecksumMismatch { .. }
            ));
            // Truncate mid-payload and right before the CRC32 trailer.
            let end = wire.len().min((part + 1) * segment_len);
            for missing in [100, TRAILER_SIZE] {
                assert!(matches!(
                    read_bad(&wire[..end - missing], part).await,
                    FrameHeaderParseError::BodyChunkIoError(n, _) if n == missing
                ));
            }
        }
    }

    #[tokio::test]
    async fn wrong_segment_after_first_part_is_rejected() {
        let e = envelope(1, 1000);
        let too_long = [&e[500..], &[0]].concat();
        for (payload, self_contained) in [(&e[..], true), (&too_long, false)] {
            let mut encoder = SegmentEncoder::new(false);
            let mut wire = Vec::new();
            encoder.write_segment(&e[..500], false, &mut wire);
            encoder.write_segment(payload, self_contained, &mut wire);

            let mut reader = &wire[..];
            let mut assembler = EnvelopeAssembler::default();
            assembler.read_segment(&mut reader, false).await.unwrap();
            assert!(assembler.next_envelope().unwrap().is_none());
            let result = assembler.read_segment(&mut reader, false).await;
            assert!(matches!(
                result.and_then(|()| assembler.next_envelope()),
                Err(FrameHeaderParseError::MalformedSegment(_))
            ));
        }
    }

    #[tokio::test]
    async fn part_of_cancelled_read_is_not_used() {
        let segment_len = HEADER_SIZE + MAX_PAYLOAD_SIZE + TRAILER_SIZE;
        let mut encoder = SegmentEncoder::new(false);
        let mut wire = Vec::new();
        encoder.push_envelope(&envelope(1, 300_000), &mut wire);

        for part in 0..3 {
            let end = wire.len().min((part + 1) * segment_len);
            // Withhold all or part of the CRC32 trailer so the read blocks.
            for missing in [TRAILER_SIZE, 1] {
                let (mut server, mut reader) = tokio::io::duplex(wire.len());
                server.write_all(&wire[..end - missing]).await.unwrap();
                let mut assembler = EnvelopeAssembler::default();
                for _ in 0..part {
                    assembler.read_segment(&mut reader, false).await.unwrap();
                }
                tokio::select! {
                    biased;
                    result = assembler.read_segment(&mut reader, false) => panic!("{result:?}"),
                    () = tokio::task::yield_now() => {}
                }
                assert!(assembler.next_envelope().unwrap().is_none());
            }
        }
    }

    /// Adjusts the uncompressed length in the leading LZ4 segment header of `wire` by `by` and updates its CRC24.
    fn change_uncompressed_len(wire: &mut [u8], by: i64) {
        let header = u64::from_le_bytes(*wire.first_chunk().unwrap());
        let contents = (header & ((1 << 40) - 1)).wrapping_add_signed(by << 17);
        let header = contents | (crc24(contents, 5) as u64) << 40;
        put_uint_le(wire, header, LZ4_HEADER_SIZE);
    }

    #[tokio::test]
    async fn compressed_payload_shorter_than_its_length_is_rejected() {
        let e = envelope(1, 1000);
        let cut = &e[..e.len() - 1];
        let read = async |payloads: &[(&[u8], bool)]| {
            let mut encoder = SegmentEncoder::new(true);
            let mut wire = Vec::new();
            let mut last = 0;
            for &(payload, self_contained) in payloads {
                last = wire.len();
                encoder.write_segment(payload, self_contained, &mut wire);
            }
            change_uncompressed_len(&mut wire[last..], 1);
            let mut reader = &wire[..];
            let mut assembler = EnvelopeAssembler::default();
            for _ in 1..payloads.len() {
                assembler.read_segment(&mut reader, true).await.unwrap();
            }
            let result = assembler.read_segment(&mut reader, true).await;
            (result, assembler.next_envelope().unwrap())
        };

        // A single-envelope segment defers decompression to the receiver.
        let (result, envelope) = read(&[(cut, true)]).await;
        result.unwrap();
        let (_, _, body) = envelope.unwrap();
        assert!(matches!(
            body.into_bytes(),
            Err(FrameBodyExtensionsParseError::Lz4DecompressError(_))
        ));

        // Multi-envelope segments and split-envelope parts decompress eagerly in the reader.
        let two = [&e[..], cut].concat();
        for payloads in [
            &[(&two[..], true)][..],
            &[(&e[..500], false), (&cut[500..], false)],
        ] {
            let (result, envelope) = read(payloads).await;
            assert!(matches!(
                result,
                Err(FrameHeaderParseError::SegmentDecompressError(_))
            ));
            assert!(envelope.is_none());
        }
    }

    #[tokio::test]
    async fn compressed_part_with_wrong_length_is_rejected() {
        let mut encoder = SegmentEncoder::new(true);
        let mut wire = Vec::new();
        encoder.push_envelope(&envelope(1, 300_000), &mut wire);
        let mut start = 0;
        for part in 0..3 {
            let header = u64::from_le_bytes(*wire[start..].first_chunk().unwrap());
            let mut bad = wire.clone();
            change_uncompressed_len(&mut bad[start..], -1);

            let mut reader = &bad[..];
            let mut assembler = EnvelopeAssembler::default();
            for i in 0..=part {
                let segment = read_segment(&mut reader, true).await.unwrap();
                let result = assembler.push(segment);
                if i < part {
                    result.unwrap();
                } else {
                    assert!(matches!(
                        result,
                        Err(FrameHeaderParseError::SegmentDecompressError(_))
                    ));
                }
                assert!(assembler.next_envelope().unwrap().is_none());
            }
            start += LZ4_HEADER_SIZE + (header as usize & MAX_PAYLOAD_SIZE) + TRAILER_SIZE;
        }
        assert_eq!(start, wire.len());
    }

    #[tokio::test]
    async fn partial_envelope_in_self_contained_segment_is_rejected() {
        let mut encoder = SegmentEncoder::new(false);
        let mut wire = Vec::new();
        // A segment that claims to be self-contained but cuts an envelope short.
        let e = envelope(1, 100);
        encoder.write_segment(&e[..50], true, &mut wire);
        let segment = read_segment(&mut &wire[..], false).await.unwrap();
        let mut assembler = EnvelopeAssembler::default();
        assembler.push(segment).unwrap();
        let result = assembler.next_envelope();
        assert!(matches!(
            result,
            Err(FrameHeaderParseError::MalformedSegment(_))
        ));
    }
}
