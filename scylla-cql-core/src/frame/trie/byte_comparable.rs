//! Bidirectional Cassandra `OSS50` byte-comparable encoder and decoder.

use crate::frame::response::result::{CollectionType, ColumnType, NativeType};
use crate::frame::trie::vint::murmur3_token;

pub const ESCAPE: u8 = 0x00;
pub const ESCAPED_0_CONT: u8 = 0xFE;
pub const ESCAPED_0_DONE: u8 = 0xFF;

pub const EXCLUDED: u8 = 0x18;
pub const TERMINATOR: u8 = 0x38;
pub const NEXT_CLUSTERING_NULL: u8 = 0x3E;
pub const NEXT_COMPONENT_NULL: u8 = 0x3F;
pub const NEXT_COMPONENT: u8 = 0x40;
pub const NEXT_COMPONENT_NULL_REVERSED: u8 = 0x41;

pub const PARTITIONER_MURMUR3: u8 = 0;
pub const PARTITIONER_BYTE_ORDERED: u8 = 1;
pub const PARTITIONER_RANDOM: u8 = 2;

const NEGATIVE_DECIMAL_HEADER_MASK: u8 = 0x00;
const POSITIVE_DECIMAL_HEADER_MASK: u8 = 0x80;
const DECIMAL_EXPONENT_LENGTH_HEADER_MASK: i32 = 0x40;
const DECIMAL_LAST_BYTE: u8 = 0x00;
const VARINT_FULL_FORM_THRESHOLD: usize = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusteringComponent {
    pub base_type: ColumnType<'static>,
    pub reversed: bool,
}

pub struct Peekable<'a> {
    buf: &'a [u8],
    pos: usize,
    reversed: bool,
}

impl<'a> Peekable<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            reversed: false,
        }
    }

    #[inline]
    pub fn pos(&self) -> usize {
        self.pos
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline]
    pub fn set_reversed(&mut self, reversed: bool) {
        self.reversed = reversed;
    }

    #[inline]
    pub fn peek(&self) -> Option<u8> {
        self.buf
            .get(self.pos)
            .map(|&b| if self.reversed { b ^ 0xFF } else { b })
    }

    #[inline]
    #[expect(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(if self.reversed { b ^ 0xFF } else { b })
    }
}

struct Sink<'a> {
    out: &'a mut Vec<u8>,
    reversed: bool,
}

impl<'a> Sink<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            out,
            reversed: false,
        }
    }

    #[inline]
    fn push(&mut self, b: u8) {
        self.out.push(if self.reversed { b ^ 0xFF } else { b });
    }
}

pub fn encode_unsigned_varint(value: u64, out: &mut Vec<u8>) {
    let mut sink = Sink::new(out);
    write_unsigned_varint(value, &mut sink);
}

fn write_unsigned_varint(value: u64, sink: &mut Sink<'_>) {
    let bits_minus_one = 63 - (value | 1).leading_zeros() as usize;
    let bytes_minus_one = bits_minus_one / 7;
    let mask = ((-256i32) >> bytes_minus_one) as u32;
    let mut shift = bytes_minus_one * 8;
    sink.push((((value >> shift) as u32) | mask) as u8);
    while shift > 0 {
        shift -= 8;
        sink.push((value >> shift) as u8);
    }
}

pub fn decode_unsigned_varint(inp: &mut Peekable<'_>) -> Result<u64, String> {
    let b = inp
        .next()
        .ok_or_else(|| "Unexpected EOF decoding OSS50 unsigned varint".to_string())?;
    let extra = (!(u32::from(b) << 24)).leading_zeros() as usize;
    let mut val = u64::from(b & (0xFFu8.checked_shr(extra as u32).unwrap_or(0)));
    for _ in 0..extra {
        let nb = inp
            .next()
            .ok_or_else(|| "Truncated OSS50 unsigned varint".to_string())?;
        val = (val << 8) | u64::from(nb);
    }
    Ok(val)
}

fn write_signed_varint(value: i64, sink: &mut Sink<'_>) {
    let neg_mask = (value >> 63) as u64;
    let mut v = (value as u64) ^ neg_mask;
    let bits = 64 - (v | 1).leading_zeros() as usize;
    let bytes = bits / 7 + 1;
    if bytes >= 9 {
        sink.push(if (neg_mask as i64) < 0 { 0x00 } else { 0xFF });
        v |= 0x8000_0000_0000_0000;
        v ^= neg_mask;
        for shift in (0..8).rev() {
            sink.push((v >> (shift * 8)) as u8);
        }
    } else {
        let mask = ((-0x100i32 >> bytes) & 0xFF) as u64;
        let mut shift = (bytes - 1) * 8;
        v = (v | (mask << shift)) ^ neg_mask;
        loop {
            sink.push((v >> shift) as u8);
            if shift == 0 {
                break;
            }
            shift -= 8;
        }
    }
}

fn decode_signed_varint(inp: &mut Peekable<'_>) -> Result<i64, String> {
    let b = inp
        .next()
        .ok_or_else(|| "Unexpected EOF decoding OSS50 signed varint".to_string())?;
    let negative = b < 0x80;
    let neg_mask: u64 = if negative { u64::MAX } else { 0 };
    let normalized = if negative { b ^ 0xFF } else { b };
    let extra = (!(u32::from(normalized) << 25)).leading_zeros() as usize;
    if extra == 7 {
        let mut sum: u64 = if negative { u64::MAX } else { 0 };
        let first_payload = inp
            .next()
            .ok_or_else(|| "Truncated OSS50 signed varint".to_string())?;
        sum = (sum << 8) | u64::from(first_payload);
        for _ in 0..6 {
            let nb = inp
                .next()
                .ok_or_else(|| "Truncated OSS50 signed varint".to_string())?;
            sum = (sum << 8) | u64::from(nb);
        }
        if ((first_payload ^ b) & 0x80) == 0 {
            let nb = inp
                .next()
                .ok_or_else(|| "Truncated 9-byte OSS50 signed varint".to_string())?;
            sum = (sum << 8) | u64::from(nb);
            return Ok((sum ^ (i64::MIN as u64)) as i64);
        }
        return Ok(sum as i64);
    }
    let mut v = u64::from(normalized & (0x7Fu8 >> extra));
    for _ in 0..extra {
        let nb = inp
            .next()
            .ok_or_else(|| "Truncated OSS50 signed varint".to_string())?;
        let unmasked = if negative { nb ^ 0xFF } else { nb };
        v = (v << 8) | u64::from(unmasked);
    }
    Ok((v ^ neg_mask) as i64)
}

fn write_escaped_bytes(src: &[u8], sink: &mut Sink<'_>) {
    let mut escaped = false;
    for &b in src {
        if !escaped {
            if b == ESCAPE {
                escaped = true;
            }
            sink.push(b);
        } else if b == ESCAPE {
            sink.push(ESCAPED_0_CONT);
        } else {
            sink.push(ESCAPED_0_DONE);
            escaped = false;
            sink.push(b);
        }
    }
    sink.push(if escaped { ESCAPED_0_CONT } else { ESCAPE });
}

fn decode_escaped_bytes(inp: &mut Peekable<'_>, out: &mut Vec<u8>) -> Result<(), String> {
    loop {
        let b = inp
            .next()
            .ok_or_else(|| "Unexpected EOF in OSS50 escaped bytes".to_string())?;
        if b == ESCAPE {
            match inp.peek() {
                Some(ESCAPED_0_CONT) | Some(ESCAPED_0_DONE) => {
                    out.push(0);
                    loop {
                        let esc = inp.next().unwrap();
                        if esc == ESCAPED_0_DONE {
                            break;
                        }
                        if esc == ESCAPED_0_CONT {
                            match inp.peek() {
                                Some(ESCAPED_0_CONT) | Some(ESCAPED_0_DONE) => out.push(0),
                                _ => return Ok(()),
                            }
                        } else {
                            return Err(format!("Invalid OSS50 escape byte: 0x{esc:02x}"));
                        }
                    }
                }
                _ => return Ok(()),
            }
        } else {
            out.push(b);
        }
    }
}

pub fn encode_type(typ: &ColumnType<'_>, value: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    let mut sink = Sink::new(out);
    write_type(typ, value, &mut sink)
}

pub fn decode_type(
    typ: &ColumnType<'_>,
    inp: &mut Peekable<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    read_type(typ, inp, out)
}

fn write_type(typ: &ColumnType<'_>, value: &[u8], sink: &mut Sink<'_>) -> Result<(), String> {
    if value.is_empty() {
        match typ {
            ColumnType::Native(
                NativeType::Text
                | NativeType::Ascii
                | NativeType::Blob
                | NativeType::Inet
                | NativeType::Duration,
            ) => {
                write_escaped_bytes(&[], sink);
                return Ok(());
            }
            ColumnType::Native(_)
            | ColumnType::Collection { .. }
            | ColumnType::Tuple(_)
            | ColumnType::UserDefinedType { .. } => {
                return Ok(());
            }
            other => {
                return Err(format!(
                    "Unsupported ColumnType for OSS50 encode: {other:?}"
                ));
            }
        }
    }

    match typ {
        ColumnType::Native(NativeType::TinyInt) => {
            if value.len() != 1 {
                return Err("Invalid tinyint length".to_string());
            }
            sink.push(value[0] ^ 0x80);
            Ok(())
        }
        ColumnType::Native(NativeType::SmallInt) => {
            if value.len() != 2 {
                return Err("Invalid smallint length".to_string());
            }
            sink.push(value[0] ^ 0x80);
            sink.push(value[1]);
            Ok(())
        }
        ColumnType::Native(NativeType::Int) => {
            if value.len() != 4 {
                return Err("Invalid int length".to_string());
            }
            sink.push(value[0] ^ 0x80);
            for &b in &value[1..] {
                sink.push(b);
            }
            Ok(())
        }
        ColumnType::Native(NativeType::Timestamp) => {
            if value.len() != 8 {
                return Err("Invalid timestamp length".to_string());
            }
            sink.push(value[0] ^ 0x80);
            for &b in &value[1..] {
                sink.push(b);
            }
            Ok(())
        }
        ColumnType::Native(NativeType::BigInt) => {
            if value.len() != 8 {
                return Err("Invalid bigint length".to_string());
            }
            let v = i64::from_be_bytes(value.try_into().unwrap());
            write_signed_varint(v, sink);
            Ok(())
        }
        ColumnType::Native(NativeType::Boolean) => {
            if value.len() != 1 {
                return Err("Invalid boolean length".to_string());
            }
            sink.push(u8::from(value[0] != 0));
            Ok(())
        }
        ColumnType::Native(NativeType::Date) => {
            if value.len() != 4 {
                return Err("Invalid date length".to_string());
            }
            for &b in value {
                sink.push(b);
            }
            Ok(())
        }
        ColumnType::Native(NativeType::Time) => {
            if value.len() != 8 {
                return Err("Invalid time length".to_string());
            }
            for &b in value {
                sink.push(b);
            }
            Ok(())
        }
        ColumnType::Native(NativeType::Float) => {
            if value.len() != 4 {
                return Err("Invalid float length".to_string());
            }
            let invert = value[0] >= 0x80;
            let first = value[0] | 0x80;
            sink.push(if invert { first ^ 0xFF } else { first });
            for &b in &value[1..] {
                sink.push(if invert { b ^ 0xFF } else { b });
            }
            Ok(())
        }
        ColumnType::Native(NativeType::Double) => {
            if value.len() != 8 {
                return Err("Invalid double length".to_string());
            }
            let invert = value[0] >= 0x80;
            let first = value[0] | 0x80;
            sink.push(if invert { first ^ 0xFF } else { first });
            for &b in &value[1..] {
                sink.push(if invert { b ^ 0xFF } else { b });
            }
            Ok(())
        }
        ColumnType::Native(
            NativeType::Text
            | NativeType::Ascii
            | NativeType::Blob
            | NativeType::Inet
            | NativeType::Duration,
        ) => {
            write_escaped_bytes(value, sink);
            Ok(())
        }
        ColumnType::Native(NativeType::Uuid) => {
            if value.len() != 16 {
                return Err("Invalid uuid length".to_string());
            }
            let msb = u64::from_be_bytes(value[0..8].try_into().unwrap());
            let lsb = u64::from_be_bytes(value[8..16].try_into().unwrap());
            let ver = (msb >> 12) & 0xF;
            let hi = if ver == 1 {
                reorder_timestamp_bytes(msb)
            } else {
                (ver << 60) | ((msb >> 4) & 0x0FFF_FFFF_FFFF_F000) | (msb & 0xFFF)
            };
            for b in hi.to_be_bytes() {
                sink.push(b);
            }
            for b in lsb.to_be_bytes() {
                sink.push(b);
            }
            Ok(())
        }
        ColumnType::Native(NativeType::Timeuuid) => {
            if value.len() != 16 {
                return Err("Invalid timeuuid length".to_string());
            }
            let msb = u64::from_be_bytes(value[0..8].try_into().unwrap());
            let lsb = u64::from_be_bytes(value[8..16].try_into().unwrap());
            for b in reorder_timestamp_bytes(msb).to_be_bytes() {
                sink.push(b);
            }
            for b in (lsb ^ 0x8080_8080_8080_8080).to_be_bytes() {
                sink.push(b);
            }
            Ok(())
        }
        ColumnType::Native(NativeType::Varint) => write_varint_oss50(value, sink),
        ColumnType::Native(NativeType::Decimal) => write_decimal_oss50(value, sink),
        ColumnType::Tuple(fields) => write_tuple_or_udt_oss50(fields, value, sink),
        ColumnType::UserDefinedType { definition, .. } => {
            let fields: Vec<ColumnType<'_>> = definition
                .field_types
                .iter()
                .map(|(_, t)| t.clone())
                .collect();
            write_tuple_or_udt_oss50(&fields, value, sink)
        }
        ColumnType::Collection { typ, .. } => match typ {
            CollectionType::List(el) | CollectionType::Set(el) => {
                write_collection_oss50(el, None, value, sink)
            }
            CollectionType::Map(k, v) => write_collection_oss50(k, Some(v), value, sink),
        },
        other => Err(format!(
            "Unsupported ColumnType for OSS50 encode: {other:?}"
        )),
    }
}

fn read_type(
    typ: &ColumnType<'_>,
    inp: &mut Peekable<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match typ {
        ColumnType::Native(NativeType::TinyInt) => read_signed_fixed(inp, 1, out),
        ColumnType::Native(NativeType::SmallInt) => read_signed_fixed(inp, 2, out),
        ColumnType::Native(NativeType::Int) => read_signed_fixed(inp, 4, out),
        ColumnType::Native(NativeType::Timestamp) => read_signed_fixed(inp, 8, out),
        ColumnType::Native(NativeType::BigInt) => {
            let v = decode_signed_varint(inp)?;
            out.extend_from_slice(&v.to_be_bytes());
            Ok(())
        }
        ColumnType::Native(NativeType::Boolean) => read_unsigned_fixed(inp, 1, out),
        ColumnType::Native(NativeType::Date) => read_unsigned_fixed(inp, 4, out),
        ColumnType::Native(NativeType::Time) => read_unsigned_fixed(inp, 8, out),
        ColumnType::Native(NativeType::Float) => read_float_fixed(inp, 4, out),
        ColumnType::Native(NativeType::Double) => read_float_fixed(inp, 8, out),
        ColumnType::Native(
            NativeType::Text
            | NativeType::Ascii
            | NativeType::Blob
            | NativeType::Inet
            | NativeType::Duration,
        ) => decode_escaped_bytes(inp, out),
        ColumnType::Native(NativeType::Uuid) => {
            let hi = read_u64_be(inp)?;
            let lo = read_u64_be(inp)?;
            let ver = (hi >> 60) & 0xF;
            let orig_hi = if ver == 1 {
                reorder_back_timestamp_bytes(hi)
            } else {
                ((hi << 4) & 0xFFFF_FFFF_FFFF_0000) | (ver << 12) | (hi & 0xFFF)
            };
            out.extend_from_slice(&orig_hi.to_be_bytes());
            out.extend_from_slice(&lo.to_be_bytes());
            Ok(())
        }
        ColumnType::Native(NativeType::Timeuuid) => {
            let hi = reorder_back_timestamp_bytes(read_u64_be(inp)?);
            let lo = read_u64_be(inp)? ^ 0x8080_8080_8080_8080;
            out.extend_from_slice(&hi.to_be_bytes());
            out.extend_from_slice(&lo.to_be_bytes());
            Ok(())
        }
        ColumnType::Native(NativeType::Varint) => read_varint_oss50(inp, out),
        ColumnType::Native(NativeType::Decimal) => read_decimal_oss50(inp, out),
        ColumnType::Tuple(fields) => read_tuple_or_udt_oss50(fields, inp, out),
        ColumnType::UserDefinedType { definition, .. } => {
            let fields: Vec<ColumnType<'_>> = definition
                .field_types
                .iter()
                .map(|(_, t)| t.clone())
                .collect();
            read_tuple_or_udt_oss50(&fields, inp, out)
        }
        ColumnType::Collection { typ, .. } => match typ {
            CollectionType::List(el) | CollectionType::Set(el) => {
                read_collection_oss50(el, None, inp, out)
            }
            CollectionType::Map(k, v) => read_collection_oss50(k, Some(v), inp, out),
        },
        other => Err(format!(
            "Unsupported ColumnType for OSS50 decode: {other:?}"
        )),
    }
}

#[inline]
fn reorder_timestamp_bytes(input: u64) -> u64 {
    (input << 48) | ((input << 16) & 0xFFFF_0000_0000) | (input >> 32)
}

#[inline]
fn reorder_back_timestamp_bytes(input: u64) -> u64 {
    (input << 32) | ((input >> 16) & 0xFFFF_0000) | (input >> 48)
}

fn read_u64_be(inp: &mut Peekable<'_>) -> Result<u64, String> {
    let mut arr = [0u8; 8];
    for slot in &mut arr {
        *slot = inp
            .next()
            .ok_or_else(|| "Unexpected EOF reading 8-byte OSS50 value".to_string())?;
    }
    Ok(u64::from_be_bytes(arr))
}

fn read_signed_fixed(inp: &mut Peekable<'_>, len: usize, out: &mut Vec<u8>) -> Result<(), String> {
    let first = inp
        .next()
        .ok_or_else(|| "Unexpected EOF reading signed fixed OSS50".to_string())?;
    out.push(first ^ 0x80);
    for _ in 1..len {
        out.push(
            inp.next()
                .ok_or_else(|| "Truncated signed fixed OSS50".to_string())?,
        );
    }
    Ok(())
}

fn read_unsigned_fixed(
    inp: &mut Peekable<'_>,
    len: usize,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    for _ in 0..len {
        out.push(
            inp.next()
                .ok_or_else(|| "Truncated unsigned fixed OSS50".to_string())?,
        );
    }
    Ok(())
}

fn read_float_fixed(inp: &mut Peekable<'_>, len: usize, out: &mut Vec<u8>) -> Result<(), String> {
    let first = inp
        .next()
        .ok_or_else(|| "Unexpected EOF reading float OSS50".to_string())?;
    let neg = first < 0x80;
    out.push(if neg { first ^ 0xFF } else { first & 0x7F });
    for _ in 1..len {
        let b = inp
            .next()
            .ok_or_else(|| "Truncated float OSS50".to_string())?;
        out.push(if neg { b ^ 0xFF } else { b });
    }
    Ok(())
}

fn write_varint_oss50(bytes: &[u8], sink: &mut Sink<'_>) -> Result<(), String> {
    let signbyte = ((bytes[0] as i8) >> 7) as u8;
    let mut start = 0usize;
    while start < bytes.len() && bytes[start] == signbyte {
        start += 1;
    }
    let eff_len = bytes.len() - start;
    if eff_len < VARINT_FULL_FORM_THRESHOLD {
        let mut v = signbyte as i8 as i64;
        for &b in &bytes[start..] {
            v = (v << 8) | i64::from(b);
        }
        write_signed_varint(v, sink);
    } else {
        sink.push(signbyte ^ 0xFF);
        let mut len_buf = Vec::with_capacity(4);
        encode_unsigned_varint((eff_len - VARINT_FULL_FORM_THRESHOLD) as u64, &mut len_buf);
        for lb in len_buf {
            sink.push(lb ^ signbyte);
        }
        for &b in &bytes[start..] {
            sink.push(b);
        }
    }
    Ok(())
}

fn read_varint_oss50(inp: &mut Peekable<'_>, out: &mut Vec<u8>) -> Result<(), String> {
    let first = inp
        .peek()
        .ok_or_else(|| "Unexpected EOF reading varint OSS50".to_string())?;
    if first == 0x00 || first == 0xFF {
        inp.next();
        let sb = if first == 0x00 { 0xFFu8 } else { 0x00u8 };
        let lb = inp
            .next()
            .ok_or_else(|| "Truncated full-form varint length".to_string())?
            ^ sb;
        let extra = (!(u32::from(lb) << 24)).leading_zeros() as usize;
        let mut extra_len = u64::from(lb & (0xFFu8.checked_shr(extra as u32).unwrap_or(0)));
        for _ in 0..extra {
            let nb = inp
                .next()
                .ok_or_else(|| "Truncated full-form varint length".to_string())?
                ^ sb;
            extra_len = (extra_len << 8) | u64::from(nb);
        }
        let total = usize::try_from(extra_len)
            .ok()
            .and_then(|e| e.checked_add(VARINT_FULL_FORM_THRESHOLD))
            .ok_or_else(|| "Full-form varint length overflow".to_string())?;
        if total > inp.remaining() {
            return Err("Truncated full-form varint bytes".to_string());
        }
        let first_payload = inp
            .next()
            .ok_or_else(|| "Truncated full-form varint bytes".to_string())?;
        if (first_payload & 0x80) != (sb & 0x80) {
            out.push(sb);
        }
        out.push(first_payload);
        for _ in 1..total {
            out.push(
                inp.next()
                    .ok_or_else(|| "Truncated full-form varint bytes".to_string())?,
            );
        }
        return Ok(());
    }
    let v = decode_signed_varint(inp)?;
    out.extend_from_slice(&minimal_twos_complement_i64(v));
    Ok(())
}

fn minimal_twos_complement_i64(v: i64) -> Vec<u8> {
    let full = v.to_be_bytes();
    let sign = ((full[0] as i8) >> 7) as u8;
    let mut start = 0;
    while start + 1 < 8 && full[start] == sign && (((full[start + 1] as i8) >> 7) as u8) == sign {
        start += 1;
    }
    full[start..].to_vec()
}

// ---- Decimal OSS50 (exact base-100 match to Cassandra DecimalType) ----

fn twos_comp_to_sign_mag(bytes: &[u8]) -> (bool, Vec<u8>) {
    if bytes.is_empty() {
        return (false, vec![0]);
    }
    let negative = (bytes[0] & 0x80) != 0;
    let mut mag = if negative {
        let mut inv: Vec<u8> = bytes.iter().map(|&b| !b).collect();
        let mut carry = 1u16;
        for b in inv.iter_mut().rev() {
            let sum = u16::from(*b) + carry;
            *b = sum as u8;
            carry = sum >> 8;
        }
        if carry != 0 {
            inv.insert(0, carry as u8);
        }
        inv
    } else {
        bytes.to_vec()
    };
    while mag.len() > 1 && mag[0] == 0 {
        mag.remove(0);
    }
    (negative, mag)
}

fn mag_to_decimal_digits(mag: &[u8]) -> Vec<u8> {
    let mut cur = mag.to_vec();
    let mut digits = Vec::new();
    while !cur.iter().all(|&b| b == 0) {
        let mut rem = 0u16;
        for b in &mut cur {
            let v = (rem << 8) | u16::from(*b);
            *b = (v / 10) as u8;
            rem = v % 10;
        }
        digits.push(rem as u8);
    }
    if digits.is_empty() {
        digits.push(0);
    }
    digits.reverse();
    digits
}

fn write_decimal_oss50(bytes: &[u8], sink: &mut Sink<'_>) -> Result<(), String> {
    if bytes.len() < 5 {
        return Err("Invalid decimal bytes length".to_string());
    }
    let orig_scale = i32::from_be_bytes(bytes[0..4].try_into().unwrap()) as i64;
    let (negative, mag) = twos_comp_to_sign_mag(&bytes[4..]);
    if mag.len() == 1 && mag[0] == 0 {
        sink.push(POSITIVE_DECIMAL_HEADER_MASK);
        return Ok(());
    }
    let mut digits = mag_to_decimal_digits(&mag);
    let precision = digits.len() as i64;
    // Cassandra DecimalType: scale_adj = (orig_scale - precision) & ~1
    // mantissa = value * 10^scale_adj (in (-1, 1) with leading decimal point)
    // exponent = (-scale_adj) >> 1 (base-100 exponent)
    let scale_adj = (orig_scale - precision) & !1i64;
    let exponent = (-scale_adj >> 1) as i32;
    let modulated_exp = if negative { -exponent } else { exponent };

    // Number of leading zero digits after decimal point before first significant digit:
    // total fractional positions = orig_scale - scale_adj = precision + ((orig_scale - precision) & 1)
    let leading_zero = ((orig_scale - precision) & 1) as usize;
    if leading_zero == 1 {
        digits.insert(0, 0);
    }
    // Strip trailing zeros
    while digits.last() == Some(&0) {
        digits.pop();
    }
    // Pad to even length for base-100 digits
    if digits.len() % 2 == 1 {
        digits.push(0);
    }
    let mut base100: Vec<i16> = Vec::with_capacity(digits.len() / 2);
    for chunk in digits.as_chunks::<2>().0 {
        base100.push(i16::from(chunk[0]) * 10 + i16::from(chunk[1]));
    }
    // Strip trailing zero base-100 digits
    while base100.last() == Some(&0) {
        base100.pop();
    }

    // For negative numbers, Cassandra computes floor(v * 100) repeatedly on negative BigDecimal!
    // E.g. -0.05 -> floor(-5) = -5 (remainder 0); -0.0501 -> floor(-5.01) = -6, remainder +0.99 -> floor(+99) = +99!
    // That is equivalent to negating base100[0]..base100[n-1] with borrow from the right:
    // last non-zero digit d becomes -d (if n == 1) or (100 - d) with -1 borrow into previous digits,
    // wait: for -0.0501: v0 = -0.0501 -> *100 = -5.01 -> floor = -6, rem = +0.99 -> *100 = +99 -> floor = +99!
    // Check: -6 * 100^-1 + 99 * 100^-2 = -0.06 + 0.0099 = -0.0501!
    // In general for negative value with base-100 digits [d_0, d_1, ..., d_{k-1}] (d_{k-1} > 0):
    //   if k == 1: emit [-d_0]
    //   if k > 1:  digit 0 = -(d_0 + 1); middle digits j = 99 - d_j; last digit = 100 - d_{k-1}!
    let encoded_digits: Vec<i8> = if !negative {
        base100.into_iter().map(|d| d as i8).collect()
    } else if base100.len() == 1 {
        vec![-(base100[0] as i8)]
    } else {
        let k = base100.len();
        let mut out_d = Vec::with_capacity(k);
        out_d.push(-((base100[0] + 1) as i8));
        for &d in &base100[1..k - 1] {
            out_d.push((99 - d) as i8);
        }
        out_d.push((100 - base100[k - 1]) as i8);
        out_d
    };

    let exp_bytes = 4 - (modulated_exp.unsigned_abs().leading_zeros() as i32) / 8;
    let explen = DECIMAL_EXPONENT_LENGTH_HEADER_MASK
        + if modulated_exp < 0 {
            -exp_bytes
        } else {
            exp_bytes
        };
    let header = (explen
        + i32::from(if negative {
            NEGATIVE_DECIMAL_HEADER_MASK
        } else {
            POSITIVE_DECIMAL_HEADER_MASK
        })) as u8;
    sink.push(header);
    for i in (0..exp_bytes).rev() {
        sink.push(((modulated_exp >> (i * 8)) & 0xFF) as u8);
    }
    for d in encoded_digits {
        sink.push((i16::from(d) + 0x80) as u8);
    }
    sink.push(DECIMAL_LAST_BYTE);
    Ok(())
}

fn read_decimal_oss50(inp: &mut Peekable<'_>, out: &mut Vec<u8>) -> Result<(), String> {
    let header_bits = inp
        .next()
        .ok_or_else(|| "Unexpected EOF reading decimal OSS50".to_string())?;
    if header_bits == POSITIVE_DECIMAL_HEADER_MASK {
        out.extend_from_slice(&[0, 0, 0, 0, 0]);
        return Ok(());
    }
    let is_negative = header_bits < POSITIVE_DECIMAL_HEADER_MASK;
    let mut hb = i32::from(header_bits)
        - i32::from(if is_negative {
            NEGATIVE_DECIMAL_HEADER_MASK
        } else {
            POSITIVE_DECIMAL_HEADER_MASK
        })
        - DECIMAL_EXPONENT_LENGTH_HEADER_MASK;
    let is_exp_neg = hb < 0;
    if is_exp_neg {
        hb = -hb;
    }
    if hb > 4 {
        return Err(format!("Invalid decimal OSS50 exponent length: {hb}"));
    }
    let mut exponent_i32: i32 = if is_exp_neg { -1 } else { 0 };
    for _ in 0..hb {
        let nb = inp
            .next()
            .ok_or_else(|| "Truncated decimal OSS50 exponent".to_string())?;
        exponent_i32 = (exponent_i32 << 8) | i32::from(nb);
    }
    let mut exponent: i64 = i64::from(exponent_i32);
    if is_negative {
        exponent = -exponent;
    }

    // Reconstruct signed BigInteger mantissa in base-100: mantissa = mantissa * 100 + (curr - 0x80).
    let mut mantissa_digits: Vec<i16> = Vec::new();
    loop {
        let curr = inp
            .next()
            .ok_or_else(|| "Truncated decimal OSS50 mantissa".to_string())?;
        if curr == DECIMAL_LAST_BYTE {
            break;
        }
        mantissa_digits.push(i16::from(curr) - 0x80);
        exponent = exponent
            .checked_sub(1)
            .ok_or_else(|| "Decimal OSS50 exponent underflow".to_string())?;
    }
    let final_scale_i64 = exponent
        .checked_neg()
        .and_then(|e| e.checked_mul(2))
        .ok_or_else(|| "Decimal OSS50 scale overflow".to_string())?;
    let final_scale = i32::try_from(final_scale_i64)
        .map_err(|_| format!("Decimal OSS50 scale out of i32 range: {final_scale_i64}"))?;
    let unscaled = signed_base100_to_twos_comp(&mantissa_digits);
    out.extend_from_slice(&final_scale.to_be_bytes());
    out.extend_from_slice(&unscaled);
    Ok(())
}

fn signed_base100_to_twos_comp(digits: &[i16]) -> Vec<u8> {
    if digits.is_empty() {
        return vec![0];
    }
    let negative = digits[0] < 0;
    // Compute magnitude of sum(digits[i] * 100^(n-1-i)):
    // If negative, negate the sequence (with borrow from right):
    //   mag_digits[i] = -digits[i] for single digit, or for k > 1:
    //   Wait: -(-6 * 100 + 99) = +6 * 100 - 99 = 5 * 100 + 1!
    //   General exact big-int accumulation:
    //   If negative: start with mag = (-digits[0]), then for each subsequent d:
    //     mag = mag * 100 - d  (note d >= 0, mag >= 1, so mag * 100 >= 100 > d!)
    //   If positive: start with mag = digits[0], then for each subsequent d:
    //     mag = mag * 100 + d!
    let mut mag: Vec<u8> = vec![0];
    for (idx, &d) in digits.iter().enumerate() {
        // mag *= 100
        let mut carry = 0u32;
        for b in mag.iter_mut().rev() {
            let v = u32::from(*b) * 100 + carry;
            *b = (v & 0xFF) as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            mag.insert(0, (carry & 0xFF) as u8);
            carry >>= 8;
        }

        if idx == 0 {
            let add = d.unsigned_abs();
            add_u16_to_mag(&mut mag, add);
        } else if !negative {
            add_u16_to_mag(&mut mag, d as u16);
        } else {
            sub_u16_from_mag(&mut mag, d as u16);
        }
    }
    while mag.len() > 1 && mag[0] == 0 {
        mag.remove(0);
    }

    if !negative {
        if (mag[0] & 0x80) != 0 {
            mag.insert(0, 0);
        }
        mag
    } else {
        // Two's complement negate of non-zero positive magnitude
        let mut inv: Vec<u8> = mag.iter().map(|&b| !b).collect();
        let mut carry = 1u16;
        for b in inv.iter_mut().rev() {
            let sum = u16::from(*b) + carry;
            *b = sum as u8;
            carry = sum >> 8;
        }
        if (inv[0] & 0x80) == 0 {
            inv.insert(0, 0xFF);
        }
        // Trim redundant leading 0xFF
        while inv.len() > 1 && inv[0] == 0xFF && (inv[1] & 0x80) != 0 {
            inv.remove(0);
        }
        inv
    }
}

fn add_u16_to_mag(mag: &mut Vec<u8>, add: u16) {
    let mut carry = u32::from(add);
    for b in mag.iter_mut().rev() {
        let v = u32::from(*b) + carry;
        *b = (v & 0xFF) as u8;
        carry = v >> 8;
        if carry == 0 {
            return;
        }
    }
    while carry > 0 {
        mag.insert(0, (carry & 0xFF) as u8);
        carry >>= 8;
    }
}

fn sub_u16_from_mag(mag: &mut [u8], sub: u16) {
    let mut borrow = i32::from(sub);
    for b in mag.iter_mut().rev() {
        let v = i32::from(*b) - borrow;
        if v < 0 {
            let b_needed = (-v + 255) / 256;
            *b = (v + b_needed * 256) as u8;
            borrow = b_needed;
        } else {
            *b = v as u8;
            return;
        }
    }
}

// ---- Tuple / UDT / Collections ----

fn write_tuple_or_udt_oss50(
    fields: &[ColumnType<'_>],
    bytes: &[u8],
    sink: &mut Sink<'_>,
) -> Result<(), String> {
    let mut parsed: Vec<Option<&[u8]>> = Vec::with_capacity(fields.len());
    let mut pos = 0;
    for _ in fields {
        if pos >= bytes.len() {
            break;
        }
        if pos + 4 > bytes.len() {
            return Err("Truncated tuple/UDT field length".to_string());
        }
        let len = i32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            parsed.push(None);
        } else {
            let ulen = len as usize;
            if ulen > bytes.len() - pos {
                return Err("Truncated tuple/UDT field value".to_string());
            }
            parsed.push(Some(&bytes[pos..pos + ulen]));
            pos += ulen;
        }
    }
    if pos != bytes.len() {
        return Err("Trailing bytes in tuple/UDT value".to_string());
    }
    while parsed.last() == Some(&None) {
        parsed.pop();
    }
    for (field_ty, field_val) in fields.iter().zip(parsed) {
        match field_val {
            None => sink.push(NEXT_COMPONENT_NULL),
            Some(val) if val.is_empty() && is_fixed_length_null_type(field_ty) => {
                sink.push(NEXT_COMPONENT_NULL);
            }
            Some(val) => {
                sink.push(NEXT_COMPONENT);
                write_type(field_ty, val, sink)?;
            }
        }
    }
    sink.push(TERMINATOR);
    Ok(())
}

fn read_tuple_or_udt_oss50(
    fields: &[ColumnType<'_>],
    inp: &mut Peekable<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let mut tmp = Vec::new();
    for field_ty in fields {
        let sep = inp
            .next()
            .ok_or_else(|| "Unexpected EOF in OSS50 tuple/UDT".to_string())?;
        if sep == TERMINATOR {
            return Ok(());
        }
        if sep == NEXT_COMPONENT_NULL {
            out.extend_from_slice(&(-1i32).to_be_bytes());
        } else if sep == NEXT_COMPONENT {
            tmp.clear();
            read_type(field_ty, inp, &mut tmp)?;
            out.extend_from_slice(&(tmp.len() as i32).to_be_bytes());
            out.extend_from_slice(&tmp);
        } else {
            return Err(format!("Unexpected tuple/UDT separator: 0x{sep:02x}"));
        }
    }
    let term = inp
        .next()
        .ok_or_else(|| "Missing TERMINATOR in OSS50 tuple/UDT".to_string())?;
    if term != TERMINATOR {
        return Err(format!(
            "Expected TERMINATOR after tuple/UDT, got 0x{term:02x}"
        ));
    }
    Ok(())
}

fn write_collection_oss50(
    elem_or_key: &ColumnType<'_>,
    val_ty: Option<&ColumnType<'_>>,
    bytes: &[u8],
    sink: &mut Sink<'_>,
) -> Result<(), String> {
    if bytes.len() < 4 {
        return Err("Truncated collection count".to_string());
    }
    let count_i32 = i32::from_be_bytes(bytes[0..4].try_into().unwrap());
    if count_i32 < 0 {
        return Err(format!("Negative collection element count: {count_i32}"));
    }
    let count = count_i32 as usize;
    let mut pos = 4;
    for _ in 0..count {
        if pos + 4 > bytes.len() {
            return Err("Truncated collection element length".to_string());
        }
        let klen = i32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if klen < 0 {
            sink.push(NEXT_COMPONENT_NULL);
        } else {
            let uk = klen as usize;
            if uk > bytes.len() - pos {
                return Err("Truncated collection element value".to_string());
            }
            let elem = &bytes[pos..pos + uk];
            pos += uk;
            if elem.is_empty() && is_fixed_length_null_type(elem_or_key) {
                sink.push(NEXT_COMPONENT_NULL);
            } else {
                sink.push(NEXT_COMPONENT);
                write_type(elem_or_key, elem, sink)?;
            }
        }
        if let Some(vt) = val_ty {
            if pos + 4 > bytes.len() {
                return Err("Truncated map value length".to_string());
            }
            let vlen = i32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap());
            pos += 4;
            if vlen < 0 {
                sink.push(NEXT_COMPONENT_NULL);
            } else {
                let uv = vlen as usize;
                if uv > bytes.len() - pos {
                    return Err("Truncated map value bytes".to_string());
                }
                let val = &bytes[pos..pos + uv];
                pos += uv;
                if val.is_empty() && is_fixed_length_null_type(vt) {
                    sink.push(NEXT_COMPONENT_NULL);
                } else {
                    sink.push(NEXT_COMPONENT);
                    write_type(vt, val, sink)?;
                }
            }
        }
    }
    if pos != bytes.len() {
        return Err("Trailing bytes in collection value".to_string());
    }
    sink.push(TERMINATOR);
    Ok(())
}

fn read_collection_oss50(
    elem_or_key: &ColumnType<'_>,
    val_ty: Option<&ColumnType<'_>>,
    inp: &mut Peekable<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let mut items: Vec<Option<Vec<u8>>> = Vec::new();
    loop {
        let sep = inp
            .next()
            .ok_or_else(|| "Unexpected EOF in OSS50 collection".to_string())?;
        if sep == TERMINATOR {
            break;
        }
        if sep == NEXT_COMPONENT_NULL {
            items.push(None);
        } else if sep == NEXT_COMPONENT {
            let mut v = Vec::new();
            read_type(elem_or_key, inp, &mut v)?;
            items.push(Some(v));
        } else {
            return Err(format!("Unexpected collection separator: 0x{sep:02x}"));
        }
        if let Some(vt) = val_ty {
            let vsep = inp
                .next()
                .ok_or_else(|| "Unexpected EOF in OSS50 map value".to_string())?;
            if vsep == NEXT_COMPONENT_NULL {
                items.push(None);
            } else if vsep == NEXT_COMPONENT {
                let mut v = Vec::new();
                read_type(vt, inp, &mut v)?;
                items.push(Some(v));
            } else {
                return Err(format!("Unexpected map value separator: 0x{vsep:02x}"));
            }
        }
    }
    let count = if val_ty.is_some() {
        items.len() / 2
    } else {
        items.len()
    };
    out.extend_from_slice(&(count as i32).to_be_bytes());
    for item in items {
        match item {
            None => out.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(bytes) => {
                out.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
                out.extend_from_slice(&bytes);
            }
        }
    }
    Ok(())
}

// ---- Partition Key / DecoratedKey / Clustering / CellPath ----

pub fn pack_partition_key(components: &[&[u8]]) -> Result<Vec<u8>, String> {
    if components.len() == 1 {
        if components[0].len() > usize::from(u16::MAX) {
            return Err("Partition key exceeds 64 KiB limit".to_string());
        }
        return Ok(components[0].to_vec());
    }
    let mut total = 0usize;
    for c in components {
        if c.len() > usize::from(u16::MAX) {
            return Err("Composite partition key component exceeds 64 KiB limit".to_string());
        }
        total = total
            .checked_add(c.len() + 3)
            .ok_or_else(|| "Composite partition key size overflow".to_string())?;
    }
    if total > usize::from(u16::MAX) {
        return Err("Composite partition key exceeds 64 KiB limit".to_string());
    }
    let mut out = Vec::with_capacity(total);
    for c in components {
        out.extend_from_slice(&(c.len() as u16).to_be_bytes());
        out.extend_from_slice(c);
        out.push(0);
    }
    Ok(out)
}

pub fn unpack_partition_key(raw_pk: &[u8], component_count: usize) -> Result<Vec<&[u8]>, String> {
    if component_count == 1 {
        return Ok(vec![raw_pk]);
    }
    let mut out = Vec::with_capacity(component_count);
    let mut pos = 0;
    for _ in 0..component_count {
        if pos + 2 > raw_pk.len() {
            return Err("Truncated composite partition key length".to_string());
        }
        let len = u16::from_be_bytes(raw_pk[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + len + 1 > raw_pk.len() {
            return Err("Truncated composite partition key component".to_string());
        }
        out.push(&raw_pk[pos..pos + len]);
        pos += len + 1; // skip EOC byte
    }
    Ok(out)
}

pub fn encode_murmur3_decorated_key(raw_pk: &[u8]) -> Vec<u8> {
    let token = murmur3_token(raw_pk);
    let mut out = Vec::with_capacity(raw_pk.len() + 14);
    let mut sink = Sink::new(&mut out);
    sink.push(NEXT_COMPONENT);
    let biased = (token as u64) ^ (1u64 << 63);
    for b in biased.to_be_bytes() {
        sink.push(b);
    }
    sink.push(NEXT_COMPONENT);
    write_escaped_bytes(raw_pk, &mut sink);
    sink.push(TERMINATOR);
    out
}

pub fn decode_decorated_key_raw_pk(
    partitioner_id: u8,
    inp: &mut Peekable<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let sep1 = inp
        .next()
        .ok_or_else(|| "Unexpected EOF reading DecoratedKey".to_string())?;
    if sep1 != NEXT_COMPONENT {
        return Err(format!(
            "Expected NEXT_COMPONENT at DecoratedKey, got 0x{sep1:02x}"
        ));
    }
    match partitioner_id {
        PARTITIONER_MURMUR3 => {
            for _ in 0..8 {
                inp.next()
                    .ok_or_else(|| "Truncated Murmur3 token in DecoratedKey".to_string())?;
            }
            let sep2 = inp
                .next()
                .ok_or_else(|| "Truncated DecoratedKey separator".to_string())?;
            if sep2 != NEXT_COMPONENT {
                return Err("Expected NEXT_COMPONENT before raw PK bytes".to_string());
            }
            decode_escaped_bytes(inp, out)?;
        }
        PARTITIONER_BYTE_ORDERED => {
            let mut token_skip = Vec::new();
            decode_escaped_bytes(inp, &mut token_skip)?;
            let sep2 = inp
                .next()
                .ok_or_else(|| "Truncated ByteOrderedPartitioner separator".to_string())?;
            if sep2 != NEXT_COMPONENT {
                return Err("Expected NEXT_COMPONENT before ByteOrderedPartitioner PK".to_string());
            }
            decode_escaped_bytes(inp, out)?;
        }
        PARTITIONER_RANDOM => {
            let mut skip = Vec::new();
            read_varint_oss50(inp, &mut skip)?;
            let sep2 = inp
                .next()
                .ok_or_else(|| "Truncated RandomPartitioner separator".to_string())?;
            if sep2 != NEXT_COMPONENT {
                return Err("Expected NEXT_COMPONENT before RandomPartitioner PK".to_string());
            }
            decode_escaped_bytes(inp, out)?;
        }
        other => return Err(format!("Unsupported partitioner_id: {other}")),
    }
    let term = inp
        .next()
        .ok_or_else(|| "Missing TERMINATOR after DecoratedKey".to_string())?;
    if term != TERMINATOR {
        return Err(format!(
            "Expected TERMINATOR after DecoratedKey, got 0x{term:02x}"
        ));
    }
    Ok(())
}

pub fn encode_clustering(
    ck_components: &[ClusteringComponent],
    values: &[Option<&[u8]>],
) -> Result<Vec<u8>, String> {
    if ck_components.is_empty() {
        return Ok(vec![TERMINATOR]);
    }
    let mut out = Vec::with_capacity(32);
    let mut sink = Sink::new(&mut out);
    for (cc, val_opt) in ck_components.iter().zip(values.iter()) {
        match val_opt {
            None => sink.push(NEXT_CLUSTERING_NULL),
            Some(bytes) if bytes.is_empty() && is_fixed_length_null_type(&cc.base_type) => {
                sink.push(if cc.reversed {
                    NEXT_COMPONENT_NULL_REVERSED
                } else {
                    NEXT_COMPONENT_NULL
                });
            }
            Some(bytes) => {
                sink.push(NEXT_COMPONENT);
                sink.reversed = cc.reversed;
                write_type(&cc.base_type, bytes, &mut sink)?;
                sink.reversed = false;
            }
        }
    }
    sink.push(TERMINATOR);
    Ok(out)
}

pub fn decode_clustering(
    ck_components: &[ClusteringComponent],
    inp: &mut Peekable<'_>,
) -> Result<Vec<Option<Vec<u8>>>, String> {
    if ck_components.is_empty() {
        let b = inp
            .next()
            .ok_or_else(|| "Expected Clustering.EMPTY byte".to_string())?;
        if b != TERMINATOR {
            return Err(format!("Expected Clustering.EMPTY 0x38, got 0x{b:02x}"));
        }
        return Ok(Vec::new());
    }
    let mut result = Vec::with_capacity(ck_components.len());
    for cc in ck_components {
        let sep = inp
            .next()
            .ok_or_else(|| "Unexpected EOF decoding OSS50 clustering".to_string())?;
        if sep == NEXT_CLUSTERING_NULL {
            result.push(None);
        } else if sep == NEXT_COMPONENT_NULL || sep == NEXT_COMPONENT_NULL_REVERSED {
            result.push(Some(Vec::new()));
        } else if sep == NEXT_COMPONENT {
            let mut val = Vec::new();
            inp.set_reversed(cc.reversed);
            read_type(&cc.base_type, inp, &mut val)?;
            inp.set_reversed(false);
            result.push(Some(val));
        } else {
            return Err(format!("Unexpected clustering separator: 0x{sep:02x}"));
        }
    }
    let term = inp
        .next()
        .ok_or_else(|| "Missing TERMINATOR after OSS50 clustering".to_string())?;
    if term != TERMINATOR {
        return Err(format!(
            "Expected TERMINATOR after clustering, got 0x{term:02x}"
        ));
    }
    Ok(result)
}

pub fn encode_cell_path(cell_path_type: &ColumnType<'_>, value: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(value.len() + 4);
    let mut sink = Sink::new(&mut out);
    if value.is_empty() && is_fixed_length_null_type(cell_path_type) {
        sink.push(NEXT_COMPONENT_NULL);
    } else {
        sink.push(NEXT_COMPONENT);
        write_type(cell_path_type, value, &mut sink)?;
    }
    sink.push(TERMINATOR);
    Ok(out)
}

pub fn decode_cell_path(
    cell_path_type: &ColumnType<'_>,
    inp: &mut Peekable<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let sep = inp
        .next()
        .ok_or_else(|| "Unexpected EOF decoding OSS50 cell path".to_string())?;
    if sep == NEXT_COMPONENT_NULL {
        // Empty fixed-length cell-path component (Cassandra TrieBackedRow.java).
    } else if sep == NEXT_COMPONENT {
        read_type(cell_path_type, inp, out)?;
    } else {
        return Err(format!(
            "Expected NEXT_COMPONENT in cell path, got 0x{sep:02x}"
        ));
    }
    let term = inp
        .next()
        .ok_or_else(|| "Missing TERMINATOR after cell path".to_string())?;
    if term != TERMINATOR {
        return Err(format!(
            "Expected TERMINATOR after cell path, got 0x{term:02x}"
        ));
    }
    Ok(())
}

fn is_fixed_length_null_type(typ: &ColumnType<'_>) -> bool {
    !matches!(
        typ,
        ColumnType::Native(
            NativeType::Text
                | NativeType::Ascii
                | NativeType::Blob
                | NativeType::Inet
                | NativeType::Duration
        )
    )
}
