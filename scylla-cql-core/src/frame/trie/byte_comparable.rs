//! Decoder of Cassandra's `OSS50` byte-comparable encoding of keys and cell paths.

use super::ClusteringComponent;
use crate::frame::response::result::{CollectionType, ColumnType, NativeType};

const ESCAPE: u8 = 0x00;
const ESCAPED_0_CONT: u8 = 0xFE;
const ESCAPED_0_DONE: u8 = 0xFF;

/// Starts the clustering of the static row, and sorts before the one of any other row.
pub(super) const EXCLUDED: u8 = 0x18;
pub(super) const TERMINATOR: u8 = 0x38;
const NEXT_CLUSTERING_NULL: u8 = 0x3E;
const NEXT_COMPONENT_NULL: u8 = 0x3F;
const NEXT_COMPONENT: u8 = 0x40;
const NEXT_COMPONENT_NULL_REVERSED: u8 = 0x41;

const DECIMAL_ZERO_HEADER: u8 = 0x80;
const DECIMAL_EXPONENT_LENGTH_HEADER: i32 = 0x40;
const DECIMAL_LAST_BYTE: u8 = 0x00;
const VARINT_FULL_FORM_THRESHOLD: usize = 7;

/// How the partitioner of a table encodes the token in front of a partition key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Partitioner {
    Murmur3,
    ByteOrdered,
    Random,
}

/// Reads byte-comparable bytes, which are inverted in the components of a descending order.
pub(super) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    flip: u8,
}

impl<'a> Reader<'a> {
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            flip: 0,
        }
    }

    /// Reads the terminator of a path, which has to be the end of it.
    pub(super) fn expect_end(&mut self) -> Result<(), String> {
        self.expect(TERMINATOR)?;
        if !self.is_at_end() {
            return Err("Unexpected bytes after a byte-comparable path".to_string());
        }
        Ok(())
    }

    pub(super) fn pos(&self) -> usize {
        self.pos
    }

    pub(super) fn is_at_end(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn set_reversed(&mut self, reversed: bool) {
        self.flip = if reversed { 0xFF } else { 0 };
    }

    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).map(|b| b ^ self.flip)
    }

    fn read_byte(&mut self) -> Result<u8, String> {
        let byte = self
            .peek()
            .ok_or_else(|| "Truncated byte-comparable value".to_string())?;
        self.pos += 1;
        Ok(byte)
    }

    /// Appends the next `len` bytes to `out`.
    fn copy(&mut self, len: usize, out: &mut Vec<u8>) -> Result<(), String> {
        let bytes = self.buf[self.pos..]
            .get(..len)
            .ok_or_else(|| "Truncated byte-comparable value".to_string())?;
        out.extend(bytes.iter().map(|b| b ^ self.flip));
        self.pos += len;
        Ok(())
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let mut value = 0;
        for _ in 0..8 {
            value = value << 8 | u64::from(self.read_byte()?);
        }
        Ok(value)
    }

    fn expect(&mut self, separator: u8) -> Result<(), String> {
        let found = self.read_byte()?;
        if found != separator {
            return Err(format!(
                "Expected separator 0x{separator:02x} in a byte-comparable value, got 0x{found:02x}"
            ));
        }
        Ok(())
    }
}

pub(super) fn decode_unsigned_varint(inp: &mut Reader<'_>) -> Result<u64, String> {
    decode_flipped_unsigned_varint(inp, 0)
}

/// Decodes an unsigned varint whose bytes are XORed with `flip`.
fn decode_flipped_unsigned_varint(inp: &mut Reader<'_>, flip: u8) -> Result<u64, String> {
    let first = inp.read_byte()? ^ flip;
    let extra = first.leading_ones();
    let mut value = u64::from(first & 0xFFu8.checked_shr(extra).unwrap_or(0));
    for _ in 0..extra {
        value = value << 8 | u64::from(inp.read_byte()? ^ flip);
    }
    Ok(value)
}

fn decode_signed_varint(inp: &mut Reader<'_>) -> Result<i64, String> {
    let first = inp.read_byte()?;
    let is_negative = first < 0x80;
    let flip = if is_negative { 0xFF } else { 0 };
    let extra = ((first ^ flip) << 1).leading_ones();
    if extra < 7 {
        let mut value = u64::from((first ^ flip) & (0x7F >> extra));
        for _ in 0..extra {
            value = value << 8 | u64::from(inp.read_byte()? ^ flip);
        }
        return Ok(if is_negative { !value } else { value } as i64);
    }
    // There are 7 or 8 more bytes, which the top bit of the first of them tells.
    let second = inp.read_byte()?;
    let mut value = if is_negative { !0xFF } else { 0 } | u64::from(second);
    for _ in 0..6 {
        value = value << 8 | u64::from(inp.read_byte()?);
    }
    if (second ^ first) & 0x80 == 0 {
        value = (value << 8 | u64::from(inp.read_byte()?)) ^ (1 << 63);
    }
    Ok(value as i64)
}

/// Decodes bytes in which a run of zeros is `ESCAPE` and a byte for each zero, and which end with
/// an `ESCAPE` or in such a run. The separator after them is left in `inp`.
fn decode_escaped_bytes(inp: &mut Reader<'_>, out: &mut Vec<u8>) -> Result<(), String> {
    loop {
        let len = inp.buf[inp.pos..]
            .iter()
            .position(|b| b ^ inp.flip == ESCAPE)
            .ok_or_else(|| "Unterminated byte-comparable bytes".to_string())?;
        inp.copy(len, out)?;
        inp.pos += 1;
        loop {
            match inp.peek() {
                Some(ESCAPED_0_CONT) => {
                    inp.pos += 1;
                    out.push(0);
                }
                Some(ESCAPED_0_DONE) => {
                    inp.pos += 1;
                    out.push(0);
                    break;
                }
                _ => return Ok(()),
            }
        }
    }
}

/// Appends the serialized form of the next value, which has type `typ`, to `out`.
fn decode_value(
    typ: &ColumnType<'_>,
    inp: &mut Reader<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match typ {
        ColumnType::Native(NativeType::TinyInt) => decode_signed_fixed(inp, 1, out),
        ColumnType::Native(NativeType::SmallInt) => decode_signed_fixed(inp, 2, out),
        ColumnType::Native(NativeType::Int) => decode_signed_fixed(inp, 4, out),
        ColumnType::Native(NativeType::Timestamp) => decode_signed_fixed(inp, 8, out),
        ColumnType::Native(NativeType::BigInt) => {
            out.extend_from_slice(&decode_signed_varint(inp)?.to_be_bytes());
            Ok(())
        }
        ColumnType::Native(NativeType::Boolean) => inp.copy(1, out),
        ColumnType::Native(NativeType::Date) => inp.copy(4, out),
        ColumnType::Native(NativeType::Time) => inp.copy(8, out),
        ColumnType::Native(NativeType::Float) => decode_float(inp, 4, out),
        ColumnType::Native(NativeType::Double) => decode_float(inp, 8, out),
        ColumnType::Native(
            NativeType::Text
            | NativeType::Ascii
            | NativeType::Blob
            | NativeType::Inet
            | NativeType::Duration,
        ) => decode_escaped_bytes(inp, out),
        ColumnType::Native(NativeType::Uuid) => {
            let high = inp.read_u64()?;
            // The version comes first. The timestamp of version 1 is in the order of its value.
            let version = high >> 60;
            let high = if version == 1 {
                reorder_uuid_timestamp(high)
            } else {
                (high << 4) & !0xFFFF | version << 12 | high & 0xFFF
            };
            out.extend_from_slice(&high.to_be_bytes());
            inp.copy(8, out)
        }
        ColumnType::Native(NativeType::Timeuuid) => {
            let high = reorder_uuid_timestamp(inp.read_u64()?);
            let low = inp.read_u64()? ^ 0x8080_8080_8080_8080;
            out.extend_from_slice(&high.to_be_bytes());
            out.extend_from_slice(&low.to_be_bytes());
            Ok(())
        }
        ColumnType::Native(NativeType::Varint) => decode_varint(inp, out),
        ColumnType::Native(NativeType::Decimal) => decode_decimal(inp, out),
        ColumnType::Tuple(fields) => decode_tuple(fields.iter(), inp, out),
        ColumnType::UserDefinedType { definition, .. } => {
            decode_tuple(definition.field_types.iter().map(|(_, typ)| typ), inp, out)
        }
        ColumnType::Collection { typ, .. } => match typ {
            CollectionType::List(element) | CollectionType::Set(element) => {
                decode_collection(&[element], inp, out)
            }
            CollectionType::Map(key, value) => decode_collection(&[key, value], inp, out),
        },
        _ => Err(format!("Unsupported type of a key or cell path: {typ:?}")),
    }
}

fn reorder_uuid_timestamp(high: u64) -> u64 {
    high << 32 | (high >> 16) & 0xFFFF_0000 | high >> 48
}

fn decode_signed_fixed(inp: &mut Reader<'_>, len: usize, out: &mut Vec<u8>) -> Result<(), String> {
    let start = out.len();
    inp.copy(len, out)?;
    out[start] ^= 0x80;
    Ok(())
}

fn decode_float(inp: &mut Reader<'_>, len: usize, out: &mut Vec<u8>) -> Result<(), String> {
    let start = out.len();
    inp.copy(len, out)?;
    if out[start] < 0x80 {
        out[start..].iter_mut().for_each(|b| *b ^= 0xFF);
    } else {
        out[start] ^= 0x80;
    }
    Ok(())
}

/// Returns the shortest form of a big-endian two's complement number.
fn trim_sign_bytes(mut number: &[u8]) -> &[u8] {
    while let [0x00, 0x00..=0x7F, ..] | [0xFF, 0x80..=0xFF, ..] = number {
        number = &number[1..];
    }
    number
}

fn decode_varint(inp: &mut Reader<'_>, out: &mut Vec<u8>) -> Result<(), String> {
    let sign = match inp.peek() {
        Some(0x00) => 0xFF,
        Some(0xFF) => 0x00,
        _ => {
            let value = decode_signed_varint(inp)?.to_be_bytes();
            out.extend_from_slice(trim_sign_bytes(&value));
            return Ok(());
        }
    };
    inp.read_byte()?;
    let len = usize::try_from(decode_flipped_unsigned_varint(inp, sign)?)
        .ok()
        .and_then(|len| len.checked_add(VARINT_FULL_FORM_THRESHOLD))
        .ok_or_else(|| "Byte-comparable varint length overflow".to_string())?;
    if inp.peek().is_some_and(|first| (first ^ sign) & 0x80 != 0) {
        out.push(sign);
    }
    inp.copy(len, out)
}

/// Decodes a sign and exponent, and digits of base 100 with a sign each. The scale of the result is
/// even, so it can be another form of the value that was encoded.
fn decode_decimal(inp: &mut Reader<'_>, out: &mut Vec<u8>) -> Result<(), String> {
    let header = inp.read_byte()?;
    if header == DECIMAL_ZERO_HEADER {
        out.extend_from_slice(&[0; 5]);
        return Ok(());
    }
    let is_negative = header < DECIMAL_ZERO_HEADER;
    let exponent_len = i32::from(header & 0x7F) - DECIMAL_EXPONENT_LENGTH_HEADER;
    if exponent_len.abs() > 4 {
        return Err(format!("Invalid header of a decimal: 0x{header:02x}"));
    }
    let mut exponent: i32 = if exponent_len < 0 { -1 } else { 0 };
    for _ in 0..exponent_len.abs() {
        exponent = exponent << 8 | i32::from(inp.read_byte()?);
    }
    let mut exponent = i64::from(exponent);
    if is_negative {
        exponent = -exponent;
    }

    let mut unscaled = vec![0];
    loop {
        let digit = inp.read_byte()?;
        if digit == DECIMAL_LAST_BYTE {
            break;
        }
        append_digit(&mut unscaled, i32::from(digit) - 0x80);
        exponent -= 1;
    }
    let scale = i32::try_from(-2 * exponent)
        .map_err(|_| format!("Decimal scale out of range: {}", -2 * exponent))?;
    out.extend_from_slice(&scale.to_be_bytes());
    out.extend_from_slice(trim_sign_bytes(&unscaled));
    Ok(())
}

/// Multiplies a big-endian two's complement number by 100 and adds `digit`.
fn append_digit(number: &mut Vec<u8>, digit: i32) {
    let mut carry = digit;
    for byte in number[1..].iter_mut().rev() {
        let value = i32::from(*byte) * 100 + carry;
        *byte = value as u8;
        carry = value >> 8;
    }
    let value = i32::from(number[0] as i8) * 100 + carry;
    number[0] = value as u8;
    if i32::from(value as i8) != value {
        number.insert(0, (value >> 8) as u8);
    }
}

/// Whether `separator` is in place of a null component of a tuple or collection. Empty values of
/// types without an encoding for them are null too.
fn is_null_component(separator: u8) -> bool {
    separator == NEXT_CLUSTERING_NULL || separator == NEXT_COMPONENT_NULL
}

/// Writes the length of the value that starts at `start + 4` to the 4 bytes before it.
fn set_length(out: &mut [u8], start: usize) -> Result<(), String> {
    let len = i32::try_from(out.len() - start - 4)
        .map_err(|_| "Length of a nested value overflow".to_string())?;
    out[start..start + 4].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

fn decode_nested_value(
    typ: &ColumnType<'_>,
    inp: &mut Reader<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    decode_value(typ, inp, out)?;
    set_length(out, start)
}

fn decode_tuple<'t, 'r: 't>(
    fields: impl Iterator<Item = &'t ColumnType<'r>>,
    inp: &mut Reader<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    for field in fields {
        match inp.peek() {
            // The fields after the last one that is not null are left out.
            Some(TERMINATOR) => out.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(separator) if is_null_component(separator) => {
                inp.read_byte()?;
                out.extend_from_slice(&(-1i32).to_be_bytes());
            }
            _ => {
                inp.expect(NEXT_COMPONENT)?;
                decode_nested_value(field, inp, out)?;
            }
        }
    }
    inp.expect(TERMINATOR)
}

/// Decodes a collection whose elements consist of a value of each of `types`.
fn decode_collection(
    types: &[&ColumnType<'_>],
    inp: &mut Reader<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    let mut count = 0i32;
    while inp.peek() != Some(TERMINATOR) {
        for typ in types {
            if inp.peek().is_some_and(is_null_component) {
                // Collections have no nulls, so this is an empty value.
                inp.read_byte()?;
                out.extend_from_slice(&0i32.to_be_bytes());
            } else {
                inp.expect(NEXT_COMPONENT)?;
                decode_nested_value(typ, inp, out)?;
            }
        }
        count += 1;
    }
    out[start..start + 4].copy_from_slice(&count.to_be_bytes());
    inp.expect(TERMINATOR)
}

/// Splits the serialized partition key into its components.
pub(super) fn split_partition_key(
    key: &[u8],
    component_count: usize,
) -> Result<Vec<&[u8]>, String> {
    if component_count == 1 {
        return Ok(vec![key]);
    }
    let mut rest = key;
    let mut components = Vec::with_capacity(component_count);
    for _ in 0..component_count {
        let component = rest
            .split_first_chunk::<2>()
            .and_then(|(len, bytes)| {
                let (component, end) =
                    bytes.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
                // Each component is followed by a zero.
                rest = end.get(1..)?;
                Some(component)
            })
            .ok_or_else(|| "Truncated composite partition key".to_string())?;
        components.push(component);
    }
    Ok(components)
}

/// Appends the serialized partition key of the token and partition key in `inp` to `out`.
pub(super) fn decode_decorated_key(
    partitioner: Partitioner,
    inp: &mut Reader<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    inp.expect(NEXT_COMPONENT)?;
    let start = out.len();
    match partitioner {
        Partitioner::Murmur3 => inp.copy(8, out)?,
        Partitioner::ByteOrdered => decode_escaped_bytes(inp, out)?,
        Partitioner::Random => decode_varint(inp, out)?,
    }
    // Only the key after the token is returned.
    out.truncate(start);
    inp.expect(NEXT_COMPONENT)?;
    decode_escaped_bytes(inp, out)?;
    inp.expect_end()
}

/// Appends the value of the next clustering component to `out`, or returns `false` if it is null.
pub(super) fn decode_clustering_component(
    component: &ClusteringComponent,
    inp: &mut Reader<'_>,
    out: &mut Vec<u8>,
) -> Result<bool, String> {
    match inp.read_byte()? {
        NEXT_CLUSTERING_NULL => Ok(false),
        NEXT_COMPONENT_NULL | NEXT_COMPONENT_NULL_REVERSED => Ok(true),
        NEXT_COMPONENT => {
            inp.set_reversed(component.reversed);
            decode_value(&component.base_type, inp, out)?;
            inp.set_reversed(false);
            Ok(true)
        }
        separator => Err(format!(
            "Unexpected separator in a clustering: 0x{separator:02x}"
        )),
    }
}

/// Appends the serialized form of the cell path that takes the rest of `inp` to `out`.
pub(super) fn decode_cell_path(
    typ: &ColumnType<'_>,
    inp: &mut Reader<'_>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if inp.peek().is_some_and(is_null_component) {
        // The path is empty.
        inp.read_byte()?;
    } else {
        inp.expect(NEXT_COMPONENT)?;
        decode_value(typ, inp, out)?;
    }
    inp.expect_end()
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::Arc;

    use super::*;
    use crate::frame::response::result::UserDefinedType;

    const INT: ColumnType<'static> = ColumnType::Native(NativeType::Int);
    const TEXT: ColumnType<'static> = ColumnType::Native(NativeType::Text);

    fn frozen(typ: CollectionType<'static>) -> ColumnType<'static> {
        ColumnType::Collection { frozen: true, typ }
    }

    fn type_of(name: &str) -> ColumnType<'static> {
        let native = match name {
            "tinyint" => NativeType::TinyInt,
            "smallint" => NativeType::SmallInt,
            "int" => NativeType::Int,
            "bigint" => NativeType::BigInt,
            "varint" => NativeType::Varint,
            "decimal" => NativeType::Decimal,
            "float" => NativeType::Float,
            "double" => NativeType::Double,
            "text" => NativeType::Text,
            "ascii" => NativeType::Ascii,
            "blob" => NativeType::Blob,
            "boolean" => NativeType::Boolean,
            "uuid" => NativeType::Uuid,
            "timeuuid" => NativeType::Timeuuid,
            "timestamp" => NativeType::Timestamp,
            "date" => NativeType::Date,
            "time" => NativeType::Time,
            "inet" => NativeType::Inet,
            "duration" => NativeType::Duration,
            "frozen<tuple<int,text>>" => return ColumnType::Tuple(vec![INT, TEXT]),
            "frozen<udt<int,text>>" => {
                return ColumnType::UserDefinedType {
                    frozen: true,
                    definition: Arc::new(UserDefinedType {
                        name: Cow::Borrowed("u"),
                        keyspace: Cow::Borrowed("ks"),
                        field_types: vec![(Cow::Borrowed("a"), INT), (Cow::Borrowed("b"), TEXT)],
                    }),
                };
            }
            "frozen<list<int>>" => return frozen(CollectionType::List(Box::new(INT))),
            "frozen<set<text>>" => return frozen(CollectionType::Set(Box::new(TEXT))),
            "frozen<map<text,int>>" => {
                return frozen(CollectionType::Map(Box::new(TEXT), Box::new(INT)));
            }
            _ => panic!("unknown type {name}"),
        };
        ColumnType::Native(native)
    }

    fn from_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Returns the scale and the digits of a decimal without trailing zeros.
    fn decimal(bytes: &[u8]) -> (i32, i128) {
        let mut scale = i32::from_be_bytes(bytes[..4].try_into().unwrap());
        let sign = if bytes[4] < 0x80 { 0 } else { -1 };
        let mut unscaled = bytes[4..]
            .iter()
            .fold(sign, |number, &b| number << 8 | i128::from(b));
        while unscaled != 0 && unscaled % 10 == 0 {
            unscaled /= 10;
            scale -= 1;
        }
        (scale, unscaled)
    }

    #[test]
    fn decodes_values_encoded_by_cassandra() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/oss50-golden-vectors.json"
        ))
        .unwrap();
        for vector in vectors["vectors"].as_array().unwrap() {
            let encoded = from_hex(vector["oss50_hex"].as_str().unwrap());
            let expected = from_hex(vector["cql_hex"].as_str().unwrap());
            let type_name = vector["type"].as_str().unwrap();
            let mut inp = Reader::new(&encoded);
            let mut out = Vec::new();
            match vector["category"].as_str().unwrap() {
                "scalar" => {
                    let reversed = type_name
                        .strip_prefix("reversed<")
                        .and_then(|name| name.strip_suffix('>'));
                    inp.set_reversed(reversed.is_some());
                    let typ = type_of(reversed.unwrap_or(type_name));
                    decode_value(&typ, &mut inp, &mut out).unwrap();
                    if typ == ColumnType::Native(NativeType::Decimal) {
                        assert_eq!(decimal(&out), decimal(&expected), "{vector}");
                        out.clone_from(&expected);
                    }
                }
                "decorated_key" => {
                    let partitioner = match type_name {
                        "murmur3" => Partitioner::Murmur3,
                        "byte_ordered" => Partitioner::ByteOrdered,
                        "random" => Partitioner::Random,
                        _ => panic!("unknown partitioner {type_name}"),
                    };
                    decode_decorated_key(partitioner, &mut inp, &mut out).unwrap();
                }
                "clustering" => {
                    assert_eq!(type_name, "int_asc_text_desc");
                    for (base_type, reversed) in [(INT, false), (TEXT, true)] {
                        let component = ClusteringComponent {
                            base_type,
                            reversed,
                        };
                        let mut value = Vec::new();
                        assert!(
                            decode_clustering_component(&component, &mut inp, &mut value).unwrap()
                        );
                        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                        out.extend_from_slice(&value);
                    }
                    inp.expect_end().unwrap();
                }
                category => panic!("unknown category {category}"),
            }
            assert_eq!(out, expected, "{vector}");
            assert!(inp.is_at_end(), "{vector}");
        }
    }

    fn cell_path(typ: &ColumnType<'_>, encoded: &str) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        decode_cell_path(typ, &mut Reader::new(&from_hex(encoded)), &mut out)?;
        Ok(out)
    }

    #[test]
    fn decodes_empty_cell_paths() {
        for encoded in ["3E38", "3F38"] {
            assert_eq!(cell_path(&INT, encoded).unwrap(), b"");
        }
        assert_eq!(cell_path(&TEXT, "400038").unwrap(), b"");
    }

    #[test]
    fn rejects_malformed_values() {
        let tuple = type_of("frozen<tuple<int,text>>");
        for (typ, encoded) in [
            (&INT, "40800000"),
            (&INT, "4080000001"),
            (&INT, "408000000120"),
            (&INT, "40800000013838"),
            (&INT, "38"),
            (&TEXT, "4061"),
            (&tuple, "404080000001406100"),
            (&tuple, "40404080000001"),
            (&tuple, "4020"),
            (&type_of("varint"), "40FF05010203"),
            (&type_of("varint"), "40FFFFFFFFFFFFFFFFFFFF38"),
            (&type_of("decimal"), "40C08138"),
            (&type_of("decimal"), "40F081"),
        ] {
            let result = cell_path(typ, encoded);
            assert!(result.is_err(), "{encoded}: {result:?}");
        }
    }
}
