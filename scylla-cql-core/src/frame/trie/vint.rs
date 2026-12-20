//! Cassandra-compatible unsigned/signed VInt, reversed VInt, EncodingStats, and Murmur3 hash.

pub const TIMESTAMP_EPOCH: i64 = 1_442_880_000_000_000; // 2015-09-22T00:00:00Z in micros
pub const DELETION_TIME_EPOCH: i64 = 1_442_880_000; // 2015-09-22T00:00:00Z in seconds
pub const TTL_EPOCH: i32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodingStats {
    pub min_timestamp: i64,
    pub min_local_deletion_time: i64,
    pub min_ttl: i32,
}

impl EncodingStats {
    pub const NO_STATS: Self = Self {
        min_timestamp: TIMESTAMP_EPOCH,
        min_local_deletion_time: DELETION_TIME_EPOCH,
        min_ttl: TTL_EPOCH,
    };
}

impl Default for EncodingStats {
    fn default() -> Self {
        Self::NO_STATS
    }
}

#[inline]
pub fn encode_zigzag_64(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)) as u64
}

#[inline]
pub fn decode_zigzag_64(n: u64) -> i64 {
    ((n >> 1) as i64) ^ -((n & 1) as i64)
}

#[inline]
pub fn compute_unsigned_vint_size(value: u64) -> usize {
    let magnitude = (value | 1).leading_zeros() as usize;
    (639 - magnitude * 9) >> 6
}

#[inline]
pub fn compute_signed_vint_size(value: i64) -> usize {
    compute_unsigned_vint_size(encode_zigzag_64(value))
}

pub fn write_unsigned_vint(value: u64, out: &mut Vec<u8>) {
    let size = compute_unsigned_vint_size(value);
    if size == 1 {
        out.push(value as u8);
        return;
    }
    let extra = size - 1;
    if size == 9 {
        out.push(0xFF);
        out.extend_from_slice(&value.to_be_bytes());
        return;
    }
    let first_mask = (!0u32) << (8 - extra);
    out.push((first_mask | ((value >> (extra * 8)) as u32)) as u8);
    for shift in (0..extra).rev() {
        out.push((value >> (shift * 8)) as u8);
    }
}

pub fn write_unsigned_vint_u32(value: u32, out: &mut Vec<u8>) {
    write_unsigned_vint(u64::from(value), out);
}

pub fn write_signed_vint(value: i64, out: &mut Vec<u8>) {
    write_unsigned_vint(encode_zigzag_64(value), out);
}

pub fn write_reversed_unsigned_vint(value: u64, out: &mut Vec<u8>) {
    let size = compute_unsigned_vint_size(value);
    if size == 1 {
        out.push(value as u8);
        return;
    }
    let extra = size - 1;
    if size == 9 {
        for shift in 0..8 {
            out.push((value >> (shift * 8)) as u8);
        }
        out.push(0xFF);
        return;
    }
    for shift in 0..extra {
        out.push((value >> (shift * 8)) as u8);
    }
    let first_mask = (!0u32) << (8 - extra);
    out.push((first_mask | ((value >> (extra * 8)) as u32)) as u8);
}

pub fn read_unsigned_vint(buf: &mut &[u8]) -> Result<u64, String> {
    if buf.is_empty() {
        return Err("Unexpected EOF reading unsigned vint".to_string());
    }
    let first = buf[0] as i8;
    *buf = &buf[1..];
    if first >= 0 {
        return Ok(first as u64);
    }
    let extra = (!((first as i32 as u32) << 24)).leading_zeros() as usize;
    if buf.len() < extra {
        return Err("Truncated unsigned vint".to_string());
    }
    let mut val = u64::from((first as u8) & (0xFFu8.checked_shr(extra as u32).unwrap_or(0)));
    for &b in &buf[..extra] {
        val = (val << 8) | u64::from(b);
    }
    *buf = &buf[extra..];
    Ok(val)
}

pub fn read_unsigned_vint_usize(buf: &mut &[u8]) -> Result<usize, String> {
    let v = read_unsigned_vint(buf)?;
    usize::try_from(v).map_err(|_| format!("Unsigned vint out of usize range: {v}"))
}

pub fn read_unsigned_vint_u32(buf: &mut &[u8]) -> Result<u32, String> {
    let v = read_unsigned_vint(buf)?;
    u32::try_from(v).map_err(|_| format!("Unsigned vint out of u32 range: {v}"))
}

pub fn read_signed_vint(buf: &mut &[u8]) -> Result<i64, String> {
    Ok(decode_zigzag_64(read_unsigned_vint(buf)?))
}

/// Cassandra-exact Murmur3 x64 128-bit hash returning the primary signed 64-bit token.
pub fn murmur3_token(key: &[u8]) -> i64 {
    let length = key.len();
    if length == 0 {
        return i64::MIN;
    }
    let mut h1: i64 = 0;
    let mut h2: i64 = 0;
    let c1: i64 = 0x87c3_7b91_1142_53d5u64 as i64;
    let c2: i64 = 0x4cf5_ad43_2745_937fu64 as i64;

    let nblocks = length >> 4;
    for i in 0..nblocks {
        let base = i << 4;
        let mut k1 = i64::from_le_bytes(key[base..base + 8].try_into().unwrap());
        let mut k2 = i64::from_le_bytes(key[base + 8..base + 16].try_into().unwrap());

        k1 = k1.wrapping_mul(c1);
        k1 = k1.rotate_left(31);
        k1 = k1.wrapping_mul(c2);
        h1 ^= k1;

        h1 = h1.rotate_left(27);
        h1 = h1.wrapping_add(h2);
        h1 = h1.wrapping_mul(5).wrapping_add(0x52dc_e729);

        k2 = k2.wrapping_mul(c2);
        k2 = k2.rotate_left(33);
        k2 = k2.wrapping_mul(c1);
        h2 ^= k2;

        h2 = h2.rotate_left(31);
        h2 = h2.wrapping_add(h1);
        h2 = h2.wrapping_mul(5).wrapping_add(0x3849_5ab5);
    }

    let tail = &key[nblocks << 4..];
    let mut k1: i64 = 0;
    let mut k2: i64 = 0;
    let rem = length & 15;
    if rem >= 15 {
        k2 ^= (tail[14] as i8 as i64) << 48;
    }
    if rem >= 14 {
        k2 ^= (tail[13] as i8 as i64) << 40;
    }
    if rem >= 13 {
        k2 ^= (tail[12] as i8 as i64) << 32;
    }
    if rem >= 12 {
        k2 ^= (tail[11] as i8 as i64) << 24;
    }
    if rem >= 11 {
        k2 ^= (tail[10] as i8 as i64) << 16;
    }
    if rem >= 10 {
        k2 ^= (tail[9] as i8 as i64) << 8;
    }
    if rem >= 9 {
        k2 ^= tail[8] as i8 as i64;
        k2 = k2.wrapping_mul(c2);
        k2 = k2.rotate_left(33);
        k2 = k2.wrapping_mul(c1);
        h2 ^= k2;
    }
    if rem >= 8 {
        k1 ^= (tail[7] as i8 as i64) << 56;
    }
    if rem >= 7 {
        k1 ^= (tail[6] as i8 as i64) << 48;
    }
    if rem >= 6 {
        k1 ^= (tail[5] as i8 as i64) << 40;
    }
    if rem >= 5 {
        k1 ^= (tail[4] as i8 as i64) << 32;
    }
    if rem >= 4 {
        k1 ^= (tail[3] as i8 as i64) << 24;
    }
    if rem >= 3 {
        k1 ^= (tail[2] as i8 as i64) << 16;
    }
    if rem >= 2 {
        k1 ^= (tail[1] as i8 as i64) << 8;
    }
    if rem >= 1 {
        k1 ^= tail[0] as i8 as i64;
        k1 = k1.wrapping_mul(c1);
        k1 = k1.rotate_left(31);
        k1 = k1.wrapping_mul(c2);
        h1 ^= k1;
    }

    h1 ^= length as i64;
    h2 ^= length as i64;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix(h1);
    h2 = fmix(h2);
    h1 = h1.wrapping_add(h2);
    if h1 == i64::MIN { i64::MAX } else { h1 }
}

#[inline]
fn fmix(mut k: i64) -> i64 {
    k ^= ((k as u64) >> 33) as i64;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccdu64 as i64);
    k ^= ((k as u64) >> 33) as i64;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53u64 as i64);
    k ^= ((k as u64) >> 33) as i64;
    k
}
