//! Zero-copy iterative cursor and post-order immediate writer for Cassandra's `OnDiskTrie` /
//! `OnDiskDeletionAwareTrie` binary format.

use crate::frame::trie::vint::write_reversed_unsigned_vint;

const PREFIX_HAS_CHILD: u8 = 0x01;
const PREFIX_HAS_ASCENT: u8 = 0x02;
const PREFIX_HAS_DESCENT: u8 = 0x04;

const CHAIN_BITS: u8 = 0x40;
const SPARSE_BITS: u8 = 0x80;
const BITMAP_BITS: u8 = 0xE0;
const PREFIX_BITS: u8 = 0xF0;
const RELAY_BITS: u8 = 0xF8;

const MAX_LEAF_LEN: usize = 63;
const MAX_CHAIN_LEN: usize = 64;
const MAX_SPARSE_COUNT: usize = 25;

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Leaf,
    Chain,
    Sparse,
    Bitmap,
    Dense,
    Prefix,
    Relay,
}

#[inline]
fn node_kind(code: u8) -> NodeKind {
    match code >> 3 {
        0..=7 => NodeKind::Leaf,
        8..=15 => NodeKind::Chain,
        16..=27 => NodeKind::Sparse,
        28 => NodeKind::Bitmap,
        29 => NodeKind::Dense,
        30 => NodeKind::Prefix,
        _ => NodeKind::Relay,
    }
}

struct BacktrackEntry {
    depth: usize,
    post_code_pos: usize,
    node_code: u8,
    next_index: i32,
    extra: usize,
    bitmap_child_idx: i32,
}

/// Zero-copy forward/reverse iterative cursor over an on-disk Cassandra trie byte slice.
pub struct OnDiskTrieCursor<'a> {
    buf: &'a [u8],
    reverse: bool,
    path: Vec<u8>,
    payload: Option<(usize, usize)>,
    node_post_code_pos: Option<usize>,
    node_code: u8,
    node_next_index: i32,
    node_extra: usize,
    node_bitmap_child_idx: i32,
    stack: Vec<BacktrackEntry>,
    exhausted: bool,
    before_first: bool,
    remaining_steps: usize,
}

impl<'a> OnDiskTrieCursor<'a> {
    pub fn new(buf: &'a [u8], root_pos: usize, reverse: bool) -> Result<Self, String> {
        if root_pos > buf.len() {
            return Err(format!(
                "Out-of-bounds trie root_pos {root_pos} (buf len {})",
                buf.len()
            ));
        }
        let mut cursor = Self {
            buf,
            reverse,
            path: Vec::with_capacity(128),
            payload: None,
            node_post_code_pos: None,
            node_code: 0,
            node_next_index: 0,
            node_extra: 0,
            node_bitmap_child_idx: 0,
            stack: Vec::with_capacity(32),
            exhausted: false,
            before_first: true,
            remaining_steps: buf.len().saturating_mul(4).saturating_add(64),
        };
        if buf.is_empty() || root_pos == 0 {
            cursor.exhausted = true;
        } else {
            cursor.load_node(root_pos)?;
        }
        Ok(cursor)
    }

    /// Opens a cursor positioned on the child reached via single transition `first_byte` from `root_pos`.
    pub fn open_child(
        buf: &'a [u8],
        mut end_pos: usize,
        first_byte: u8,
        reverse: bool,
    ) -> Result<Option<Self>, String> {
        if end_pos > buf.len() {
            return Err(format!(
                "Out-of-bounds trie open_child root_pos {end_pos} (buf len {})",
                buf.len()
            ));
        }
        if buf.is_empty() || end_pos == 0 {
            return Ok(None);
        }
        let mut saw_prefix = false;
        let mut saw_relay = false;
        loop {
            if end_pos == 0 || end_pos > buf.len() {
                return Err(format!("Corrupt trie node end position: {end_pos}"));
            }
            let pcp = end_pos - 1;
            let code = buf[pcp];
            match node_kind(code) {
                NodeKind::Relay => {
                    if saw_relay {
                        return Err("Chained RELAY nodes are invalid".to_string());
                    }
                    saw_relay = true;
                    let bpp = ((code & 7) + 1) as usize;
                    let delta = usize::try_from(read_sized_int(buf, pcp, bpp)?)
                        .map_err(|_| "Corrupt RELAY delta".to_string())?;
                    let next_end = bpp
                        .checked_add(delta)
                        .and_then(|off| pcp.checked_sub(off))
                        .ok_or_else(|| "Corrupt RELAY target".to_string())?;
                    if next_end == 0 || next_end >= end_pos {
                        return Err("Non-post-order RELAY target".to_string());
                    }
                    end_pos = next_end;
                }
                NodeKind::Prefix => {
                    if saw_prefix {
                        return Err("Chained PREFIX nodes are invalid".to_string());
                    }
                    saw_prefix = true;
                    saw_relay = false;
                    let has_descent = (code & PREFIX_HAS_DESCENT) != 0;
                    let has_ascent = (code & PREFIX_HAS_ASCENT) != 0;
                    let has_child = (code & PREFIX_HAS_CHILD) != 0;
                    if !has_descent && !has_ascent {
                        return Err(
                            "Invalid PREFIX node without descent or ascent content".to_string()
                        );
                    }
                    if !has_child {
                        return Ok(None);
                    }
                    let mut pos = pcp;
                    if has_descent {
                        let vl = read_reversed_vint_len(buf, pos)?;
                        let len = read_reversed_vint_usize(buf, pos, vl)?;
                        pos = vl
                            .checked_add(len)
                            .and_then(|off| pos.checked_sub(off))
                            .ok_or_else(|| "Corrupt PREFIX descent".to_string())?;
                    }
                    if has_ascent {
                        let vl = read_reversed_vint_len(buf, pos)?;
                        let len = read_reversed_vint_usize(buf, pos, vl)?;
                        pos = vl
                            .checked_add(len)
                            .and_then(|off| pos.checked_sub(off))
                            .ok_or_else(|| "Corrupt PREFIX ascent".to_string())?;
                    }
                    if pos == 0 || pos >= end_pos {
                        return Err("Non-post-order PREFIX child target".to_string());
                    }
                    end_pos = pos;
                }
                NodeKind::Leaf => return Ok(None),
                NodeKind::Chain => {
                    let len = ((code & 63) + 1) as usize;
                    if pcp <= len {
                        return Err("Corrupt CHAIN length".to_string());
                    }
                    if buf[pcp - 1] != first_byte {
                        return Ok(None);
                    }
                    if len == 1 {
                        return Ok(Some(Self::new(buf, pcp - 1, reverse)?));
                    }
                    return Ok(Some(Self {
                        buf,
                        reverse,
                        path: Vec::with_capacity(128),
                        payload: None,
                        node_post_code_pos: Some(pcp - 1),
                        node_code: CHAIN_BITS | ((len - 2) as u8),
                        node_next_index: (len - 1) as i32,
                        node_extra: 0,
                        node_bitmap_child_idx: 0,
                        stack: Vec::with_capacity(32),
                        exhausted: false,
                        before_first: true,
                        remaining_steps: buf.len().saturating_mul(4).saturating_add(64),
                    }));
                }
                NodeKind::Sparse => {
                    let count = (((code >> 2) & 0x1F) + 2) as usize;
                    let bpp = ((code & 3) + 1) as usize;
                    let base = pcp
                        .checked_sub(count + (count - 1) * bpp)
                        .ok_or_else(|| "Corrupt SPARSE node".to_string())?;
                    for i in 0..count {
                        if buf[pcp - 1 - i] == first_byte {
                            let delta = if i == 0 {
                                0
                            } else {
                                usize::try_from(read_sized_int(
                                    buf,
                                    pcp - count - (i - 1) * bpp,
                                    bpp,
                                )?)
                                .map_err(|_| "Corrupt SPARSE delta".to_string())?
                            };
                            let child = base
                                .checked_sub(delta)
                                .ok_or_else(|| "Corrupt SPARSE child".to_string())?;
                            if child == 0 || child >= end_pos {
                                return Err("Non-post-order SPARSE child".to_string());
                            }
                            return Ok(Some(Self::new(buf, child, reverse)?));
                        }
                    }
                    return Ok(None);
                }
                NodeKind::Bitmap => {
                    if pcp < 32 {
                        return Err("Truncated BITMAP node".to_string());
                    }
                    let byte_idx = (first_byte >> 3) as usize;
                    let bit_mask = 1u8 << (first_byte & 7);
                    let count = bitmap_cardinality(buf, pcp);
                    if count == 0 {
                        return Err("Empty BITMAP node".to_string());
                    }
                    let bpp = ((code & 7) + 1) as usize;
                    let base = pcp
                        .checked_sub(32 + (count - 1) * bpp)
                        .ok_or_else(|| "Corrupt BITMAP node".to_string())?;
                    if (buf[pcp - 1 - byte_idx] & bit_mask) == 0 {
                        return Ok(None);
                    }
                    let child_idx = bitmap_cardinality_up_to(buf, pcp, first_byte as usize);
                    let delta = if child_idx == 0 {
                        0
                    } else {
                        usize::try_from(read_sized_int(buf, pcp - 32 - (child_idx - 1) * bpp, bpp)?)
                            .map_err(|_| "Corrupt BITMAP delta".to_string())?
                    };
                    let child = base
                        .checked_sub(delta)
                        .ok_or_else(|| "Corrupt BITMAP child".to_string())?;
                    if child == 0 || child >= end_pos {
                        return Err("Non-post-order BITMAP child".to_string());
                    }
                    return Ok(Some(Self::new(buf, child, reverse)?));
                }
                NodeKind::Dense => {
                    let bpp = ((code & 7) + 1) as usize;
                    let base = pcp
                        .checked_sub(256 * bpp)
                        .ok_or_else(|| "Corrupt DENSE node".to_string())?;
                    let not_present = if bpp == 8 {
                        u64::MAX
                    } else {
                        (1u64 << (bpp * 8)) - 1
                    };
                    let delta = read_sized_int(buf, pcp - (first_byte as usize) * bpp, bpp)?;
                    if delta == not_present {
                        return Ok(None);
                    }
                    let delta_usize =
                        usize::try_from(delta).map_err(|_| "Corrupt DENSE delta".to_string())?;
                    let child = base
                        .checked_sub(delta_usize)
                        .ok_or_else(|| "Corrupt DENSE child".to_string())?;
                    if child == 0 || child >= end_pos {
                        return Err("Non-post-order DENSE child".to_string());
                    }
                    return Ok(Some(Self::new(buf, child, reverse)?));
                }
            }
        }
    }

    pub fn next_payload(&mut self) -> Result<bool, String> {
        if self.exhausted {
            return Ok(false);
        }
        if self.before_first {
            self.before_first = false;
            if self.payload.is_some() {
                return Ok(true);
            }
        }
        while self.advance_step()? {
            if self.payload.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[inline]
    pub fn path(&self) -> &[u8] {
        &self.path
    }

    #[inline]
    pub fn payload_range(&self) -> Option<(usize, usize)> {
        self.payload
    }

    #[inline]
    pub fn payload_slice(&self) -> Option<&'a [u8]> {
        self.payload.map(|(s, len)| &self.buf[s..s + len])
    }

    fn load_node(&mut self, mut end_pos: usize) -> Result<(), String> {
        self.payload = None;
        let mut saw_prefix = false;
        let mut saw_relay = false;
        loop {
            if end_pos == 0 || end_pos > self.buf.len() {
                return Err(format!("Corrupt trie node end position: {end_pos}"));
            }
            let pcp = end_pos - 1;
            let code = self.buf[pcp];
            match node_kind(code) {
                NodeKind::Relay => {
                    if saw_relay {
                        return Err("Chained RELAY nodes are invalid".to_string());
                    }
                    saw_relay = true;
                    let bpp = ((code & 7) + 1) as usize;
                    let delta = usize::try_from(read_sized_int(self.buf, pcp, bpp)?)
                        .map_err(|_| "Corrupt RELAY delta".to_string())?;
                    let next_end = bpp
                        .checked_add(delta)
                        .and_then(|off| pcp.checked_sub(off))
                        .ok_or_else(|| "Corrupt RELAY target".to_string())?;
                    if next_end == 0 || next_end >= end_pos {
                        return Err("Non-post-order RELAY target".to_string());
                    }
                    end_pos = next_end;
                }
                NodeKind::Leaf => {
                    let len = code as usize;
                    if len > pcp {
                        return Err(format!("Corrupt LEAF length {len} at {pcp}"));
                    }
                    self.payload = Some((pcp - len, len));
                    self.node_post_code_pos = None;
                    return Ok(());
                }
                NodeKind::Prefix => {
                    if saw_prefix {
                        return Err("Chained PREFIX nodes are invalid".to_string());
                    }
                    saw_prefix = true;
                    saw_relay = false;
                    let has_descent = (code & PREFIX_HAS_DESCENT) != 0;
                    let has_ascent = (code & PREFIX_HAS_ASCENT) != 0;
                    let has_child = (code & PREFIX_HAS_CHILD) != 0;
                    if !has_descent && !has_ascent {
                        return Err(
                            "Invalid PREFIX node without descent or ascent content".to_string()
                        );
                    }
                    let mut pos = pcp;
                    if has_descent {
                        let vl = read_reversed_vint_len(self.buf, pos)?;
                        let len = read_reversed_vint_usize(self.buf, pos, vl)?;
                        pos = pos
                            .checked_sub(vl)
                            .ok_or_else(|| "Corrupt PREFIX descent vint".to_string())?;
                        let start = pos
                            .checked_sub(len)
                            .ok_or_else(|| "Corrupt PREFIX descent payload".to_string())?;
                        self.payload = Some((start, len));
                        pos = start;
                    }
                    if has_ascent {
                        let vl = read_reversed_vint_len(self.buf, pos)?;
                        let len = read_reversed_vint_usize(self.buf, pos, vl)?;
                        pos = vl
                            .checked_add(len)
                            .and_then(|off| pos.checked_sub(off))
                            .ok_or_else(|| "Corrupt PREFIX ascent".to_string())?;
                    }
                    if !has_child {
                        self.node_post_code_pos = None;
                        return Ok(());
                    }
                    if pos == 0 || pos >= end_pos {
                        return Err("Non-post-order PREFIX child target".to_string());
                    }
                    end_pos = pos;
                }
                NodeKind::Chain => {
                    let len = ((code & 63) + 1) as usize;
                    if pcp < len {
                        return Err("Corrupt CHAIN length".to_string());
                    }
                    self.node_post_code_pos = Some(pcp);
                    self.node_code = code;
                    self.node_next_index = len as i32;
                    return Ok(());
                }
                NodeKind::Sparse => {
                    let count = (((code >> 2) & 0x1F) + 2) as usize;
                    let bpp = ((code & 3) + 1) as usize;
                    if pcp < count + (count - 1) * bpp {
                        return Err("Truncated SPARSE node".to_string());
                    }
                    self.node_post_code_pos = Some(pcp);
                    self.node_code = code;
                    self.node_extra = count;
                    self.node_next_index = if self.reverse { (count - 1) as i32 } else { 0 };
                    return Ok(());
                }
                NodeKind::Bitmap => {
                    if pcp < 32 {
                        return Err("Truncated BITMAP node".to_string());
                    }
                    let count = bitmap_cardinality(self.buf, pcp);
                    if count == 0 {
                        return Err("Empty BITMAP node".to_string());
                    }
                    let bpp = ((code & 7) + 1) as usize;
                    if pcp < 32 + (count - 1) * bpp {
                        return Err("Truncated BITMAP child table".to_string());
                    }
                    self.node_post_code_pos = Some(pcp);
                    self.node_code = code;
                    self.node_extra = count;
                    self.node_next_index = find_next_bitmap(
                        self.buf,
                        pcp,
                        if self.reverse { 255 } else { 0 },
                        self.reverse,
                    );
                    self.node_bitmap_child_idx = if self.reverse { (count as i32) - 1 } else { 0 };
                    return Ok(());
                }
                NodeKind::Dense => {
                    let bpp = ((code & 7) + 1) as usize;
                    if pcp < 256 * bpp {
                        return Err("Truncated DENSE node".to_string());
                    }
                    let next_idx = find_next_dense(
                        self.buf,
                        pcp,
                        code,
                        if self.reverse { 255 } else { 0 },
                        self.reverse,
                    )?;
                    if !(0..=255).contains(&next_idx) {
                        return Err("Empty DENSE node with no children".to_string());
                    }
                    self.node_post_code_pos = Some(pcp);
                    self.node_code = code;
                    self.node_next_index = next_idx;
                    return Ok(());
                }
            }
        }
    }

    fn advance_step(&mut self) -> Result<bool, String> {
        if self.remaining_steps == 0 {
            return Err("Trie cursor exceeded step budget".to_string());
        }
        self.remaining_steps -= 1;
        if self.node_post_code_pos.is_some() && self.descend_from_current()? {
            return Ok(true);
        }
        while let Some(bt) = self.stack.pop() {
            self.path.truncate(bt.depth);
            self.node_post_code_pos = Some(bt.post_code_pos);
            self.node_code = bt.node_code;
            self.node_next_index = bt.next_index;
            self.node_extra = bt.extra;
            self.node_bitmap_child_idx = bt.bitmap_child_idx;
            if self.descend_from_current()? {
                return Ok(true);
            }
        }
        self.exhausted = true;
        self.payload = None;
        Ok(false)
    }

    fn descend_from_current(&mut self) -> Result<bool, String> {
        let Some(pcp) = self.node_post_code_pos else {
            return Ok(false);
        };
        let code = self.node_code;
        match node_kind(code) {
            NodeKind::Chain => {
                let rem = self.node_next_index as usize;
                if pcp < rem {
                    return Err("Corrupt CHAIN length".to_string());
                }
                for i in 0..rem {
                    self.path.push(self.buf[pcp - 1 - i]);
                }
                self.load_node(pcp - rem)?;
                Ok(true)
            }
            NodeKind::Sparse => {
                let count = self.node_extra;
                let idx = self.node_next_index;
                if idx < 0 || (idx as usize) >= count {
                    self.node_post_code_pos = None;
                    return Ok(false);
                }
                let next_idx = if self.reverse { idx - 1 } else { idx + 1 };
                if next_idx >= 0 && (next_idx as usize) < count {
                    self.stack.push(BacktrackEntry {
                        depth: self.path.len(),
                        post_code_pos: pcp,
                        node_code: code,
                        next_index: next_idx,
                        extra: count,
                        bitmap_child_idx: 0,
                    });
                }
                let uidx = idx as usize;
                self.path.push(self.buf[pcp - 1 - uidx]);
                let bpp = ((code & 3) + 1) as usize;
                let base = pcp
                    .checked_sub(count + (count - 1) * bpp)
                    .ok_or_else(|| "Corrupt SPARSE node".to_string())?;
                let delta = if uidx == 0 {
                    0
                } else {
                    usize::try_from(read_sized_int(
                        self.buf,
                        pcp - count - (uidx - 1) * bpp,
                        bpp,
                    )?)
                    .map_err(|_| "Corrupt SPARSE delta".to_string())?
                };
                let child = base
                    .checked_sub(delta)
                    .ok_or_else(|| "Corrupt SPARSE child".to_string())?;
                if child == 0 || child > pcp {
                    return Err("Non-post-order SPARSE child".to_string());
                }
                self.load_node(child)?;
                Ok(true)
            }
            NodeKind::Bitmap => {
                let trans = self.node_next_index;
                if !(0..=255).contains(&trans) {
                    self.node_post_code_pos = None;
                    return Ok(false);
                }
                let count = self.node_extra;
                let child_idx = self.node_bitmap_child_idx;
                let next_trans = find_next_bitmap(
                    self.buf,
                    pcp,
                    if self.reverse { trans - 1 } else { trans + 1 },
                    self.reverse,
                );
                if (0..=255).contains(&next_trans) {
                    self.stack.push(BacktrackEntry {
                        depth: self.path.len(),
                        post_code_pos: pcp,
                        node_code: code,
                        next_index: next_trans,
                        extra: count,
                        bitmap_child_idx: if self.reverse {
                            child_idx - 1
                        } else {
                            child_idx + 1
                        },
                    });
                }
                self.path.push(trans as u8);
                let bpp = ((code & 7) + 1) as usize;
                let base = pcp
                    .checked_sub(32 + (count - 1) * bpp)
                    .ok_or_else(|| "Corrupt BITMAP node".to_string())?;
                let uci = child_idx as usize;
                let delta = if uci == 0 {
                    0
                } else {
                    usize::try_from(read_sized_int(self.buf, pcp - 32 - (uci - 1) * bpp, bpp)?)
                        .map_err(|_| "Corrupt BITMAP delta".to_string())?
                };
                let child = base
                    .checked_sub(delta)
                    .ok_or_else(|| "Corrupt BITMAP child".to_string())?;
                if child == 0 || child > pcp {
                    return Err("Non-post-order BITMAP child".to_string());
                }
                self.load_node(child)?;
                Ok(true)
            }
            NodeKind::Dense => {
                let trans = self.node_next_index;
                if !(0..=255).contains(&trans) {
                    self.node_post_code_pos = None;
                    return Ok(false);
                }
                let next_trans = find_next_dense(
                    self.buf,
                    pcp,
                    code,
                    if self.reverse { trans - 1 } else { trans + 1 },
                    self.reverse,
                )?;
                if (0..=255).contains(&next_trans) {
                    self.stack.push(BacktrackEntry {
                        depth: self.path.len(),
                        post_code_pos: pcp,
                        node_code: code,
                        next_index: next_trans,
                        extra: 0,
                        bitmap_child_idx: 0,
                    });
                }
                self.path.push(trans as u8);
                let bpp = ((code & 7) + 1) as usize;
                let base = pcp
                    .checked_sub(256 * bpp)
                    .ok_or_else(|| "Corrupt DENSE node".to_string())?;
                let delta =
                    usize::try_from(read_sized_int(self.buf, pcp - (trans as usize) * bpp, bpp)?)
                        .map_err(|_| "Corrupt DENSE delta".to_string())?;
                let child = base
                    .checked_sub(delta)
                    .ok_or_else(|| "Corrupt DENSE child".to_string())?;
                if child == 0 || child > pcp {
                    return Err("Non-post-order DENSE child".to_string());
                }
                self.load_node(child)?;
                Ok(true)
            }
            _ => {
                self.node_post_code_pos = None;
                Ok(false)
            }
        }
    }
}

fn read_reversed_vint_len(buf: &[u8], pos: usize) -> Result<usize, String> {
    if pos == 0 || pos > buf.len() {
        return Err("Out-of-bounds reversed vint".to_string());
    }
    let first = buf[pos - 1] as i8;
    if first >= 0 {
        return Ok(1);
    }
    Ok((!((first as i32 as u32) << 24)).leading_zeros() as usize + 1)
}

fn read_reversed_vint_usize(buf: &[u8], pos: usize, vint_len: usize) -> Result<usize, String> {
    let val = if vint_len == 9 {
        read_sized_int(buf, pos - 1, 8)?
    } else {
        read_sized_int(buf, pos, vint_len)? & ((1u64 << (vint_len * 7)) - 1)
    };
    usize::try_from(val).map_err(|_| format!("Corrupt reversed vint length: {val}"))
}

fn read_sized_int(buf: &[u8], pos: usize, bytes: usize) -> Result<u64, String> {
    if pos < bytes || pos > buf.len() {
        return Err(format!(
            "Out-of-bounds read_sized_int(pos={pos}, bytes={bytes})"
        ));
    }
    let mut v = 0u64;
    for i in 0..bytes {
        v = (v << 8) | u64::from(buf[pos - 1 - i]);
    }
    Ok(v)
}

fn bitmap_cardinality(buf: &[u8], pcp: usize) -> usize {
    let mut bits = 0usize;
    for i in 0..32 {
        bits += buf[pcp - 1 - i].count_ones() as usize;
    }
    bits
}

fn bitmap_cardinality_up_to(buf: &[u8], pcp: usize, up_to: usize) -> usize {
    let mut bits = 0usize;
    let full = up_to >> 3;
    for i in 0..full {
        bits += buf[pcp - 1 - i].count_ones() as usize;
    }
    let rem = up_to & 7;
    if rem > 0 {
        bits += (buf[pcp - 1 - full] & ((1u8 << rem) - 1)).count_ones() as usize;
    }
    bits
}

fn find_next_bitmap(buf: &[u8], pcp: usize, start: i32, reverse: bool) -> i32 {
    if !(0..=255).contains(&start) {
        return start;
    }
    if !reverse {
        let mut i = (start >> 3) as usize;
        let rem = (start & 7) as u32;
        let mut b = buf[pcp - 1 - i] & !((1u8 << rem) - 1);
        loop {
            let tz = b.trailing_zeros();
            if tz < 8 {
                return (i as i32) * 8 + (tz as i32);
            }
            i += 1;
            if i == 32 {
                return 256;
            }
            b = buf[pcp - 1 - i];
        }
    } else {
        let mut i = start >> 3;
        let rem = (start & 7) as u32;
        let mask = if rem == 7 {
            0xFFu8
        } else {
            (1u8 << (rem + 1)) - 1
        };
        let mut b = buf[pcp - 1 - (i as usize)] & mask;
        loop {
            if b != 0 {
                let lz = b.leading_zeros();
                return i * 8 + (7 - lz as i32);
            }
            i -= 1;
            if i < 0 {
                return -1;
            }
            b = buf[pcp - 1 - (i as usize)];
        }
    }
}

fn find_next_dense(
    buf: &[u8],
    pcp: usize,
    code: u8,
    start: i32,
    reverse: bool,
) -> Result<i32, String> {
    let bpp = ((code & 7) + 1) as usize;
    if pcp < 256 * bpp {
        return Err("Truncated DENSE node".to_string());
    }
    let not_present = if bpp == 8 {
        u64::MAX
    } else {
        (1u64 << (bpp * 8)) - 1
    };
    let mut idx = start;
    while (0..=255).contains(&idx) {
        if read_sized_int(buf, pcp - (idx as usize) * bpp, bpp)? != not_present {
            return Ok(idx);
        }
        idx += if reverse { -1 } else { 1 };
    }
    Ok(idx)
}

// ---- Post-order immediate OnDiskDeletionAwareTrie writer ----

pub struct TrieWriteEntry {
    pub key: Vec<u8>,
    pub descent_payload: Option<Vec<u8>>,
    pub ascent_payload: Option<Vec<u8>>,
}

struct WriteNode {
    descent_payload: Option<Vec<u8>>,
    ascent_payload: Option<Vec<u8>>,
    edges: Vec<(u8, WriteNode)>,
}

impl Drop for WriteNode {
    fn drop(&mut self) {
        if self.edges.is_empty() {
            return;
        }
        let mut stack: Vec<WriteNode> = self.edges.drain(..).map(|(_, child)| child).collect();
        while let Some(mut node) = stack.pop() {
            for (_, child) in node.edges.drain(..) {
                stack.push(child);
            }
        }
    }
}

impl WriteNode {
    fn new() -> Self {
        Self {
            descent_payload: None,
            ascent_payload: None,
            edges: Vec::new(),
        }
    }

    fn get_or_create_child(&mut self, b: u8) -> &mut WriteNode {
        match self.edges.binary_search_by_key(&b, |(t, _)| *t) {
            Ok(pos) => &mut self.edges[pos].1,
            Err(pos) => {
                self.edges.insert(pos, (b, WriteNode::new()));
                &mut self.edges[pos].1
            }
        }
    }
}

pub fn write_deletion_aware_trie(
    live_entries: &[TrieWriteEntry],
    deletion_entries: &[TrieWriteEntry],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    let del_root = if !deletion_entries.is_empty() {
        let tree = build_write_tree(deletion_entries);
        Some(write_tree_iterative(&tree, &mut out, None))
    } else {
        None
    };
    let live_tree = build_write_tree(live_entries);
    write_tree_iterative(&live_tree, &mut out, del_root);
    out
}

fn build_write_tree(entries: &[TrieWriteEntry]) -> WriteNode {
    let mut root = WriteNode::new();
    for e in entries {
        let mut cur = &mut root;
        for &b in &e.key {
            cur = cur.get_or_create_child(b);
        }
        if e.descent_payload.is_some() {
            cur.descent_payload = e.descent_payload.clone();
        }
        if e.ascent_payload.is_some() {
            cur.ascent_payload = e.ascent_payload.clone();
        }
    }
    root
}

struct WriteFrame<'a> {
    node: &'a WriteNode,
    root_alt_branch: Option<usize>,
    is_chain: bool,
    chain_bytes: [u8; MAX_CHAIN_LEN],
    chain_len: usize,
    chain_target: Option<&'a WriteNode>,
    next_child_rev: usize,
    child_ends: Vec<usize>,
}

fn write_tree_iterative(
    root: &WriteNode,
    out: &mut Vec<u8>,
    root_alt_branch: Option<usize>,
) -> usize {
    let mut stack: Vec<WriteFrame<'_>> = Vec::with_capacity(64);
    stack.push(new_write_frame(root, root_alt_branch));
    let mut last_end = 0usize;

    while let Some(top) = stack.last_mut() {
        if top.is_chain {
            if let Some(target) = top.chain_target.take() {
                stack.push(new_write_frame(target, None));
                continue;
            }
            let frame = stack.pop().unwrap();
            let child_end = last_end;
            if child_end != out.len() {
                write_relay((out.len() - child_end) as u64, out);
            }
            for &b in frame.chain_bytes[..frame.chain_len].iter().rev() {
                out.push(b);
            }
            out.push(CHAIN_BITS | ((frame.chain_len - 1) as u8));
            let children_end = out.len();
            last_end = emit_node_payload(frame.node, children_end, frame.root_alt_branch, out);
            continue;
        }

        let count = top.node.edges.len();
        if count > 1 && top.next_child_rev > 0 {
            if top.next_child_rev < count {
                top.child_ends[top.next_child_rev] = last_end;
            }
            top.next_child_rev -= 1;
            let child = &top.node.edges[top.next_child_rev].1;
            stack.push(new_write_frame(child, None));
            continue;
        }

        let mut frame = stack.pop().unwrap();
        let children_end = if count > 1 {
            frame.child_ends[0] = last_end;
            let mut base_pos = out.len();
            if frame.child_ends[0] != base_pos {
                write_relay((base_pos - frame.child_ends[0]) as u64, out);
                base_pos = out.len();
            }
            let max_delta = frame.child_ends[1..]
                .iter()
                .map(|&ce| (base_pos - ce) as u64)
                .max()
                .unwrap_or(0);
            let bpp = bytes_needed(max_delta);

            if count <= MAX_SPARSE_COUNT && bpp <= 4 {
                for &ce in frame.child_ends[1..].iter().rev() {
                    write_reversed_sized_int((base_pos - ce) as u64, bpp, out);
                }
                for (t, _) in frame.node.edges.iter().rev() {
                    out.push(*t);
                }
                out.push(SPARSE_BITS | (((count - 2) as u8) << 2) | ((bpp - 1) as u8));
            } else {
                for &ce in frame.child_ends[1..].iter().rev() {
                    write_reversed_sized_int((base_pos - ce) as u64, bpp, out);
                }
                let mut bitmap = [0u8; 32];
                for &(t, _) in &frame.node.edges {
                    bitmap[(t >> 3) as usize] |= 1u8 << (t & 7);
                }
                for &bm in bitmap.iter().rev() {
                    out.push(bm);
                }
                out.push(BITMAP_BITS | ((bpp - 1) as u8));
            }
            out.len()
        } else {
            0
        };
        last_end = emit_node_payload(frame.node, children_end, frame.root_alt_branch, out);
    }

    last_end
}

fn new_write_frame<'a>(node: &'a WriteNode, root_alt_branch: Option<usize>) -> WriteFrame<'a> {
    if node.edges.len() == 1 {
        let mut chain_bytes = [0u8; MAX_CHAIN_LEN];
        let mut chain_len = 0usize;
        let mut cur = node;
        while cur.edges.len() == 1 && chain_len < MAX_CHAIN_LEN {
            let (t, ref child) = cur.edges[0];
            chain_bytes[chain_len] = t;
            chain_len += 1;
            cur = child;
            if cur.descent_payload.is_some() || cur.ascent_payload.is_some() {
                break;
            }
        }
        WriteFrame {
            node,
            root_alt_branch,
            is_chain: true,
            chain_bytes,
            chain_len,
            chain_target: Some(cur),
            next_child_rev: 0,
            child_ends: Vec::new(),
        }
    } else {
        let count = node.edges.len();
        WriteFrame {
            node,
            root_alt_branch,
            is_chain: false,
            chain_bytes: [0u8; MAX_CHAIN_LEN],
            chain_len: 0,
            chain_target: None,
            next_child_rev: count,
            child_ends: if count > 1 {
                vec![0usize; count]
            } else {
                Vec::new()
            },
        }
    }
}

fn emit_node_payload(
    node: &WriteNode,
    children_end: usize,
    root_alt_branch: Option<usize>,
    out: &mut Vec<u8>,
) -> usize {
    let has_children = !node.edges.is_empty();
    let has_descent = node.descent_payload.is_some();
    let has_ascent = node.ascent_payload.is_some() || root_alt_branch.is_some();
    if !has_descent && !has_ascent {
        return children_end;
    }

    if !has_children
        && !has_ascent
        && let Some(ref payload) = node.descent_payload
        && payload.len() <= MAX_LEAF_LEN
    {
        out.extend_from_slice(payload);
        out.push(payload.len() as u8);
        return out.len();
    }

    if let Some(alt_pos) = root_alt_branch {
        let slot_start = out.len();
        let delta = (slot_start - alt_pos) as u64;
        if delta == 0 {
            out.push(0);
        } else {
            let bpp = bytes_needed(delta);
            write_reversed_sized_int(delta, bpp, out);
            write_reversed_unsigned_vint(bpp as u64, out);
        }
    } else if let Some(ref ascent) = node.ascent_payload {
        out.extend_from_slice(ascent);
        write_reversed_unsigned_vint(ascent.len() as u64, out);
    }

    if let Some(ref descent) = node.descent_payload {
        out.extend_from_slice(descent);
        write_reversed_unsigned_vint(descent.len() as u64, out);
    }

    let prefix_code = PREFIX_BITS
        | if has_children { PREFIX_HAS_CHILD } else { 0 }
        | if has_ascent { PREFIX_HAS_ASCENT } else { 0 }
        | if has_descent { PREFIX_HAS_DESCENT } else { 0 };
    out.push(prefix_code);
    out.len()
}

fn write_relay(delta: u64, out: &mut Vec<u8>) {
    let bpp = bytes_needed(delta);
    write_reversed_sized_int(delta, bpp, out);
    out.push(RELAY_BITS | ((bpp - 1) as u8));
}

fn bytes_needed(value: u64) -> usize {
    if value <= 0xFF {
        1
    } else if value <= 0xFFFF {
        2
    } else if value <= 0xFF_FFFF {
        3
    } else if value <= 0xFFFF_FFFF {
        4
    } else if value <= 0xFF_FFFF_FFFF {
        5
    } else if value <= 0xFFFF_FFFF_FFFF {
        6
    } else if value <= 0xFF_FFFF_FFFF_FFFF {
        7
    } else {
        8
    }
}

fn write_reversed_sized_int(value: u64, bytes: usize, out: &mut Vec<u8>) {
    for i in 0..bytes {
        out.push(((value >> (i * 8)) & 0xFF) as u8);
    }
}
