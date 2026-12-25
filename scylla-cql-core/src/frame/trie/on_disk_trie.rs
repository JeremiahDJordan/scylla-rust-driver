//! Cursor over the tries of `TRIE_ROWS` segments.
//!
//! A node ends with its code, which says what comes before it:
//!
//! | Code | Node | Bytes before the code |
//! |---|---|---|
//! | `00`-`1F` | leaf | payload |
//! | `20`-`6F` | leaf with a path | payload, its length, path |
//! | `70`-`7F` | chain | transitions |
//! | `80`-`C3` | sparse | distances between the ends of the children, transitions |
//! | `E0`-`E7` | bitmap | pointers, 32 bytes with a bit for each transition |
//! | `E8`-`EF` | dense | 256 pointers |
//! | `F0`-`F7` | content | payload, its length |
//! | `F8`-`FF` | relay | distance to the node it stands for |
//!
//! Children without a distance or pointer end where the bytes of their parent start.

use super::byte_comparable::TERMINATOR;

/// The first byte of the payload of a cell with the times of its row, which leaves can leave out.
const OMITTED_HEADER: u8 = 0x48;

/// Payloads that start with this or more have all cells of a column, and nothing is below them.
const FIRST_PACKED_HEADER: u8 = 0x80;

const CONTENT_HAS_CHILD: u8 = 0x01;
const CONTENT_HAS_PAYLOAD: u8 = 0x04;

/// The payload of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Payload {
    /// The first byte, which is not in the trie if the leaf leaves it out.
    pub(super) header: u8,
    /// Where the other bytes start.
    pub(super) start: usize,
    pub(super) end: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BranchKind {
    Sparse { is_last_child_near: bool },
    Bitmap,
    Dense,
}

/// A node with several children, some of which may still have to be visited.
struct Branch {
    kind: BranchKind,
    /// The length of the path that leads to the node.
    path_len: usize,
    /// Where the bytes of the node start, and so where its child without a distance or pointer ends.
    start: usize,
    /// Where the transitions, the bitmap or the pointers end.
    end: usize,
    pointer_len: usize,
    child_count: usize,
    /// How many children were visited.
    visited: usize,
    /// How many transitions of a bitmap or dense node were tried.
    tried: usize,
    /// Where the last visited child of a sparse node ends.
    child_end: usize,
}

/// Visits the payloads of a trie, in the order of their paths or in the reverse of it, in which a
/// payload still comes before those below it.
pub(super) struct TrieCursor<'a> {
    buf: &'a [u8],
    is_reversed: bool,
    path: Vec<u8>,
    /// The shortest length `path` was cut to since `mark_path`.
    unchanged_path_len: usize,
    branches: Vec<Branch>,
    /// Where the node with the children of the last payload ends.
    children_end: Option<usize>,
    /// How many nodes can be read. A trie has fewer nodes than bytes.
    remaining_nodes: usize,
}

impl<'a> TrieCursor<'a> {
    pub(super) fn new(buf: &'a [u8], is_reversed: bool) -> Self {
        Self {
            buf,
            is_reversed,
            path: Vec::with_capacity(128),
            unchanged_path_len: 0,
            branches: Vec::with_capacity(16),
            children_end: Some(buf.len()),
            remaining_nodes: buf.len(),
        }
    }

    /// The path of the last payload.
    #[inline]
    pub(super) fn path(&self) -> &[u8] {
        &self.path
    }

    /// Makes the current path the one `unchanged_path_len` compares with.
    #[inline]
    pub(super) fn mark_path(&mut self) {
        self.unchanged_path_len = self.path.len();
    }

    /// Returns the length of the start of the path that has not changed since `mark_path`.
    #[inline]
    pub(super) fn unchanged_path_len(&self) -> usize {
        self.unchanged_path_len
    }

    /// Goes to the next payload.
    pub(super) fn next_payload(&mut self) -> Result<Option<Payload>, String> {
        if let Some(end) = self.children_end.take() {
            let is_below_content = end < self.buf.len();
            return self.read_node(end, is_below_content).map(Some);
        }
        while let Some(branch) = self.branches.last_mut() {
            if let Some((transition, end)) = branch.next_child(self.buf, self.is_reversed)? {
                self.path.truncate(branch.path_len);
                self.unchanged_path_len = self.unchanged_path_len.min(branch.path_len);
                self.path.push(transition);
                return self.read_node(end, false).map(Some);
            }
            self.branches.pop();
        }
        Ok(None)
    }

    /// Reads the node that ends at `end`, and those on the way from it to the next payload.
    fn read_node(&mut self, mut end: usize, mut is_below_content: bool) -> Result<Payload, String> {
        loop {
            self.remaining_nodes = self
                .remaining_nodes
                .checked_sub(1)
                .ok_or_else(|| "Trie with more nodes than bytes".to_string())?;
            let mut pos = go_back(end, 1)?;
            let code = self.buf[pos];
            match code {
                0x00..=0x6F => {
                    if is_below_content {
                        return Err("Trie leaf below the content of another node".to_string());
                    }
                    return self.read_leaf(code, pos);
                }
                0x70..=0x7F => {
                    let mut len = usize::from(code & 0x0F) + 1;
                    if len == 0x10 {
                        len = usize::from(self.read_byte(&mut pos)?) + 1;
                    }
                    end = go_back(pos, len)?;
                    self.path.extend_from_slice(&self.buf[end..pos]);
                    is_below_content = false;
                }
                0x80..=0xC3 | 0xE0..=0xEF => {
                    let mut branch = self.read_branch(code, pos)?;
                    let (transition, child_end) = branch
                        .next_child(self.buf, self.is_reversed)?
                        .ok_or_else(|| "Trie branch without children".to_string())?;
                    self.branches.push(branch);
                    self.path.push(transition);
                    end = child_end;
                    is_below_content = false;
                }
                0xC4..=0xDF => return Err(format!("Unknown trie node 0x{code:02x}")),
                0xF0..=0xF7 => {
                    if is_below_content {
                        return Err("Trie content below the content of another node".to_string());
                    }
                    if code & !CONTENT_HAS_CHILD != 0xF0 | CONTENT_HAS_PAYLOAD {
                        return Err(format!("Unexpected trie content 0x{code:02x}"));
                    }
                    let len = read_reversed_vint(self.buf, &mut pos)?;
                    let start = go_back(pos, len)?;
                    let payload = self.payload(start, pos, false)?;
                    if code & CONTENT_HAS_CHILD != 0 {
                        if payload.header >= FIRST_PACKED_HEADER {
                            return Err("Trie nodes below packed cells".to_string());
                        }
                        self.children_end = Some(start);
                    }
                    return Ok(payload);
                }
                0xF8..=0xFF => {
                    let start = go_back(pos, usize::from(code & 7) + 1)?;
                    end = go_back(start, read_pointer(&self.buf[start..pos])?)?;
                }
            }
        }
    }

    /// Reads the byte before `pos`, and moves `pos` to it.
    fn read_byte(&self, pos: &mut usize) -> Result<u8, String> {
        *pos = go_back(*pos, 1)?;
        Ok(self.buf[*pos])
    }

    fn payload(&self, start: usize, end: usize, omits_header: bool) -> Result<Payload, String> {
        if omits_header {
            return Ok(Payload {
                header: OMITTED_HEADER,
                start,
                end,
            });
        }
        let header = self.buf[start..end]
            .first()
            .ok_or_else(|| "Empty trie payload".to_string())?;
        Ok(Payload {
            header: *header,
            start: start + 1,
            end,
        })
    }

    /// Reads the leaf whose code is at `pos`, and appends the path it has.
    fn read_leaf(&mut self, code: u8, mut pos: usize) -> Result<Payload, String> {
        if code < 0x20 {
            let start = go_back(pos, usize::from(code & 0x0F))?;
            return self.payload(start, pos, code >= 0x10);
        }
        // The codes with the same properties, the end of the path that is left out, whether the
        // header of the payload is left out too, and whether the length of the payload is given.
        const ZERO_END: &[u8] = &[0x00, TERMINATOR];
        let (codes, path_end, omits_header, has_len) = match code {
            ..=0x23 => (0x20..=0x23, &[][..], false, true),
            0x24..=0x29 => (0x24..=0x29, &[TERMINATOR][..], false, true),
            0x2A..=0x31 => (0x2A..=0x31, ZERO_END, false, true),
            0x32..=0x35 => (0x32..=0x35, &[][..], true, true),
            0x36..=0x43 => (0x36..=0x43, &[TERMINATOR][..], true, true),
            0x44..=0x53 => (0x44..=0x53, ZERO_END, true, true),
            0x54..=0x5F => (0x54..=0x5F, &[TERMINATOR][..], true, false),
            0x60.. => (0x60..=0x6F, ZERO_END, true, false),
        };
        let path_len = if code == *codes.end() {
            usize::from(self.read_byte(&mut pos)?)
        } else {
            usize::from(code - codes.start())
        };
        let path_start = go_back(pos, path_len)?;
        self.path.extend_from_slice(&self.buf[path_start..pos]);
        self.path.extend_from_slice(path_end);

        let mut end = path_start;
        let len = if has_len {
            read_reversed_vint(self.buf, &mut end)?
        } else {
            0
        };
        self.payload(go_back(end, len)?, end, omits_header)
    }

    /// Reads the branch whose code is at `pos`.
    fn read_branch(&self, code: u8, mut pos: usize) -> Result<Branch, String> {
        let (kind, pointer_len, child_count, start) = match code {
            0x80..=0xC3 => {
                let is_wide = code >= 0xC0;
                let (is_last_child_near, distance_len) = if is_wide {
                    (code & 0x02 != 0, usize::from(code & 1) + 3)
                } else {
                    (code & 0x20 != 0, usize::from(code >> 4 & 1) + 1)
                };
                let mut count = usize::from(code & 0x0F) + 2;
                if is_wide || code & 0x0F == 0x0F {
                    count = usize::from(self.read_byte(&mut pos)?) + 2;
                }
                if count > 256 {
                    return Err(format!("Sparse trie node with {count} children"));
                }
                (
                    BranchKind::Sparse { is_last_child_near },
                    distance_len,
                    count,
                    go_back(pos, count + (count - 1) * distance_len)?,
                )
            }
            0xE0..=0xE7 => {
                let pointer_len = usize::from(code & 7) + 1;
                let bitmap = go_back(pos, 32)?;
                let count: u32 = self.buf[bitmap..pos].iter().map(|b| b.count_ones()).sum();
                let count = count as usize;
                (
                    BranchKind::Bitmap,
                    pointer_len,
                    count,
                    go_back(bitmap, count.saturating_sub(1) * pointer_len)?,
                )
            }
            _ => {
                let pointer_len = usize::from(code & 7) + 1;
                (
                    BranchKind::Dense,
                    pointer_len,
                    256,
                    go_back(pos, 256 * pointer_len)?,
                )
            }
        };
        Ok(Branch {
            kind,
            path_len: self.path.len(),
            start,
            end: pos,
            pointer_len,
            child_count,
            visited: 0,
            tried: 0,
            child_end: start,
        })
    }
}

impl Branch {
    /// Returns the transition to the next child and where that ends.
    fn next_child(&mut self, buf: &[u8], is_reversed: bool) -> Result<Option<(u8, usize)>, String> {
        let in_order = |i: usize, count: usize| if is_reversed { count - 1 - i } else { i };
        match self.kind {
            BranchKind::Sparse { is_last_child_near } => {
                if self.visited == self.child_count {
                    return Ok(None);
                }
                let index = in_order(self.visited, self.child_count);
                let goes_back = is_last_child_near == is_reversed;
                if self.visited > 0 {
                    let distance =
                        self.distance(buf, if is_reversed { index + 1 } else { index })?;
                    self.child_end = if goes_back {
                        go_back(self.child_end, distance)?
                    } else {
                        self.child_end + distance
                    };
                } else if !goes_back {
                    // The nearest child comes last.
                    for later in 1..self.child_count {
                        self.child_end = go_back(self.child_end, self.distance(buf, later)?)?;
                    }
                }
                self.visited += 1;
                Ok(Some((buf[self.end - 1 - index], self.child_end)))
            }
            BranchKind::Bitmap | BranchKind::Dense => {
                while self.tried < 256 {
                    let transition = in_order(self.tried, 256);
                    self.tried += 1;
                    if let Some(pointer) = self.pointer(buf, transition, in_order)? {
                        self.visited += 1;
                        return Ok(Some((transition as u8, go_back(self.start, pointer)?)));
                    }
                }
                Ok(None)
            }
        }
    }

    /// Returns the distance between the ends of the children `index - 1` and `index` of a sparse
    /// node.
    fn distance(&self, buf: &[u8], index: usize) -> Result<usize, String> {
        let end = self.end - self.child_count - (index - 1) * self.pointer_len;
        match read_pointer(&buf[end - self.pointer_len..end])? {
            0 => Err("Trie nodes that end at the same position".to_string()),
            distance => Ok(distance),
        }
    }

    /// Returns the pointer of a transition of a bitmap or dense node, or `None` if it has no child.
    fn pointer(
        &self,
        buf: &[u8],
        transition: usize,
        in_order: impl Fn(usize, usize) -> usize,
    ) -> Result<Option<usize>, String> {
        let end = if self.kind == BranchKind::Dense {
            self.end - transition * self.pointer_len
        } else {
            if buf[self.end - 1 - transition / 8] >> (transition % 8) & 1 == 0 {
                return Ok(None);
            }
            match in_order(self.visited, self.child_count) {
                // The first child has no pointer.
                0 => return Ok(Some(0)),
                index => self.end - 32 - (index - 1) * self.pointer_len,
            }
        };
        let pointer = &buf[end - self.pointer_len..end];
        if self.kind == BranchKind::Dense && pointer.iter().all(|&b| b == 0xFF) {
            return Ok(None);
        }
        read_pointer(pointer).map(Some)
    }
}

/// Returns the position `len` bytes before `pos`.
fn go_back(pos: usize, len: usize) -> Result<usize, String> {
    pos.checked_sub(len)
        .ok_or_else(|| "Trie node outside of the trie".to_string())
}

/// Reads an unsigned number with the lowest byte first.
fn read_pointer(bytes: &[u8]) -> Result<usize, String> {
    let value = bytes
        .iter()
        .rev()
        .fold(0u64, |value, &b| value << 8 | u64::from(b));
    usize::try_from(value).map_err(|_| format!("Trie pointer out of range: {value}"))
}

/// Reads the unsigned vint that has its first byte before `pos` and the others before that, and
/// moves `pos` to the start of it.
fn read_reversed_vint(buf: &[u8], pos: &mut usize) -> Result<usize, String> {
    let first_pos = go_back(*pos, 1)?;
    let first = buf[first_pos];
    let extra = first.leading_ones();
    let start = go_back(first_pos, extra as usize)?;
    let mut value = usize::from(first & 0xFFu8.checked_shr(extra).unwrap_or(0));
    for &byte in buf[start..first_pos].iter().rev() {
        value = value
            .checked_mul(0x100)
            .ok_or_else(|| "Trie payload length out of range".to_string())?
            | usize::from(byte);
    }
    *pos = start;
    Ok(value)
}

/// Writes tries for tests.
#[cfg(test)]
pub(super) mod writer {
    use super::*;
    use crate::frame::types::unsigned_vint_encode;

    /// Writes a trie with the given paths and payloads, which are sorted by path. In a reversed one
    /// the children of a node are written in descending order.
    pub(in super::super) fn write_trie(
        entries: &[(Vec<u8>, Vec<u8>)],
        is_reversed: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        write_node(entries, 0, is_reversed, &mut out);
        out
    }

    /// Writes the node at the first `depth` bytes of the paths, which all entries share.
    fn write_node(
        entries: &[(Vec<u8>, Vec<u8>)],
        depth: usize,
        is_reversed: bool,
        out: &mut Vec<u8>,
    ) {
        let (first_path, payload) = &entries[0];
        if entries.len() == 1 {
            write_leaf(&first_path[depth..], payload, out);
            return;
        }
        if first_path.len() == depth {
            if let [(path, payload)] = &entries[1..] {
                // A leaf can't be directly below content.
                write_leaf(&path[depth + 1..], payload, out);
                out.extend([path[depth], 0x70]);
            } else {
                write_node(&entries[1..], depth, is_reversed, out);
            }
            write_with_length(payload, out);
            out.push(0xF5);
            return;
        }

        let last_path = &entries[entries.len() - 1].0;
        let shared = first_path[depth..]
            .iter()
            .zip(&last_path[depth..])
            .take_while(|(a, b)| a == b)
            .count();
        if shared > 0 {
            write_node(entries, depth + shared, is_reversed, out);
            for chain in first_path[depth..depth + shared].rchunks(256) {
                out.extend_from_slice(chain);
                match chain.len() {
                    len @ ..0x10 => out.push(0x70 + len as u8 - 1),
                    len => out.extend([(len - 1) as u8, 0x7F]),
                }
            }
            return;
        }

        let children: Vec<_> = entries.chunk_by(|a, b| a.0[depth] == b.0[depth]).collect();
        let count = children.len();
        let mut ends = vec![0; count];
        let is_bitmap = count > 32;
        // The first child of a bitmap node is next to it.
        let is_descending = is_reversed || is_bitmap;
        for i in 0..count {
            let i = if is_descending { count - 1 - i } else { i };
            write_node(children[i], depth + 1, is_reversed, out);
            ends[i] = out.len();
        }
        let distances: Vec<usize> = (1..count)
            .map(|i| ends[if is_bitmap { 0 } else { i - 1 }].abs_diff(ends[i]))
            .collect();
        let max = *distances.iter().max().unwrap();
        let min_len = if max < 0x100 {
            1
        } else if max < 0x1_0000 {
            2
        } else {
            3
        };
        for distance in distances.iter().rev() {
            out.extend_from_slice(&distance.to_le_bytes()[..min_len]);
        }
        if is_bitmap {
            let mut bitmap = [0; 32];
            for child in &children {
                let transition = child[0].0[depth];
                bitmap[31 - usize::from(transition / 8)] |= 1 << (transition % 8);
            }
            out.extend(bitmap);
            out.push(0xE0 | (min_len - 1) as u8);
            return;
        }
        out.extend(children.iter().rev().map(|child| child[0].0[depth]));
        if min_len == 3 {
            out.extend([(count - 2) as u8, 0xC0 | u8::from(!is_descending) << 1]);
            return;
        }
        let code = 0x80 | u8::from(!is_descending) << 5 | (min_len as u8 - 1) << 4;
        match count - 2 {
            extra @ ..0x0F => out.push(code | extra as u8),
            extra => out.extend([extra as u8, code | 0x0F]),
        }
    }

    fn write_leaf(path: &[u8], payload: &[u8], out: &mut Vec<u8>) {
        let omits_header = payload[0] == OMITTED_HEADER;
        let rest = if omits_header { &payload[1..] } else { payload };
        if path.is_empty() && rest.len() < 0x10 {
            out.extend_from_slice(rest);
            out.push(rest.len() as u8 | if omits_header { 0x10 } else { 0 });
            return;
        }
        let end_len = match path {
            [.., 0x00, TERMINATOR] => 2,
            [.., TERMINATOR] => 1,
            _ => 0,
        };
        let has_len = !(omits_header && rest.is_empty() && end_len > 0);
        let (first, last) = match (omits_header, has_len, end_len) {
            (false, _, 0) => (0x20, 0x23),
            (false, _, 1) => (0x24, 0x29),
            (false, ..) => (0x2A, 0x31),
            (true, _, 0) => (0x32, 0x35),
            (true, true, 1) => (0x36, 0x43),
            (true, true, _) => (0x44, 0x53),
            (true, false, 1) => (0x54, 0x5F),
            (true, false, _) => (0x60, 0x6F),
        };
        if has_len {
            write_with_length(rest, out);
        }
        let path = &path[..path.len() - end_len];
        out.extend_from_slice(path);
        if path.len() < last - first {
            out.push((first + path.len()) as u8);
        } else {
            out.extend([path.len() as u8, last as u8]);
        }
    }

    fn write_with_length(payload: &[u8], out: &mut Vec<u8>) {
        let mut len = Vec::new();
        unsigned_vint_encode(payload.len() as u64, &mut len);
        out.extend_from_slice(payload);
        out.extend(len.iter().rev());
    }
}

#[cfg(test)]
mod tests {
    use super::writer::write_trie;
    use super::*;

    type Entry = (Vec<u8>, Vec<u8>);

    /// Returns the paths and payloads of a trie.
    fn read(trie: &[u8], is_reversed: bool) -> Result<Vec<Entry>, String> {
        let mut cursor = TrieCursor::new(trie, is_reversed);
        let mut entries = Vec::new();
        while let Some(payload) = cursor.next_payload()? {
            let mut bytes = vec![payload.header];
            bytes.extend_from_slice(&trie[payload.start..payload.end]);
            entries.push((cursor.path().to_vec(), bytes));
        }
        Ok(entries)
    }

    /// Checks the entries of a trie, given by their paths, in both directions.
    #[track_caller]
    fn assert_entries(trie: &[u8], expected: &[Entry]) {
        assert_eq!(read(trie, false).unwrap(), expected);
        let mut reversed: Vec<Entry> = Vec::new();
        for entry in expected {
            // A payload comes before those below it in both directions.
            let parents = reversed
                .iter()
                .take_while(|(path, _)| entry.0.starts_with(path))
                .count();
            reversed.insert(parents, entry.clone());
        }
        assert_eq!(read(trie, true).unwrap(), reversed);
    }

    fn sequence(first: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| first + (i % 0x17) as u8).collect()
    }

    fn entry(path: &[u8], payload: &[u8]) -> Entry {
        (path.to_vec(), payload.to_vec())
    }

    #[test]
    fn reads_leaves_without_path() {
        for len in 0..0x10u8 {
            let payload = sequence(0x41, len.into());
            if len > 0 {
                assert_entries(&[&payload[..], &[len]].concat(), &[entry(&[], &payload)]);
            }
            assert_entries(
                &[&payload[..], &[0x10 | len]].concat(),
                &[entry(&[], &[&[0x48], &payload[..]].concat())],
            );
        }
    }

    #[test]
    fn reads_leaves_with_path() {
        // The codes, the end of the path and the start of the payload that are left out, and whether
        // the payload has a length.
        let ranges: [(_, &[u8], &[u8], _); 8] = [
            (0x20..=0x23u8, &[], &[], true),
            (0x24..=0x29, &[0x38], &[], true),
            (0x2A..=0x31, &[0, 0x38], &[], true),
            (0x32..=0x35, &[], &[0x48], true),
            (0x36..=0x43, &[0x38], &[0x48], true),
            (0x44..=0x53, &[0, 0x38], &[0x48], true),
            (0x54..=0x5F, &[0x38], &[0x48], false),
            (0x60..=0x6F, &[0, 0x38], &[0x48], false),
        ];
        for (codes, path_end, payload_start, has_len) in ranges {
            for code in codes.clone() {
                let in_code = code - codes.start();
                let lengths = if code < *codes.end() {
                    vec![in_code]
                } else {
                    vec![0, in_code, 255]
                };
                for path_len in lengths {
                    let path = sequence(0x61, path_len.into());
                    let mut end = path.clone();
                    if code == *codes.end() {
                        end.push(path_len);
                    }
                    end.push(code);
                    let path = [&path[..], path_end].concat();
                    if !has_len {
                        assert_entries(&end, &[(path, payload_start.to_vec())]);
                        continue;
                    }
                    for (len, vint) in [(1, &[1][..]), (5, &[5]), (300, &[0x2C, 0x81])] {
                        let payload = sequence(0x41, len);
                        assert_entries(
                            &[&payload, vint, &end].concat(),
                            &[(path.clone(), [payload_start, &payload].concat())],
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn reads_chains() {
        for len in [1, 2, 15, 16, 17, 256] {
            let transitions = sequence(0x10, len);
            let end = if len < 16 {
                vec![0x6F + len as u8]
            } else {
                vec![(len - 1) as u8, 0x7F]
            };
            assert_entries(
                &[&[8, 1], &transitions[..], &end].concat(),
                &[entry(&transitions, &[8])],
            );
        }
    }

    #[test]
    fn reads_sparse_nodes() {
        for code in 0x80..0xC4u8 {
            let is_wide = code >= 0xC0;
            let (is_last_near, distance_len) = if is_wide {
                (code & 2 != 0, usize::from(code & 1) + 3)
            } else {
                (code & 0x20 != 0, usize::from(code >> 4 & 1) + 1)
            };
            let has_count = is_wide || code & 0x0F == 0x0F;
            let counts = if has_count {
                vec![2, 17, 256]
            } else {
                vec![usize::from(code & 0x0F) + 2]
            };
            for count in counts {
                let mut trie = Vec::new();
                let mut ends = vec![0; count];
                let mut expected = Vec::new();
                for i in 0..count {
                    let child = if is_last_near { i } else { count - 1 - i };
                    let payload = sequence(0x41, child % 7 + 1);
                    trie.extend_from_slice(&payload);
                    trie.push(payload.len() as u8);
                    ends[child] = trie.len();
                    expected.push((vec![child as u8], payload));
                }
                expected.sort();
                for i in (1..count).rev() {
                    let distance = ends[i].abs_diff(ends[i - 1]);
                    trie.extend_from_slice(&distance.to_le_bytes()[..distance_len]);
                }
                trie.extend((0..count).rev().map(|i| i as u8));
                if has_count {
                    trie.push((count - 2) as u8);
                }
                trie.push(code);
                assert_entries(&trie, &expected);
            }
        }
    }

    #[test]
    fn reads_bitmap_and_dense_nodes_and_relays() {
        // The leaves of the transitions 00, 80 and FF, and a relay to the first of them.
        let leaves = [0x21, 1, 0x23, 1, 0x22, 1, 4, 0xF8];
        let expected = [
            entry(&[0x00], &[0x21]),
            entry(&[0x80], &[0x22]),
            entry(&[0xFF], &[0x23]),
        ];
        // The first child is next to the bitmap.
        let mut trie = leaves.to_vec();
        trie.extend([4, 0, 2, 0]);
        let mut bitmap = [0; 32];
        (bitmap[31], bitmap[15], bitmap[0]) = (0x01, 0x01, 0x80);
        trie.extend(bitmap);
        trie.push(0xE1);
        assert_entries(&trie, &expected);

        let mut trie = leaves.to_vec();
        let mut pointers = [0xFF; 256];
        (pointers[255], pointers[127], pointers[0]) = (6, 2, 4);
        trie.extend(pointers);
        trie.push(0xE8);
        assert_entries(&trie, &expected);
    }

    #[test]
    fn reads_content_above_children() {
        let trie = [
            0x01, 0x11, 0x02, 0x03, 0x12, 3, 1, 0, 0xA0, 8, 1, 0xF5, 8, 1, 2, 0x41, 0x40, 0xA0, 6,
            1, 0xF5,
        ];
        assert_entries(
            &trie,
            &[
                entry(&[], &[6]),
                entry(&[0x40], &[8]),
                entry(&[0x40, 0], &[0x48, 1]),
                entry(&[0x40, 1], &[0x48, 2, 3]),
                entry(&[0x41], &[8]),
            ],
        );
    }

    #[test]
    fn reads_large_tries() {
        // A payload at every third path, which are of all lengths and have shared starts, and large
        // ones, so that distances and pointers have several bytes.
        let mut entries = vec![entry(&[], &[6])];
        for first in 0..=255u8 {
            for second in 0..u8::max(first / 4, 1) {
                let path = [&[first, second][..], &sequence(second, usize::from(first))].concat();
                let payload = sequence(0x48, if second == 5 { 3000 } else { 3 });
                entries.push((path, payload));
            }
        }
        for is_reversed in [false, true] {
            assert_entries(&write_trie(&entries, is_reversed), &entries);
        }
    }

    #[test]
    fn rejects_malformed_nodes() {
        for code in 0xC4..0xE0 {
            let mut trie = vec![1; 300];
            trie.push(code);
            let err = read(&trie, false).unwrap_err();
            assert_eq!(err, format!("Unknown trie node 0x{code:02x}"));
        }
        for code in [0xF0, 0xF1, 0xF2, 0xF3, 0xF6, 0xF7] {
            let err = read(&[8, 1, 8, 1, 8, 1, code], false).unwrap_err();
            assert_eq!(err, format!("Unexpected trie content 0x{code:02x}"));
        }
        let malformed: [(&str, &[u8]); 19] = [
            ("no nodes", &[]),
            ("empty payload", &[0x00]),
            ("empty payload of a leaf with a path", &[0, 0x20]),
            ("empty content", &[0, 0xF4]),
            ("truncated payload", &[8, 2]),
            ("no length of the payload", &[1, 0x45]),
            ("truncated length of the payload", &[0x81, 0x20]),
            ("truncated path", &[5, 0x23]),
            ("no length of the path", &[0x23]),
            ("no child of a chain", &[1, 0x70]),
            ("no length of a chain", &[0x7F]),
            ("truncated sparse node", &[1, 2, 0xA0]),
            ("no child of a sparse node", &[1, 2, 1, 0xA0]),
            ("child before the trie", &[8, 1, 3, 2, 1, 0xA0]),
            ("children with the same end", &[8, 1, 0, 2, 1, 0xA0]),
            ("truncated bitmap node", &[8, 1, 1, 0xE0]),
            ("leaf below content", &[8, 1, 6, 1, 0xF5]),
            ("content below content", &[8, 1, 0xF4, 6, 1, 0xF5]),
            (
                "leaf below packed cells",
                &[8, 1, 1, 0x70, 0xC9, 2, 2, 0xF5],
            ),
        ];
        for (case, trie) in malformed {
            for is_reversed in [false, true] {
                assert!(read(trie, is_reversed).is_err(), "{case}");
            }
        }
        // A sparse node with a child more than there are transitions.
        let mut trie = vec![1; 1000];
        trie.extend([255, 0x8F]);
        let err = read(&trie, false).unwrap_err();
        assert_eq!(err, "Sparse trie node with 257 children");
        // A bitmap and a dense node without children.
        let mut trie = vec![0; 34];
        trie.push(0xE0);
        assert!(read(&trie, false).is_err());
        let mut trie = vec![0xFF; 256];
        trie.push(0xE8);
        assert!(read(&trie, false).is_err());
    }

    #[test]
    fn stops_at_shared_nodes() {
        // Each level has two relays to the one before it, which makes 2^20 paths.
        let mut trie = vec![8, 1];
        for _ in 0..20 {
            trie.extend([0, 0xF8, 2, 0xF8, 2, 2, 1, 0xA0]);
        }
        let err = read(&trie, false).unwrap_err();
        assert_eq!(err, "Trie with more nodes than bytes");
    }

    #[test]
    fn ends_on_any_bytes() {
        let mut state = 57u64;
        let mut random = move || {
            // xorshift64
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let len = random() % 80;
            let trie: Vec<u8> = (0..len).map(|_| random() as u8).collect();
            for is_reversed in [false, true] {
                // Most of them are malformed.
                let _ = read(&trie, is_reversed);
            }
        }
    }
}
