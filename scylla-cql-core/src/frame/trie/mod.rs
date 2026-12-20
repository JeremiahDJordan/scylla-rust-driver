//! CEP-57 Stage B3 trie native protocol codec, OSS50 byte-comparable codec, on-disk trie cursor
//! and writer, zero-copy `TRIE_ROWS` decoder, and `TRIE_MUTATION` encoder.

pub mod byte_comparable;
pub mod on_disk_trie;
pub mod vint;

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use uuid::Uuid;

use crate::frame::response::result::{ColumnSpec, ColumnType};

use self::byte_comparable::{
    ClusteringComponent, EXCLUDED, Peekable, decode_cell_path, decode_clustering,
    decode_decorated_key_raw_pk, decode_unsigned_varint, encode_cell_path, encode_clustering,
    encode_unsigned_varint, pack_partition_key, unpack_partition_key,
};
use self::on_disk_trie::{OnDiskTrieCursor, TrieWriteEntry, write_deletion_aware_trie};
use self::vint::{
    DELETION_TIME_EPOCH, EncodingStats, TIMESTAMP_EPOCH, TTL_EPOCH, read_unsigned_vint,
    write_unsigned_vint, write_unsigned_vint_u32,
};

pub const TRIE_FORMAT_OPTION: &str = "TRIE_FORMAT";
pub const TRIE_FORMAT_VERSION_1: &str = "1";

pub const LAYOUT_VERSION_1: u8 = 1;
pub const TEMPLATE_VERSION_1: u8 = 1;

pub const SOURCE_PK_COMP: u8 = 0;
pub const SOURCE_CK_COMP: u8 = 1;
pub const SOURCE_STATIC_SIMPLE: u8 = 2;
pub const SOURCE_STATIC_COMPLEX: u8 = 3;
pub const SOURCE_REGULAR_SIMPLE: u8 = 4;
pub const SOURCE_REGULAR_COMPLEX: u8 = 5;

pub const COMPLEX_NONE: u8 = 0xFF;
pub const COMPLEX_MAP: u8 = 0;
pub const COMPLEX_SET: u8 = 1;
pub const COMPLEX_LIST: u8 = 2;
pub const COMPLEX_UDT: u8 = 3;

pub const SEGMENT_FLAG_SINGLE_PARTITION: u8 = 1 << 0;
pub const SEGMENT_FLAG_REVERSED: u8 = 1 << 1;
pub const SEGMENT_FLAG_HAS_STATIC_ROW: u8 = 1 << 2;
pub const SEGMENT_FLAG_HAS_ROW_ORDER: u8 = 1 << 3;
pub const SEGMENT_FLAGS_KNOWN: u8 = SEGMENT_FLAG_SINGLE_PARTITION
    | SEGMENT_FLAG_REVERSED
    | SEGMENT_FLAG_HAS_STATIC_ROW
    | SEGMENT_FLAG_HAS_ROW_ORDER;

pub const TEMPLATE_KIND_INSERT: u8 = 0;
pub const TEMPLATE_KIND_UPDATE: u8 = 1;
pub const TEMPLATE_KIND_DELETE: u8 = 2;

pub const PREPARED_FLAG_HAS_TRIE_WRITE_TEMPLATE: i32 = 0x10;

pub const TRIE_MUTATION_FLAG_HAS_CLIENT_TIMESTAMP: i32 = 1 << 0;
pub const TRIE_MUTATION_FLAG_HAS_NOW_IN_SEC: i32 = 1 << 1;
pub const TRIE_MUTATION_FLAG_HAS_SERIAL_CONSISTENCY: i32 = 1 << 2;
pub const TRIE_MUTATION_FLAG_LOGGED_BATCH: i32 = 1 << 3;

const TYPE_LIVENESS: u8 = 4;
const TYPE_COMPLEX_MARKER: u8 = 5;
const TYPE_PARTITION_MARKER: u8 = 6;
const TYPE_TRIE_TOMBSTONE_MARKER: u8 = 7;
const TYPE_EMPTY_LIVENESS: u8 = 8;
const TYPE_CELL: u8 = 9;
const TYPE_PARTITION_DATA: u8 = 10;

const CELL_IS_DELETED: u8 = 0x01;
const CELL_IS_EXPIRING: u8 = 0x02;

const IS_EMPTY_FLAG: u8 = 0x01;
const KIND_PARTITION: u8 = 0;
const KIND_ROW: u8 = 2;
const KIND_COLUMN: u8 = 3;

type ComplexCellsMap = HashMap<usize, Vec<(Vec<u8>, (usize, usize))>>;
type DecodedComplexElems<'a> = Vec<(Vec<u8>, &'a [u8])>;
pub type EncodedPartitionUpdate = (Vec<u8>, Vec<u8>, bool, Option<i64>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionSlot {
    pub source_kind: u8,
    pub index: usize,
    pub complex_kind: u8,
    pub cell_path_type: Option<ColumnType<'static>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrieLayoutDescriptor {
    pub layout_version: u8,
    pub partitioner_id: u8,
    pub partition_key_types: Vec<ColumnType<'static>>,
    pub clustering_components: Vec<ClusteringComponent>,
    pub projection_slots: Vec<ProjectionSlot>,
}

#[derive(Debug, Clone)]
pub struct TrieSegment {
    pub segment_flags: u8,
    pub segment_row_count: usize,
    pub single_partition_key: Option<Bytes>,
    pub encoding_stats: EncodingStats,
    pub static_trie_to_layout: HashMap<usize, usize>,
    pub regular_trie_to_layout: HashMap<usize, usize>,
    pub live_trie_root_pos: usize,
    pub live_trie_bytes: Bytes,
    /// Result order of the segment's rows (`SEGMENT_FLAG_HAS_ROW_ORDER`): `row_order[i]` is
    /// the index, in trie (primary key) order, of the i-th row returned.
    pub row_order: Option<Vec<u32>>,
}

impl TrieSegment {
    #[inline]
    pub fn is_single_partition(&self) -> bool {
        (self.segment_flags & SEGMENT_FLAG_SINGLE_PARTITION) != 0
    }

    #[inline]
    pub fn is_reversed(&self) -> bool {
        (self.segment_flags & SEGMENT_FLAG_REVERSED) != 0
    }

    #[inline]
    pub fn has_static_row(&self) -> bool {
        (self.segment_flags & SEGMENT_FLAG_HAS_STATIC_ROW) != 0
    }
}

/// Reference to one decoded cell value in a `TRIE_ROWS` response.
/// Simple cell values borrow directly from `TrieSegment::live_trie_bytes` with ZERO copy!
/// Reconstructed OSS50 PK/CK keys and complex collections borrow from the frozen `arena`.
#[derive(Debug, Clone, Copy)]
pub enum TrieCellRef {
    Null,
    LiveTrie { seg_idx: u32, start: u32, len: u32 },
    Arena { start: u32, len: u32 },
}

#[derive(Debug)]
pub struct DecodedTrieIndex {
    pub arena: Bytes,
    pub cells: Vec<TrieCellRef>,
    pub cols_per_row: usize,
    pub row_count: usize,
}

/// Owned backing storage for a `RESULT::TRIE_ROWS (6)` response.
#[derive(Debug)]
pub struct TrieRowsStorage {
    pub layout: TrieLayoutDescriptor,
    pub segments: Vec<TrieSegment>,
    pub total_row_count: usize,
    decoded: OnceLock<Result<DecodedTrieIndex, String>>,
}

impl TrieRowsStorage {
    pub fn new(layout: TrieLayoutDescriptor, segments: Vec<TrieSegment>) -> Self {
        Self::try_new(layout, segments).expect("TrieRowsStorage total row count overflow")
    }

    pub fn try_new(
        layout: TrieLayoutDescriptor,
        segments: Vec<TrieSegment>,
    ) -> Result<Self, String> {
        let mut total_row_count = 0usize;
        for s in &segments {
            total_row_count = total_row_count
                .checked_add(s.segment_row_count)
                .ok_or_else(|| "TRIE_ROWS total row count overflow".to_string())?;
        }
        Ok(Self {
            layout,
            segments,
            total_row_count,
            decoded: OnceLock::new(),
        })
    }

    pub fn raw_bytes_size(&self) -> usize {
        self.segments.iter().map(|s| s.live_trie_bytes.len()).sum()
    }

    /// Populates and freezes the decoded cell index once, then returns a `&'frame` reference
    /// safe for borrowing `&'frame [u8]` slices directly out of `segments[i].live_trie_bytes`
    /// and `decoded.arena` without any unsafe code.
    pub fn ensure_decoded(&self, specs: &[ColumnSpec<'_>]) -> Result<&DecodedTrieIndex, String> {
        self.decoded
            .get_or_init(|| decode_all_segments(&self.layout, &self.segments, specs))
            .as_ref()
            .map_err(Clone::clone)
    }

    #[inline]
    pub fn resolve_cell<'frame>(
        &'frame self,
        decoded: &'frame DecodedTrieIndex,
        cell: TrieCellRef,
    ) -> Option<&'frame [u8]> {
        match cell {
            TrieCellRef::Null => None,
            TrieCellRef::LiveTrie {
                seg_idx,
                start,
                len,
            } => {
                let s = start as usize;
                let l = len as usize;
                Some(&self.segments[seg_idx as usize].live_trie_bytes[s..s + l])
            }
            TrieCellRef::Arena { start, len } => {
                let s = start as usize;
                let l = len as usize;
                Some(&decoded.arena[s..s + l])
            }
        }
    }

    /// Resolves a cell into `(backing_bytes, subslice)` so `FrameSlice::to_bytes()` is zero-copy.
    #[inline]
    pub fn resolve_cell_with_backing<'frame>(
        &'frame self,
        decoded: &'frame DecodedTrieIndex,
        cell: TrieCellRef,
    ) -> Option<(&'frame Bytes, &'frame [u8])> {
        match cell {
            TrieCellRef::Null => None,
            TrieCellRef::LiveTrie {
                seg_idx,
                start,
                len,
            } => {
                let s = start as usize;
                let l = len as usize;
                let bytes = &self.segments[seg_idx as usize].live_trie_bytes;
                Some((bytes, &bytes[s..s + l]))
            }
            TrieCellRef::Arena { start, len } => {
                let s = start as usize;
                let l = len as usize;
                Some((&decoded.arena, &decoded.arena[s..s + l]))
            }
        }
    }
}

fn push_arena(arena: &mut Vec<u8>, bytes: &[u8]) -> Result<TrieCellRef, String> {
    let start =
        u32::try_from(arena.len()).map_err(|_| "TRIE_ROWS arena offset overflow".to_string())?;
    let len = u32::try_from(bytes.len())
        .map_err(|_| "TRIE_ROWS arena cell length overflow".to_string())?;
    arena.extend_from_slice(bytes);
    Ok(TrieCellRef::Arena { start, len })
}

fn decode_all_segments(
    layout: &TrieLayoutDescriptor,
    segments: &[TrieSegment],
    specs: &[ColumnSpec<'_>],
) -> Result<DecodedTrieIndex, String> {
    let cols_per_row = layout.projection_slots.len();
    if specs.len() != cols_per_row {
        return Err(format!(
            "TRIE_ROWS projection slot count ({cols_per_row}) does not match ResultMetadata column count ({})",
            specs.len()
        ));
    }
    let mut total_expected = 0usize;
    let mut total_trie_bytes = 0usize;
    for s in segments {
        total_expected = total_expected
            .checked_add(s.segment_row_count)
            .ok_or_else(|| "TRIE_ROWS total row count overflow".to_string())?;
        total_trie_bytes = total_trie_bytes.saturating_add(s.live_trie_bytes.len());
    }
    let cap_rows = total_expected.min(total_trie_bytes.saturating_add(16));
    let mut arena = Vec::with_capacity(cap_rows.saturating_mul(16).min(1 << 20));
    let mut cells = Vec::with_capacity(cap_rows.saturating_mul(cols_per_row).min(1 << 20));
    let mut row_count = 0usize;

    for (seg_idx, seg) in segments.iter().enumerate() {
        if !seg.is_single_partition() && seg.is_reversed() {
            return Err(
                "REVERSED flag is not supported on multi-partition TRIE_ROWS segments".to_string(),
            );
        }
        if seg.live_trie_root_pos > seg.live_trie_bytes.len() {
            return Err(format!(
                "Out-of-bounds liveTrieRootPos {} for length {}",
                seg.live_trie_root_pos,
                seg.live_trie_bytes.len()
            ));
        }
        if seg.segment_row_count == 0 {
            return Err("TRIE_ROWS segment must contain at least one row".to_string());
        }
        if seg.live_trie_bytes.is_empty() || seg.live_trie_root_pos == 0 {
            return Err(format!(
                "TRIE_ROWS segment declares {} rows but has empty liveTrieBytes",
                seg.segment_row_count
            ));
        }
        let seg_idx_u32 =
            u32::try_from(seg_idx).map_err(|_| "TRIE_ROWS segment index overflow".to_string())?;
        let before_rows = row_count;
        decode_single_segment(
            layout,
            seg_idx_u32,
            seg,
            specs,
            &mut arena,
            &mut cells,
            &mut row_count,
        )?;
        let decoded_in_seg = row_count - before_rows;
        if decoded_in_seg != seg.segment_row_count {
            return Err(format!(
                "TRIE_ROWS segment row count mismatch: expected {}, decoded {decoded_in_seg}",
                seg.segment_row_count
            ));
        }
        if let Some(order) = &seg.row_order {
            apply_row_order(&mut cells, before_rows * cols_per_row, cols_per_row, order)?;
        }
    }

    Ok(DecodedTrieIndex {
        arena: Bytes::from(arena),
        cells,
        cols_per_row,
        row_count,
    })
}

/// Reorders the rows stored in `cells[start..]` (decoded in trie order) into `order`.
fn apply_row_order(
    cells: &mut Vec<TrieCellRef>,
    start: usize,
    cols_per_row: usize,
    order: &[u32],
) -> Result<(), String> {
    let trie_ordered = cells.split_off(start);
    let row_count = trie_ordered.len() / cols_per_row.max(1);
    if order.len() != row_count {
        return Err(format!(
            "TRIE_ROWS row order has {} entries for {row_count} rows",
            order.len()
        ));
    }
    for &idx in order {
        let idx = idx as usize;
        if idx >= row_count {
            return Err(format!("TRIE_ROWS row order index {idx} out of range"));
        }
        cells.extend_from_slice(&trie_ordered[idx * cols_per_row..(idx + 1) * cols_per_row]);
    }
    Ok(())
}

fn decode_single_segment(
    layout: &TrieLayoutDescriptor,
    seg_idx: u32,
    seg: &TrieSegment,
    specs: &[ColumnSpec<'_>],
    arena: &mut Vec<u8>,
    cells_out: &mut Vec<TrieCellRef>,
    row_count_out: &mut usize,
) -> Result<(), String> {
    let buf: &[u8] = &seg.live_trie_bytes;
    let root_pos = seg.live_trie_root_pos;
    let is_reversed_single = seg.is_single_partition() && seg.is_reversed();

    let mut current_pk_refs: Vec<TrieCellRef> = Vec::new();
    let mut static_simple: HashMap<usize, TrieCellRef> = HashMap::new();
    let mut static_complex: ComplexCellsMap = HashMap::new();
    let mut static_complex_cached: HashMap<usize, TrieCellRef> = HashMap::new();
    let mut part_had_static = false;
    let mut part_emitted_regular = false;

    if seg.is_single_partition() {
        let raw_pk = seg.single_partition_key.as_deref().unwrap_or(&[]);
        let comps = unpack_partition_key(raw_pk, layout.partition_key_types.len())?;
        current_pk_refs = comps
            .into_iter()
            .map(|c| push_arena(arena, c))
            .collect::<Result<Vec<_>, _>>()?;

        if is_reversed_single
            && seg.has_static_row()
            && let Some(mut sc) = OnDiskTrieCursor::open_child(buf, root_pos, EXCLUDED, false)?
        {
            while sc.next_payload()? {
                let (p_start, p_len) = sc.payload_range().unwrap();
                if p_len > 0 && buf[p_start] == TYPE_CELL {
                    record_cell(
                        layout,
                        seg_idx,
                        seg,
                        sc.path(),
                        0,
                        buf,
                        p_start,
                        p_len,
                        true,
                        &mut static_simple,
                        &mut static_complex,
                    )?;
                    part_had_static = true;
                }
            }
        }
    }

    let mut cursor = OnDiskTrieCursor::new(buf, root_pos, is_reversed_single)?;
    let mut has_pending = cursor.next_payload()?;

    let mut row_simple: HashMap<usize, TrieCellRef> = HashMap::new();
    let mut row_complex: ComplexCellsMap = HashMap::new();

    while has_pending {
        let (p_start, p_len) = cursor.payload_range().unwrap();
        if p_len == 0 {
            has_pending = cursor.next_payload()?;
            continue;
        }
        let tag = buf[p_start];

        if tag == TYPE_PARTITION_MARKER || tag == TYPE_PARTITION_DATA {
            if !seg.is_single_partition()
                && !current_pk_refs.is_empty()
                && part_had_static
                && !part_emitted_regular
            {
                emit_row(
                    layout,
                    specs,
                    buf,
                    &current_pk_refs,
                    &[],
                    true,
                    &static_simple,
                    &static_complex,
                    &mut static_complex_cached,
                    &row_simple,
                    &row_complex,
                    arena,
                    cells_out,
                )?;
                *row_count_out += 1;
            }
            if !seg.is_single_partition() {
                let mut pk_bytes = Vec::new();
                let mut peek = Peekable::new(cursor.path());
                decode_decorated_key_raw_pk(layout.partitioner_id, &mut peek, &mut pk_bytes)?;
                let comps = unpack_partition_key(&pk_bytes, layout.partition_key_types.len())?;
                current_pk_refs = comps
                    .into_iter()
                    .map(|c| push_arena(arena, c))
                    .collect::<Result<Vec<_>, _>>()?;
                static_simple.clear();
                static_complex.clear();
                static_complex_cached.clear();
                part_had_static = false;
                part_emitted_regular = false;
            }
            has_pending = cursor.next_payload()?;
            continue;
        }

        if tag == TYPE_LIVENESS || tag == TYPE_EMPTY_LIVENESS {
            let path_copy = cursor.path().to_vec();
            let mut peek = Peekable::new(&path_copy);
            if !seg.is_single_partition() {
                let mut skip = Vec::new();
                decode_decorated_key_raw_pk(layout.partitioner_id, &mut peek, &mut skip)?;
            }
            let row_start = peek.pos();
            if row_start < path_copy.len() && path_copy[row_start] == EXCLUDED {
                let static_prefix_end = row_start + 1;
                let static_prefix = &path_copy[..static_prefix_end];
                let skip_static = is_reversed_single;
                has_pending = cursor.next_payload()?;
                while has_pending && cursor.path().starts_with(static_prefix) {
                    let (cs, cl) = cursor.payload_range().unwrap();
                    if cl > 0 && buf[cs] == TYPE_CELL {
                        part_had_static = true;
                        if !skip_static {
                            record_cell(
                                layout,
                                seg_idx,
                                seg,
                                cursor.path(),
                                static_prefix_end,
                                buf,
                                cs,
                                cl,
                                true,
                                &mut static_simple,
                                &mut static_complex,
                            )?;
                        }
                    }
                    has_pending = cursor.next_payload()?;
                }
                continue;
            }

            let ck_vals = decode_clustering(&layout.clustering_components, &mut peek)?;
            let row_prefix_end = peek.pos();
            let row_prefix = &path_copy[..row_prefix_end];
            row_simple.clear();
            row_complex.clear();

            has_pending = cursor.next_payload()?;
            while has_pending && cursor.path().starts_with(row_prefix) {
                let (cs, cl) = cursor.payload_range().unwrap();
                if cl > 0 && buf[cs] == TYPE_CELL {
                    record_cell(
                        layout,
                        seg_idx,
                        seg,
                        cursor.path(),
                        row_prefix_end,
                        buf,
                        cs,
                        cl,
                        false,
                        &mut row_simple,
                        &mut row_complex,
                    )?;
                }
                has_pending = cursor.next_payload()?;
            }

            if is_reversed_single {
                for entries in row_complex.values_mut() {
                    entries.reverse();
                }
            }

            let ck_refs: Vec<TrieCellRef> = ck_vals
                .into_iter()
                .map(|opt| match opt {
                    None => Ok(TrieCellRef::Null),
                    Some(v) => push_arena(arena, &v),
                })
                .collect::<Result<Vec<_>, _>>()?;
            emit_row(
                layout,
                specs,
                buf,
                &current_pk_refs,
                &ck_refs,
                false,
                &static_simple,
                &static_complex,
                &mut static_complex_cached,
                &row_simple,
                &row_complex,
                arena,
                cells_out,
            )?;
            part_emitted_regular = true;
            *row_count_out += 1;
            continue;
        }

        has_pending = cursor.next_payload()?;
    }

    if !current_pk_refs.is_empty() && part_had_static && !part_emitted_regular {
        emit_row(
            layout,
            specs,
            buf,
            &current_pk_refs,
            &[],
            true,
            &static_simple,
            &static_complex,
            &mut static_complex_cached,
            &row_simple,
            &row_complex,
            arena,
            cells_out,
        )?;
        *row_count_out += 1;
    }
    Ok(())
}

#[expect(clippy::too_many_arguments)]
fn record_cell(
    layout: &TrieLayoutDescriptor,
    seg_idx: u32,
    seg: &TrieSegment,
    path: &[u8],
    col_path_start: usize,
    buf: &[u8],
    p_start: usize,
    p_len: usize,
    is_static: bool,
    simple_map: &mut HashMap<usize, TrieCellRef>,
    complex_map: &mut ComplexCellsMap,
) -> Result<(), String> {
    let mut peek = Peekable::new(&path[col_path_start..]);
    let trie_col_id = decode_unsigned_varint(&mut peek)? as usize;
    let layout_col_idx = if is_static {
        seg.static_trie_to_layout.get(&trie_col_id).copied()
    } else {
        seg.regular_trie_to_layout.get(&trie_col_id).copied()
    };
    let Some(layout_col_idx) = layout_col_idx else {
        return Ok(());
    };

    // Parse cell header to locate zero-copy value slice [val_start..p_start + p_len).
    let mut cell_slice = &buf[p_start + 1..p_start + p_len];
    if cell_slice.is_empty() {
        return Err("Truncated cell flags".to_string());
    }
    let flags = cell_slice[0];
    cell_slice = &cell_slice[1..];
    if (flags & CELL_IS_DELETED) != 0 {
        return Ok(());
    }
    let _ts_delta = read_unsigned_vint(&mut cell_slice)?;
    if (flags & CELL_IS_EXPIRING) != 0 {
        let _ldt_delta = read_unsigned_vint(&mut cell_slice)?;
        let _ttl_delta = read_unsigned_vint(&mut cell_slice)?;
    }
    let val_len = cell_slice.len();
    let val_start = (p_start + p_len) - val_len;

    if peek.remaining() == 0 {
        let start_u32 = u32::try_from(val_start)
            .map_err(|_| "TRIE_ROWS live trie cell offset overflow".to_string())?;
        let len_u32 = u32::try_from(val_len)
            .map_err(|_| "TRIE_ROWS live trie cell length overflow".to_string())?;
        simple_map.insert(
            layout_col_idx,
            TrieCellRef::LiveTrie {
                seg_idx,
                start: start_u32,
                len: len_u32,
            },
        );
    } else {
        let expected_kind = if is_static {
            SOURCE_STATIC_COMPLEX
        } else {
            SOURCE_REGULAR_COMPLEX
        };
        let path_type = layout
            .projection_slots
            .iter()
            .find(|s| s.source_kind == expected_kind && s.index == layout_col_idx)
            .and_then(|s| s.cell_path_type.as_ref());
        let Some(pt) = path_type else {
            return Ok(());
        };
        let mut cell_path_bytes = Vec::new();
        decode_cell_path(pt, &mut peek, &mut cell_path_bytes)?;
        complex_map
            .entry(layout_col_idx)
            .or_default()
            .push((cell_path_bytes, (val_start, val_len)));
    }
    Ok(())
}

#[expect(clippy::too_many_arguments)]
fn emit_row(
    layout: &TrieLayoutDescriptor,
    specs: &[ColumnSpec<'_>],
    buf: &[u8],
    pk_refs: &[TrieCellRef],
    ck_refs: &[TrieCellRef],
    static_only: bool,
    static_simple: &HashMap<usize, TrieCellRef>,
    static_complex: &ComplexCellsMap,
    static_complex_cached: &mut HashMap<usize, TrieCellRef>,
    row_simple: &HashMap<usize, TrieCellRef>,
    row_complex: &ComplexCellsMap,
    arena: &mut Vec<u8>,
    cells_out: &mut Vec<TrieCellRef>,
) -> Result<(), String> {
    for (slot_idx, slot) in layout.projection_slots.iter().enumerate() {
        let cell_ref = match slot.source_kind {
            SOURCE_PK_COMP => pk_refs
                .get(slot.index)
                .copied()
                .unwrap_or(TrieCellRef::Null),
            SOURCE_CK_COMP => {
                if static_only {
                    TrieCellRef::Null
                } else {
                    ck_refs
                        .get(slot.index)
                        .copied()
                        .unwrap_or(TrieCellRef::Null)
                }
            }
            SOURCE_STATIC_SIMPLE => static_simple
                .get(&slot.index)
                .copied()
                .unwrap_or(TrieCellRef::Null),
            SOURCE_STATIC_COMPLEX => {
                if let Some(&cached) = static_complex_cached.get(&slot.index) {
                    cached
                } else if let Some(c) = static_complex.get(&slot.index) {
                    let assembled =
                        assemble_complex(slot.complex_kind, c, buf, specs.get(slot_idx), arena)?;
                    static_complex_cached.insert(slot.index, assembled);
                    assembled
                } else {
                    TrieCellRef::Null
                }
            }
            SOURCE_REGULAR_SIMPLE => {
                if static_only {
                    TrieCellRef::Null
                } else {
                    row_simple
                        .get(&slot.index)
                        .copied()
                        .unwrap_or(TrieCellRef::Null)
                }
            }
            SOURCE_REGULAR_COMPLEX => {
                if static_only {
                    TrieCellRef::Null
                } else if let Some(c) = row_complex.get(&slot.index) {
                    assemble_complex(slot.complex_kind, c, buf, specs.get(slot_idx), arena)?
                } else {
                    TrieCellRef::Null
                }
            }
            _ => TrieCellRef::Null,
        };
        cells_out.push(cell_ref);
    }
    Ok(())
}

fn assemble_complex(
    complex_kind: u8,
    entries: &[(Vec<u8>, (usize, usize))],
    buf: &[u8],
    spec: Option<&ColumnSpec<'_>>,
    arena: &mut Vec<u8>,
) -> Result<TrieCellRef, String> {
    if entries.is_empty() {
        return Ok(TrieCellRef::Null);
    }
    let start =
        u32::try_from(arena.len()).map_err(|_| "TRIE_ROWS arena offset overflow".to_string())?;
    match complex_kind {
        COMPLEX_SET => {
            let count = i32::try_from(entries.len())
                .map_err(|_| "TRIE_ROWS set count overflow".to_string())?;
            arena.extend_from_slice(&count.to_be_bytes());
            for (path, _) in entries {
                let plen = i32::try_from(path.len())
                    .map_err(|_| "TRIE_ROWS set element length overflow".to_string())?;
                arena.extend_from_slice(&plen.to_be_bytes());
                arena.extend_from_slice(path);
            }
        }
        COMPLEX_LIST => {
            let count = i32::try_from(entries.len())
                .map_err(|_| "TRIE_ROWS list count overflow".to_string())?;
            arena.extend_from_slice(&count.to_be_bytes());
            for (_, (vs, vl)) in entries {
                let vlen = i32::try_from(*vl)
                    .map_err(|_| "TRIE_ROWS list element length overflow".to_string())?;
                arena.extend_from_slice(&vlen.to_be_bytes());
                arena.extend_from_slice(&buf[*vs..*vs + *vl]);
            }
        }
        COMPLEX_MAP => {
            let count = i32::try_from(entries.len())
                .map_err(|_| "TRIE_ROWS map count overflow".to_string())?;
            arena.extend_from_slice(&count.to_be_bytes());
            for (path, (vs, vl)) in entries {
                let plen = i32::try_from(path.len())
                    .map_err(|_| "TRIE_ROWS map key length overflow".to_string())?;
                let vlen = i32::try_from(*vl)
                    .map_err(|_| "TRIE_ROWS map value length overflow".to_string())?;
                arena.extend_from_slice(&plen.to_be_bytes());
                arena.extend_from_slice(path);
                arena.extend_from_slice(&vlen.to_be_bytes());
                arena.extend_from_slice(&buf[*vs..*vs + *vl]);
            }
        }
        COMPLEX_UDT => {
            let mut field_count = match spec.map(|s| s.typ()) {
                Some(ColumnType::UserDefinedType { definition, .. }) => {
                    definition.field_types.len()
                }
                _ => 0,
            };
            for (path, _) in entries {
                if path.len() != 2 {
                    return Err("Invalid UDT cell path length".to_string());
                }
                let raw_idx = i16::from_be_bytes([path[0], path[1]]);
                if raw_idx < 0 {
                    return Err(format!("Negative UDT field index: {raw_idx}"));
                }
                let idx = raw_idx as usize;
                if idx + 1 > field_count {
                    field_count = idx + 1;
                }
            }
            let mut fields: Vec<Option<(usize, usize)>> = vec![None; field_count];
            for (path, (vs, vl)) in entries {
                let idx = i16::from_be_bytes([path[0], path[1]]) as usize;
                fields[idx] = Some((*vs, *vl));
            }
            for f in fields {
                match f {
                    None => arena.extend_from_slice(&(-1i32).to_be_bytes()),
                    Some((vs, vl)) => {
                        let vlen = i32::try_from(vl)
                            .map_err(|_| "TRIE_ROWS UDT field length overflow".to_string())?;
                        arena.extend_from_slice(&vlen.to_be_bytes());
                        arena.extend_from_slice(&buf[vs..vs + vl]);
                    }
                }
            }
        }
        _ => return Ok(TrieCellRef::Null),
    }
    let end = u32::try_from(arena.len())
        .map_err(|_| "TRIE_ROWS arena end offset overflow".to_string())?;
    Ok(TrieCellRef::Arena {
        start,
        len: end - start,
    })
}

// ---- TrieWriteTemplate & TRIE_MUTATION Encoder ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrieColumnBinding {
    pub column_name: String,
    pub is_static: bool,
    pub trie_col_id: usize,
    pub bind_index: i32,
    pub complex_kind: u8,
    pub cell_path_type: Option<ColumnType<'static>>,
    pub value_type: ColumnType<'static>,
    pub is_deletion: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrieWriteTemplate {
    pub template_version: u8,
    pub table_id: Uuid,
    pub template_schema_fingerprint: i64,
    pub statement_kind: u8,
    pub default_ttl: i32,
    pub partitioner_id: u8,
    pub timestamp_bind_index: i32,
    pub ttl_bind_index: i32,
    pub pk_types: Vec<ColumnType<'static>>,
    pub pk_bind_indexes: Vec<i32>,
    pub ck_components: Vec<ClusteringComponent>,
    pub ck_bind_indexes: Vec<i32>,
    pub column_bindings: Vec<TrieColumnBinding>,
}

impl TrieWriteTemplate {
    pub fn is_partition_level_delete(&self) -> bool {
        self.statement_kind == TEMPLATE_KIND_DELETE
            && self.column_bindings.is_empty()
            && self.ck_bind_indexes.is_empty()
    }

    pub fn is_point_row_delete(&self) -> bool {
        self.statement_kind == TEMPLATE_KIND_DELETE
            && self.column_bindings.is_empty()
            && self.ck_bind_indexes.len() == self.ck_components.len()
            && !self.ck_components.is_empty()
    }
}

/// One bound parameter decoded from `SerializedValues` for `TRIE_MUTATION` encoding.
#[derive(Debug, Clone, Copy)]
pub enum BoundParam<'a> {
    Value(&'a [u8]),
    Null,
    Unset,
}

/// Encodes a single prepared write's bound parameters into Cassandra's `TriePartitionUpdateSerializer`
/// payload format (and returns `(raw_pk, payload, uses_client_ts, effective_ts)`).
/// Returns `Ok(None)` if ineligible so caller can fall back to standard `EXECUTE`/`BATCH`.
pub fn try_encode_partition_update(
    tpl: &TrieWriteTemplate,
    params: &[BoundParam<'_>],
    default_ts: Option<i64>,
    default_now_in_sec: Option<i64>,
) -> Result<Option<EncodedPartitionUpdate>, String> {
    let mut uses_client_ts = default_ts.is_some();
    let approx_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut ts = default_ts.unwrap_or_else(|| {
        let now_us = i64::try_from(approx_now.as_micros()).unwrap_or(TIMESTAMP_EPOCH + 1);
        now_us.max(TIMESTAMP_EPOCH + 1)
    });
    if tpl.timestamp_bind_index >= 0 {
        match params.get(tpl.timestamp_bind_index as usize) {
            Some(BoundParam::Value(b)) if b.len() == 8 => {
                ts = i64::from_be_bytes((*b).try_into().unwrap());
                uses_client_ts = true;
            }
            _ => return Ok(None),
        }
    }

    let mut ttl = tpl.default_ttl;
    if tpl.ttl_bind_index >= 0 {
        match params.get(tpl.ttl_bind_index as usize) {
            Some(BoundParam::Value(b)) if b.len() == 4 => {
                ttl = i32::from_be_bytes((*b).try_into().unwrap());
                if !(0..=20 * 365 * 24 * 60 * 60).contains(&ttl) {
                    return Ok(None);
                }
            }
            // Cassandra treats NULL or empty bytes bound to USING TTL ? as 0 (no expiry);
            // only UNSET falls back to default_time_to_live.
            Some(BoundParam::Null) | Some(BoundParam::Value([])) => ttl = 0,
            Some(BoundParam::Unset) => {}
            _ => return Ok(None),
        }
    }

    let mut pk_comps: Vec<&[u8]> = Vec::with_capacity(tpl.pk_bind_indexes.len());
    for &idx in &tpl.pk_bind_indexes {
        if idx < 0 {
            return Ok(None);
        }
        match params.get(idx as usize) {
            Some(BoundParam::Value(b)) => pk_comps.push(b),
            _ => return Ok(None),
        }
    }
    let Ok(raw_pk) = pack_partition_key(&pk_comps) else {
        return Ok(None);
    };
    if raw_pk.is_empty() {
        return Ok(None);
    }

    let ck_oss50 = if !tpl.ck_bind_indexes.is_empty() {
        if tpl.ck_bind_indexes.len() != tpl.ck_components.len() {
            return Ok(None);
        }
        let mut ck_vals: Vec<Option<&[u8]>> = Vec::with_capacity(tpl.ck_bind_indexes.len());
        for &idx in &tpl.ck_bind_indexes {
            if idx < 0 {
                return Ok(None);
            }
            match params.get(idx as usize) {
                Some(BoundParam::Value(b)) => ck_vals.push(Some(b)),
                _ => return Ok(None),
            }
        }
        let encoded_ck = encode_clustering(&tpl.ck_components, &ck_vals)?;
        if encoded_ck.len() > usize::from(u16::MAX) {
            return Ok(None);
        }
        Some(encoded_ck)
    } else if tpl.ck_components.is_empty() {
        Some(encode_clustering(&tpl.ck_components, &[])?)
    } else {
        None
    };

    let mut has_complex_overwrite = false;
    let mut any_deletion = tpl.is_partition_level_delete() || tpl.is_point_row_delete();
    let mut any_expiring =
        tpl.statement_kind == TEMPLATE_KIND_INSERT && ttl > 0 && ck_oss50.is_some();
    let mut decoded_complex: Vec<Option<DecodedComplexElems<'_>>> =
        vec![None; tpl.column_bindings.len()];

    for (i, cb) in tpl.column_bindings.iter().enumerate() {
        if cb.is_deletion {
            any_deletion = true;
            continue;
        }
        if cb.bind_index < 0 {
            return Ok(None);
        }
        match params.get(cb.bind_index as usize) {
            Some(BoundParam::Unset) | None => {}
            Some(BoundParam::Null) => {
                any_deletion = true;
                if cb.complex_kind != COMPLEX_NONE {
                    has_complex_overwrite = true;
                }
            }
            Some(BoundParam::Value(raw_val)) => {
                if cb.complex_kind != COMPLEX_NONE {
                    has_complex_overwrite = true;
                    any_deletion = true;
                    let Some(elems) = decode_complex_elems(cb.complex_kind, raw_val) else {
                        return Ok(None);
                    };
                    if !elems.is_empty() && ttl > 0 {
                        any_expiring = true;
                    }
                    decoded_complex[i] = Some(elems);
                } else if ttl > 0 {
                    any_expiring = true;
                }
            }
        }
    }

    if ts == i64::MIN {
        return Ok(None);
    }
    let max_allowed_ldt = i64::from(i32::MAX) - 1;
    let now_base = default_now_in_sec.unwrap_or_else(|| {
        let max_placeholder_base = if any_expiring {
            max_allowed_ldt - i64::from(ttl)
        } else {
            max_allowed_ldt
        };
        let now_s = i64::try_from(approx_now.as_secs()).unwrap_or(DELETION_TIME_EPOCH + 1);
        now_s.min(max_placeholder_base).max(DELETION_TIME_EPOCH + 1)
    });
    let Some(min_ts) = (if has_complex_overwrite {
        ts.checked_sub(1)
    } else {
        Some(ts)
    }) else {
        return Ok(None);
    };
    let max_exp_ldt = if any_expiring {
        match now_base.checked_add(i64::from(ttl)) {
            Some(v) => v,
            None => return Ok(None),
        }
    } else {
        DELETION_TIME_EPOCH
    };
    let min_ldt = if any_deletion {
        now_base
    } else if any_expiring {
        max_exp_ldt
    } else {
        DELETION_TIME_EPOCH
    };
    let max_ldt = if any_expiring { max_exp_ldt } else { min_ldt };
    if min_ts < TIMESTAMP_EPOCH
        || (ts - min_ts) < 0
        || min_ldt < DELETION_TIME_EPOCH
        || min_ldt > max_allowed_ldt
        || max_ldt > max_allowed_ldt
        || (max_ldt - min_ldt) > i64::from(i32::MAX)
    {
        return Ok(None);
    }
    let min_ttl = if any_expiring { ttl } else { 0 };
    let stats = EncodingStats {
        min_timestamp: min_ts,
        min_local_deletion_time: min_ldt,
        min_ttl,
    };

    let mut live_entries = Vec::new();
    let mut del_entries = Vec::new();
    live_entries.push(TrieWriteEntry {
        key: Vec::new(),
        descent_payload: Some(vec![TYPE_PARTITION_MARKER]),
        ascent_payload: None,
    });

    let mut used_statics: Vec<&TrieColumnBinding> = Vec::new();
    let mut used_regulars: Vec<&TrieColumnBinding> = Vec::new();
    let mut row_count = 0u32;
    let mut tombstone_count = 0u32;
    let mut data_size = 0u32;
    let mut has_content = false;

    if tpl.is_partition_level_delete() {
        del_entries.push(TrieWriteEntry {
            key: Vec::new(),
            descent_payload: Some(encode_boundary(
                stats,
                None,
                Some((ts, now_base, KIND_PARTITION)),
                false,
            )),
            ascent_payload: Some(encode_boundary(
                stats,
                Some((ts, now_base, KIND_PARTITION)),
                None,
                false,
            )),
        });
        tombstone_count += 1;
        data_size = data_size.saturating_add(12);
        has_content = true;
    } else if tpl.is_point_row_delete() {
        let Some(ck) = ck_oss50 else {
            return Ok(None);
        };
        del_entries.push(TrieWriteEntry {
            key: ck,
            descent_payload: Some(encode_boundary(
                stats,
                None,
                Some((ts, now_base, KIND_ROW)),
                true,
            )),
            ascent_payload: Some(encode_boundary(
                stats,
                Some((ts, now_base, KIND_ROW)),
                None,
                true,
            )),
        });
        tombstone_count += 1;
        data_size = data_size.saturating_add(12);
        has_content = true;
    } else {
        let mut wrote_static = false;
        let mut wrote_regular = false;
        let mut wrote_static_del_marker = false;
        let mut wrote_regular_del_marker = false;
        if tpl.statement_kind == TEMPLATE_KIND_INSERT
            && let Some(ref ck) = ck_oss50
        {
            live_entries.push(TrieWriteEntry {
                key: ck.clone(),
                descent_payload: Some(encode_liveness(
                    stats,
                    ts,
                    ttl,
                    if ttl > 0 {
                        now_base + i64::from(ttl)
                    } else {
                        0
                    },
                )),
                ascent_payload: None,
            });
            wrote_regular = true;
            has_content = true;
            data_size = data_size.saturating_add(if ttl > 0 { 20 } else { 8 });
        }

        for (cb_idx, cb) in tpl.column_bindings.iter().enumerate() {
            let row_prefix: &[u8] = if cb.is_static {
                &[EXCLUDED]
            } else if let Some(ref ck) = ck_oss50 {
                ck.as_slice()
            } else {
                return Ok(None);
            };
            let mut col_path = row_prefix.to_vec();
            encode_unsigned_varint(cb.trie_col_id as u64, &mut col_path);

            if cb.is_deletion {
                if cb.is_static {
                    used_statics.push(cb);
                } else {
                    used_regulars.push(cb);
                }
                if cb.complex_kind != COMPLEX_NONE {
                    ensure_row_del_marker(
                        cb.is_static,
                        row_prefix,
                        stats,
                        &mut wrote_static_del_marker,
                        &mut wrote_regular_del_marker,
                        &mut del_entries,
                    );
                    del_entries.push(TrieWriteEntry {
                        key: col_path,
                        descent_payload: Some(encode_boundary(
                            stats,
                            None,
                            Some((ts, now_base, KIND_COLUMN)),
                            false,
                        )),
                        ascent_payload: Some(encode_boundary(
                            stats,
                            Some((ts, now_base, KIND_COLUMN)),
                            None,
                            false,
                        )),
                    });
                } else {
                    ensure_empty_row(
                        cb.is_static,
                        row_prefix,
                        &mut wrote_static,
                        &mut wrote_regular,
                        &mut live_entries,
                    );
                    live_entries.push(TrieWriteEntry {
                        key: col_path,
                        descent_payload: Some(encode_tombstone_cell(stats, ts, now_base)),
                        ascent_payload: None,
                    });
                    tombstone_count += 1;
                    data_size = data_size.saturating_add(20);
                    has_content = true;
                    continue;
                }
                tombstone_count += 1;
                data_size = data_size.saturating_add(12);
                has_content = true;
                continue;
            }

            let param = match params.get(cb.bind_index as usize) {
                Some(&p) => p,
                None => return Ok(None),
            };
            if matches!(param, BoundParam::Unset) {
                continue;
            }
            if cb.is_static {
                used_statics.push(cb);
            } else {
                used_regulars.push(cb);
            }

            if cb.complex_kind != COMPLEX_NONE {
                ensure_row_del_marker(
                    cb.is_static,
                    row_prefix,
                    stats,
                    &mut wrote_static_del_marker,
                    &mut wrote_regular_del_marker,
                    &mut del_entries,
                );
                let del_ts = ts - 1;
                del_entries.push(TrieWriteEntry {
                    key: col_path.clone(),
                    descent_payload: Some(encode_boundary(
                        stats,
                        None,
                        Some((del_ts, now_base, KIND_COLUMN)),
                        false,
                    )),
                    ascent_payload: Some(encode_boundary(
                        stats,
                        Some((del_ts, now_base, KIND_COLUMN)),
                        None,
                        false,
                    )),
                });
                data_size = data_size.saturating_add(12);
                has_content = true;

                if let Some(elems) = decoded_complex[cb_idx].take()
                    && !elems.is_empty()
                {
                    ensure_empty_row(
                        cb.is_static,
                        row_prefix,
                        &mut wrote_static,
                        &mut wrote_regular,
                        &mut live_entries,
                    );
                    live_entries.push(TrieWriteEntry {
                        key: col_path.clone(),
                        descent_payload: Some(vec![TYPE_COMPLEX_MARKER]),
                        ascent_payload: None,
                    });
                    let pt = cb
                        .cell_path_type
                        .as_ref()
                        .ok_or_else(|| "Missing cell_path_type".to_string())?;
                    for (ek, ev) in elems {
                        let mut full = col_path.clone();
                        full.extend_from_slice(&encode_cell_path(pt, &ek)?);
                        if full.len() > usize::from(u16::MAX) + 1024 {
                            return Ok(None);
                        }
                        let payload = encode_live_cell(
                            stats,
                            ts,
                            ttl,
                            if ttl > 0 {
                                now_base + i64::from(ttl)
                            } else {
                                0
                            },
                            ev,
                        );
                        data_size = data_size.saturating_add(20u32.saturating_add(ev.len() as u32));
                        live_entries.push(TrieWriteEntry {
                            key: full,
                            descent_payload: Some(payload),
                            ascent_payload: None,
                        });
                    }
                }
            } else {
                ensure_empty_row(
                    cb.is_static,
                    row_prefix,
                    &mut wrote_static,
                    &mut wrote_regular,
                    &mut live_entries,
                );
                match param {
                    BoundParam::Null => {
                        live_entries.push(TrieWriteEntry {
                            key: col_path,
                            descent_payload: Some(encode_tombstone_cell(stats, ts, now_base)),
                            ascent_payload: None,
                        });
                        tombstone_count += 1;
                        data_size = data_size.saturating_add(20);
                    }
                    BoundParam::Value(v) => {
                        let payload = encode_live_cell(
                            stats,
                            ts,
                            ttl,
                            if ttl > 0 {
                                now_base + i64::from(ttl)
                            } else {
                                0
                            },
                            v,
                        );
                        data_size = data_size.saturating_add(20u32.saturating_add(v.len() as u32));
                        live_entries.push(TrieWriteEntry {
                            key: col_path,
                            descent_payload: Some(payload),
                            ascent_payload: None,
                        });
                    }
                    BoundParam::Unset => unreachable!(),
                }
                has_content = true;
            }
        }

        if wrote_static {
            row_count += 1;
        }
        if wrote_regular {
            row_count += 1;
        }
    }

    if !has_content {
        return Ok(None);
    }

    used_statics.sort_by_key(|c| c.trie_col_id);
    used_statics.dedup_by_key(|c| c.trie_col_id);
    used_regulars.sort_by_key(|c| c.trie_col_id);
    used_regulars.dedup_by_key(|c| c.trie_col_id);

    let trie_bytes = write_deletion_aware_trie(&live_entries, &del_entries);

    let mut out = Vec::with_capacity(64 + raw_pk.len() + trie_bytes.len());
    write_unsigned_vint_u32(raw_pk.len() as u32, &mut out);
    out.extend_from_slice(&raw_pk);
    out.push(if has_content { 0 } else { IS_EMPTY_FLAG });
    write_unsigned_vint_u32(row_count, &mut out);
    write_unsigned_vint_u32(tombstone_count, &mut out);
    write_unsigned_vint_u32(data_size, &mut out);

    write_unsigned_vint((stats.min_timestamp - TIMESTAMP_EPOCH) as u64, &mut out);
    write_unsigned_vint_u32(
        (stats.min_local_deletion_time - DELETION_TIME_EPOCH) as u32,
        &mut out,
    );
    write_unsigned_vint_u32((stats.min_ttl - TTL_EPOCH) as u32, &mut out);
    write_columns(&used_statics, &mut out);
    write_columns(&used_regulars, &mut out);
    for c in &used_statics {
        write_unsigned_vint_u32(c.trie_col_id as u32, &mut out);
    }
    for c in &used_regulars {
        write_unsigned_vint_u32(c.trie_col_id as u32, &mut out);
    }
    write_unsigned_vint_u32(trie_bytes.len() as u32, &mut out);
    out.extend_from_slice(&trie_bytes);

    Ok(Some((
        raw_pk,
        out,
        uses_client_ts,
        if uses_client_ts { Some(ts) } else { None },
    )))
}

fn ensure_row_del_marker(
    is_static: bool,
    row_prefix: &[u8],
    stats: EncodingStats,
    wrote_static: &mut bool,
    wrote_regular: &mut bool,
    del_entries: &mut Vec<TrieWriteEntry>,
) {
    let flag = if is_static {
        wrote_static
    } else {
        wrote_regular
    };
    if !*flag {
        let marker = encode_boundary(stats, None, None, true);
        del_entries.push(TrieWriteEntry {
            key: row_prefix.to_vec(),
            descent_payload: Some(marker.clone()),
            ascent_payload: Some(marker),
        });
        *flag = true;
    }
}

fn ensure_empty_row(
    is_static: bool,
    row_prefix: &[u8],
    wrote_static: &mut bool,
    wrote_regular: &mut bool,
    live_entries: &mut Vec<TrieWriteEntry>,
) {
    if is_static && !*wrote_static {
        live_entries.push(TrieWriteEntry {
            key: row_prefix.to_vec(),
            descent_payload: Some(vec![TYPE_EMPTY_LIVENESS]),
            ascent_payload: None,
        });
        *wrote_static = true;
    } else if !is_static && !*wrote_regular {
        live_entries.push(TrieWriteEntry {
            key: row_prefix.to_vec(),
            descent_payload: Some(vec![TYPE_EMPTY_LIVENESS]),
            ascent_payload: None,
        });
        *wrote_regular = true;
    }
}

fn write_columns(cols: &[&TrieColumnBinding], out: &mut Vec<u8>) {
    write_unsigned_vint(cols.len() as u64, out);
    for c in cols {
        let nb = c.column_name.as_bytes();
        write_unsigned_vint_u32(nb.len() as u32, out);
        out.extend_from_slice(nb);
    }
}

fn encode_liveness(stats: EncodingStats, ts: i64, ttl: i32, local_exp: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.push(TYPE_LIVENESS);
    let expiring = ttl > 0;
    out.push(u8::from(expiring));
    write_unsigned_vint((ts - stats.min_timestamp) as u64, &mut out);
    if expiring {
        write_unsigned_vint_u32((ttl - stats.min_ttl) as u32, &mut out);
        write_unsigned_vint_u32((local_exp - stats.min_local_deletion_time) as u32, &mut out);
    }
    out
}

fn encode_live_cell(
    stats: EncodingStats,
    ts: i64,
    ttl: i32,
    local_exp: i64,
    value: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + value.len());
    out.push(TYPE_CELL);
    let expiring = ttl > 0;
    out.push(if expiring { CELL_IS_EXPIRING } else { 0 });
    write_unsigned_vint((ts - stats.min_timestamp) as u64, &mut out);
    if expiring {
        write_unsigned_vint_u32((local_exp - stats.min_local_deletion_time) as u32, &mut out);
        write_unsigned_vint_u32((ttl - stats.min_ttl) as u32, &mut out);
    }
    out.extend_from_slice(value);
    out
}

fn encode_tombstone_cell(stats: EncodingStats, ts: i64, local_del_time: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.push(TYPE_CELL);
    out.push(CELL_IS_DELETED);
    write_unsigned_vint((ts - stats.min_timestamp) as u64, &mut out);
    write_unsigned_vint_u32(
        (local_del_time - stats.min_local_deletion_time) as u32,
        &mut out,
    );
    out
}

fn encode_boundary(
    stats: EncodingStats,
    left: Option<(i64, i64, u8)>,
    right: Option<(i64, i64, u8)>,
    has_row_level_marker: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.push(TYPE_TRIE_TOMBSTONE_MARKER);
    write_covering(stats, left, &mut out);
    write_covering(stats, right, &mut out);
    out.push(0); // no point deletion
    out.push(u8::from(has_row_level_marker));
    out
}

fn write_covering(stats: EncodingStats, cov: Option<(i64, i64, u8)>, out: &mut Vec<u8>) {
    match cov {
        None => out.push(0),
        Some((ts, ldt, kind)) => {
            out.push(1);
            write_unsigned_vint((ts - stats.min_timestamp) as u64, out);
            write_unsigned_vint_u32((ldt - stats.min_local_deletion_time) as u32, out);
            out.push(kind);
        }
    }
}

fn decode_complex_elems(complex_kind: u8, raw: &[u8]) -> Option<Vec<(Vec<u8>, &[u8])>> {
    match complex_kind {
        COMPLEX_MAP => {
            if raw.len() < 4 {
                return None;
            }
            let count_i32 = i32::from_be_bytes(raw[0..4].try_into().ok()?);
            if count_i32 < 0 {
                return None;
            }
            let count = count_i32 as usize;
            let mut pos = 4;
            let mut out = Vec::with_capacity(count.min((raw.len() - 4) / 8));
            for _ in 0..count {
                let klen = i32::from_be_bytes(raw.get(pos..pos + 4)?.try_into().ok()?);
                if klen < 0 {
                    return None;
                }
                pos += 4;
                let klen_usize = klen as usize;
                let k = raw.get(pos..pos.checked_add(klen_usize)?)?.to_vec();
                pos += klen_usize;
                let vlen = i32::from_be_bytes(raw.get(pos..pos + 4)?.try_into().ok()?);
                if vlen < 0 {
                    return None;
                }
                pos += 4;
                let vlen_usize = vlen as usize;
                let v = raw.get(pos..pos.checked_add(vlen_usize)?)?;
                pos += vlen_usize;
                out.push((k, v));
            }
            if pos != raw.len() {
                return None;
            }
            Some(out)
        }
        COMPLEX_SET => {
            if raw.len() < 4 {
                return None;
            }
            let count_i32 = i32::from_be_bytes(raw[0..4].try_into().ok()?);
            if count_i32 < 0 {
                return None;
            }
            let count = count_i32 as usize;
            let mut pos = 4;
            let mut out = Vec::with_capacity(count.min((raw.len() - 4) / 4));
            for _ in 0..count {
                let elen = i32::from_be_bytes(raw.get(pos..pos + 4)?.try_into().ok()?);
                if elen < 0 {
                    return None;
                }
                pos += 4;
                let elen_usize = elen as usize;
                let e = raw.get(pos..pos.checked_add(elen_usize)?)?.to_vec();
                pos += elen_usize;
                out.push((e, &[] as &[u8]));
            }
            if pos != raw.len() {
                return None;
            }
            Some(out)
        }
        COMPLEX_UDT => {
            let mut pos = 0;
            let mut idx: i16 = 0;
            let mut out = Vec::new();
            while pos < raw.len() {
                let flen = i32::from_be_bytes(raw.get(pos..pos + 4)?.try_into().ok()?);
                pos += 4;
                if flen >= 0 {
                    let flen_usize = flen as usize;
                    let fv = raw.get(pos..pos.checked_add(flen_usize)?)?;
                    pos += flen_usize;
                    out.push((idx.to_be_bytes().to_vec(), fv));
                } else if flen != -1 {
                    return None;
                }
                idx = idx.checked_add(1)?;
            }
            Some(out)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::response::result::{CollectionType, NativeType, TableSpec, UserDefinedType};
    use std::borrow::Cow;
    use std::sync::Arc;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn resolve_type(name: &str) -> ColumnType<'static> {
        match name {
            "int" => ColumnType::Native(NativeType::Int),
            "bigint" => ColumnType::Native(NativeType::BigInt),
            "smallint" => ColumnType::Native(NativeType::SmallInt),
            "tinyint" => ColumnType::Native(NativeType::TinyInt),
            "varint" => ColumnType::Native(NativeType::Varint),
            "float" => ColumnType::Native(NativeType::Float),
            "double" => ColumnType::Native(NativeType::Double),
            "decimal" => ColumnType::Native(NativeType::Decimal),
            "text" => ColumnType::Native(NativeType::Text),
            "ascii" => ColumnType::Native(NativeType::Ascii),
            "blob" => ColumnType::Native(NativeType::Blob),
            "boolean" => ColumnType::Native(NativeType::Boolean),
            "uuid" => ColumnType::Native(NativeType::Uuid),
            "timeuuid" => ColumnType::Native(NativeType::Timeuuid),
            "timestamp" => ColumnType::Native(NativeType::Timestamp),
            "date" => ColumnType::Native(NativeType::Date),
            "time" => ColumnType::Native(NativeType::Time),
            "inet" => ColumnType::Native(NativeType::Inet),
            "duration" => ColumnType::Native(NativeType::Duration),
            "frozen<tuple<int,text>>" => ColumnType::Tuple(vec![
                ColumnType::Native(NativeType::Int),
                ColumnType::Native(NativeType::Text),
            ]),
            "frozen<udt<int,text>>" => ColumnType::UserDefinedType {
                frozen: true,
                definition: Arc::new(UserDefinedType {
                    name: Cow::Borrowed("my_udt"),
                    keyspace: Cow::Borrowed("ks"),
                    field_types: vec![
                        (Cow::Borrowed("a"), ColumnType::Native(NativeType::Int)),
                        (Cow::Borrowed("b"), ColumnType::Native(NativeType::Text)),
                    ],
                }),
            },
            "frozen<list<int>>" => ColumnType::Collection {
                frozen: true,
                typ: CollectionType::List(Box::new(ColumnType::Native(NativeType::Int))),
            },
            "frozen<set<text>>" => ColumnType::Collection {
                frozen: true,
                typ: CollectionType::Set(Box::new(ColumnType::Native(NativeType::Text))),
            },
            "frozen<map<text,int>>" => ColumnType::Collection {
                frozen: true,
                typ: CollectionType::Map(
                    Box::new(ColumnType::Native(NativeType::Text)),
                    Box::new(ColumnType::Native(NativeType::Int)),
                ),
            },
            other => panic!("Unknown golden vector type: {other}"),
        }
    }

    #[test]
    fn matches_all_cassandra_oss50_golden_vectors() {
        let content = include_str!("../../../tests/fixtures/oss50-golden-vectors.json");
        let parsed: serde_json::Value = serde_json::from_str(content).unwrap();
        let vectors = parsed["vectors"].as_array().unwrap();
        let mut checked = 0usize;

        for v in vectors {
            let category = v["category"].as_str().unwrap();
            let type_name = v["type"].as_str().unwrap();
            let label = v["label"].as_str().unwrap();
            let cql_bytes = hex_to_bytes(v["cql_hex"].as_str().unwrap());
            let expected_oss50 = hex_to_bytes(v["oss50_hex"].as_str().unwrap());

            if category == "scalar" {
                if let Some(inner) = type_name
                    .strip_prefix("reversed<")
                    .and_then(|s| s.strip_suffix('>'))
                {
                    let base = resolve_type(inner);
                    let mut fwd = Vec::new();
                    byte_comparable::encode_type(&base, &cql_bytes, &mut fwd).unwrap();
                    let rev: Vec<u8> = fwd.into_iter().map(|b| b ^ 0xFF).collect();
                    assert_eq!(rev, expected_oss50, "encode {type_name}/{label}");

                    let mut peek = Peekable::new(&expected_oss50);
                    peek.set_reversed(true);
                    let mut dec = Vec::new();
                    byte_comparable::decode_type(&base, &mut peek, &mut dec).unwrap();
                    assert_eq!(peek.remaining(), 0);
                    assert_eq!(dec, cql_bytes, "decode {type_name}/{label}");
                    checked += 1;
                } else if type_name == "composite_pk(int,text)" {
                    continue;
                } else {
                    let typ = resolve_type(type_name);
                    let mut actual = Vec::new();
                    byte_comparable::encode_type(&typ, &cql_bytes, &mut actual).unwrap();
                    assert_eq!(actual, expected_oss50, "encode {type_name}/{label}");

                    let mut peek = Peekable::new(&expected_oss50);
                    let mut dec = Vec::new();
                    byte_comparable::decode_type(&typ, &mut peek, &mut dec).unwrap();
                    assert_eq!(peek.remaining(), 0, "remaining {type_name}/{label}");
                    if type_name == "decimal" {
                        let mut reenc = Vec::new();
                        byte_comparable::encode_type(&typ, &dec, &mut reenc).unwrap();
                        assert_eq!(reenc, expected_oss50, "reencode decimal/{label}");
                    } else if type_name == "frozen<tuple<int,text>>" {
                        let mut reenc = Vec::new();
                        byte_comparable::encode_type(&typ, &dec, &mut reenc).unwrap();
                        assert_eq!(reenc, expected_oss50, "reencode tuple/{label}");
                    } else {
                        assert_eq!(dec, cql_bytes, "decode {type_name}/{label}");
                    }
                    checked += 1;
                }
            } else if category == "decorated_key" {
                let part_id = match type_name {
                    "murmur3" => {
                        let actual = byte_comparable::encode_murmur3_decorated_key(&cql_bytes);
                        assert_eq!(actual, expected_oss50, "encode decorated_key/{label}");
                        byte_comparable::PARTITIONER_MURMUR3
                    }
                    "byte_ordered" => byte_comparable::PARTITIONER_BYTE_ORDERED,
                    "random" => byte_comparable::PARTITIONER_RANDOM,
                    other => panic!("Unexpected decorated_key partitioner: {other}"),
                };
                let mut peek = Peekable::new(&expected_oss50);
                let mut dec = Vec::new();
                decode_decorated_key_raw_pk(part_id, &mut peek, &mut dec).unwrap();
                assert_eq!(peek.remaining(), 0);
                assert_eq!(dec, cql_bytes, "decode decorated_key/{type_name}/{label}");
                checked += 1;
            } else if category == "clustering" && type_name == "int_asc_text_desc" {
                let comps = vec![
                    ClusteringComponent {
                        base_type: ColumnType::Native(NativeType::Int),
                        reversed: false,
                    },
                    ClusteringComponent {
                        base_type: ColumnType::Native(NativeType::Text),
                        reversed: true,
                    },
                ];
                let mut peek = Peekable::new(&expected_oss50);
                let dec = decode_clustering(&comps, &mut peek).unwrap();
                assert_eq!(peek.remaining(), 0);
                let refs: Vec<Option<&[u8]>> = dec.iter().map(|o| o.as_deref()).collect();
                let reenc = encode_clustering(&comps, &refs).unwrap();
                assert_eq!(reenc, expected_oss50, "reencode clustering/{label}");
                checked += 1;
            }
        }
        assert!(
            checked >= 130,
            "expected >= 130 golden vectors, got {checked}"
        );
    }

    #[test]
    fn round_trips_reversed_trie_rows_with_static_and_zero_copy_slices() {
        let layout = TrieLayoutDescriptor {
            layout_version: LAYOUT_VERSION_1,
            partitioner_id: byte_comparable::PARTITIONER_MURMUR3,
            partition_key_types: vec![ColumnType::Native(NativeType::Int)],
            clustering_components: vec![ClusteringComponent {
                base_type: ColumnType::Native(NativeType::Int),
                reversed: false,
            }],
            projection_slots: vec![
                ProjectionSlot {
                    source_kind: SOURCE_PK_COMP,
                    index: 0,
                    complex_kind: COMPLEX_NONE,
                    cell_path_type: None,
                },
                ProjectionSlot {
                    source_kind: SOURCE_CK_COMP,
                    index: 0,
                    complex_kind: COMPLEX_NONE,
                    cell_path_type: None,
                },
                ProjectionSlot {
                    source_kind: SOURCE_STATIC_SIMPLE,
                    index: 0,
                    complex_kind: COMPLEX_NONE,
                    cell_path_type: None,
                },
                ProjectionSlot {
                    source_kind: SOURCE_REGULAR_SIMPLE,
                    index: 0,
                    complex_kind: COMPLEX_NONE,
                    cell_path_type: None,
                },
            ],
        };

        let mut live = vec![TrieWriteEntry {
            key: Vec::new(),
            descent_payload: Some(vec![TYPE_PARTITION_MARKER]),
            ascent_payload: None,
        }];
        live.push(TrieWriteEntry {
            key: vec![EXCLUDED],
            descent_payload: Some(vec![TYPE_EMPTY_LIVENESS]),
            ascent_payload: None,
        });
        let mut st_col_key = vec![EXCLUDED];
        encode_unsigned_varint(0, &mut st_col_key);
        live.push(TrieWriteEntry {
            key: st_col_key,
            descent_payload: Some(encode_live_cell(
                EncodingStats::NO_STATS,
                TIMESTAMP_EPOCH,
                0,
                0,
                b"st",
            )),
            ascent_payload: None,
        });

        for ck in [1i32, 2i32] {
            let ck_bytes = ck.to_be_bytes();
            let ck_key =
                encode_clustering(&layout.clustering_components, &[Some(&ck_bytes)]).unwrap();
            live.push(TrieWriteEntry {
                key: ck_key.clone(),
                descent_payload: Some(vec![TYPE_EMPTY_LIVENESS]),
                ascent_payload: None,
            });
            let mut c_key = ck_key;
            encode_unsigned_varint(0, &mut c_key);
            let val = (ck * 100).to_be_bytes();
            live.push(TrieWriteEntry {
                key: c_key,
                descent_payload: Some(encode_live_cell(
                    EncodingStats::NO_STATS,
                    TIMESTAMP_EPOCH,
                    0,
                    0,
                    &val,
                )),
                ascent_payload: None,
            });
        }

        let trie_bytes = Bytes::from(write_deletion_aware_trie(&live, &[]));
        let root_pos = trie_bytes.len();
        let seg = TrieSegment {
            segment_flags: SEGMENT_FLAG_SINGLE_PARTITION
                | SEGMENT_FLAG_REVERSED
                | SEGMENT_FLAG_HAS_STATIC_ROW,
            segment_row_count: 2,
            single_partition_key: Some(Bytes::copy_from_slice(&7i32.to_be_bytes())),
            encoding_stats: EncodingStats::NO_STATS,
            static_trie_to_layout: [(0, 0)].into_iter().collect(),
            regular_trie_to_layout: [(0, 0)].into_iter().collect(),
            live_trie_root_pos: root_pos,
            live_trie_bytes: trie_bytes,
            row_order: None,
        };
        let storage = TrieRowsStorage::new(layout, vec![seg]);
        let ts = TableSpec::borrowed("ks", "t");
        let specs = vec![
            ColumnSpec::borrowed("pk", ColumnType::Native(NativeType::Int), ts.clone()),
            ColumnSpec::borrowed("ck", ColumnType::Native(NativeType::Int), ts.clone()),
            ColumnSpec::borrowed("s", ColumnType::Native(NativeType::Text), ts.clone()),
            ColumnSpec::borrowed("v", ColumnType::Native(NativeType::Int), ts),
        ];
        let decoded = storage.ensure_decoded(&specs).unwrap();
        assert_eq!(decoded.row_count, 2);
        assert_eq!(
            storage.resolve_cell(decoded, decoded.cells[0]),
            Some(&7i32.to_be_bytes()[..])
        );
        assert_eq!(
            storage.resolve_cell(decoded, decoded.cells[1]),
            Some(&2i32.to_be_bytes()[..])
        );
        assert_eq!(
            storage.resolve_cell(decoded, decoded.cells[2]),
            Some(&b"st"[..])
        );
        assert_eq!(
            storage.resolve_cell(decoded, decoded.cells[3]),
            Some(&200i32.to_be_bytes()[..])
        );
        assert_eq!(
            storage.resolve_cell(decoded, decoded.cells[5]),
            Some(&1i32.to_be_bytes()[..])
        );
        assert_eq!(
            storage.resolve_cell(decoded, decoded.cells[7]),
            Some(&100i32.to_be_bytes()[..])
        );
        // Verify scalar cell is borrowed directly from live_trie_bytes (zero copy)!
        assert!(matches!(decoded.cells[3], TrieCellRef::LiveTrie { .. }));
    }

    #[test]
    fn preserves_ascending_complex_order_on_reversed_trie_rows() {
        let layout = TrieLayoutDescriptor {
            layout_version: LAYOUT_VERSION_1,
            partitioner_id: byte_comparable::PARTITIONER_MURMUR3,
            partition_key_types: vec![ColumnType::Native(NativeType::Int)],
            clustering_components: vec![ClusteringComponent {
                base_type: ColumnType::Native(NativeType::Int),
                reversed: false,
            }],
            projection_slots: vec![
                ProjectionSlot {
                    source_kind: SOURCE_PK_COMP,
                    index: 0,
                    complex_kind: COMPLEX_NONE,
                    cell_path_type: None,
                },
                ProjectionSlot {
                    source_kind: SOURCE_REGULAR_COMPLEX,
                    index: 0,
                    complex_kind: COMPLEX_LIST,
                    cell_path_type: Some(ColumnType::Native(NativeType::Int)),
                },
            ],
        };
        let ck_key =
            encode_clustering(&layout.clustering_components, &[Some(&1i32.to_be_bytes())]).unwrap();
        let mut col_key = ck_key.clone();
        encode_unsigned_varint(0, &mut col_key);
        let mut live = vec![
            TrieWriteEntry {
                key: Vec::new(),
                descent_payload: Some(vec![TYPE_PARTITION_MARKER]),
                ascent_payload: None,
            },
            TrieWriteEntry {
                key: ck_key,
                descent_payload: Some(vec![TYPE_EMPTY_LIVENESS]),
                ascent_payload: None,
            },
            TrieWriteEntry {
                key: col_key.clone(),
                descent_payload: Some(vec![TYPE_COMPLEX_MARKER]),
                ascent_payload: None,
            },
        ];
        for (i, label) in [(1i32, b"a"), (2i32, b"b"), (3i32, b"c")] {
            let mut k = col_key.clone();
            k.extend_from_slice(
                &encode_cell_path(&ColumnType::Native(NativeType::Int), &i.to_be_bytes()).unwrap(),
            );
            live.push(TrieWriteEntry {
                key: k,
                descent_payload: Some(encode_live_cell(
                    EncodingStats::NO_STATS,
                    TIMESTAMP_EPOCH,
                    0,
                    0,
                    label,
                )),
                ascent_payload: None,
            });
        }
        let trie_bytes = Bytes::from(write_deletion_aware_trie(&live, &[]));
        let root_pos = trie_bytes.len();
        let seg = TrieSegment {
            segment_flags: SEGMENT_FLAG_SINGLE_PARTITION | SEGMENT_FLAG_REVERSED,
            segment_row_count: 1,
            single_partition_key: Some(Bytes::copy_from_slice(&7i32.to_be_bytes())),
            encoding_stats: EncodingStats::NO_STATS,
            static_trie_to_layout: HashMap::new(),
            regular_trie_to_layout: [(0, 0)].into_iter().collect(),
            live_trie_root_pos: root_pos,
            live_trie_bytes: trie_bytes,
            row_order: None,
        };
        let storage = TrieRowsStorage::new(layout, vec![seg]);
        let ts = TableSpec::borrowed("ks", "t");
        let specs = vec![
            ColumnSpec::borrowed("pk", ColumnType::Native(NativeType::Int), ts.clone()),
            ColumnSpec::borrowed(
                "l",
                ColumnType::Collection {
                    frozen: false,
                    typ: CollectionType::List(Box::new(ColumnType::Native(NativeType::Text))),
                },
                ts,
            ),
        ];
        let decoded = storage.ensure_decoded(&specs).unwrap();
        let list_bytes = storage.resolve_cell(decoded, decoded.cells[1]).unwrap();
        // Expect 3 elements in ascending order: "a", "b", "c"
        let mut expected = Vec::new();
        expected.extend_from_slice(&3i32.to_be_bytes());
        for s in [b"a", b"b", b"c"] {
            expected.extend_from_slice(&1i32.to_be_bytes());
            expected.extend_from_slice(s);
        }
        assert_eq!(list_bytes, expected.as_slice());
    }

    #[test]
    fn encode_partition_update_null_ttl_null_complex_empty_map_and_all_unset() {
        let tpl = TrieWriteTemplate {
            template_version: TEMPLATE_VERSION_1,
            table_id: Uuid::from_u128(1),
            template_schema_fingerprint: 0x1234,
            statement_kind: TEMPLATE_KIND_UPDATE,
            default_ttl: 600,
            partitioner_id: byte_comparable::PARTITIONER_MURMUR3,
            timestamp_bind_index: -1,
            ttl_bind_index: 2,
            pk_types: vec![ColumnType::Native(NativeType::Int)],
            pk_bind_indexes: vec![0],
            ck_components: vec![],
            ck_bind_indexes: vec![],
            column_bindings: vec![TrieColumnBinding {
                column_name: "m".to_string(),
                is_static: false,
                trie_col_id: 0,
                bind_index: 1,
                complex_kind: COMPLEX_MAP,
                cell_path_type: Some(ColumnType::Native(NativeType::Text)),
                value_type: ColumnType::Collection {
                    frozen: false,
                    typ: CollectionType::Map(
                        Box::new(ColumnType::Native(NativeType::Text)),
                        Box::new(ColumnType::Native(NativeType::Int)),
                    ),
                },
                is_deletion: false,
            }],
        };
        let pk_bytes = 1i32.to_be_bytes();
        let ts = 1_700_000_000_000_000i64;
        let now = 1_700_000_000i64;

        // 1. Null map + null TTL -> TTL=0, min_timestamp = ts - 1
        let (_, payload, _, _) = try_encode_partition_update(
            &tpl,
            &[
                BoundParam::Value(&pk_bytes),
                BoundParam::Null,
                BoundParam::Null,
            ],
            Some(ts),
            Some(now),
        )
        .unwrap()
        .expect("should encode null map");
        let mut s = payload.as_slice();
        let pk_len = read_unsigned_vint(&mut s).unwrap() as usize;
        s = &s[pk_len + 1..]; // skip pk + flags
        let _ = read_unsigned_vint(&mut s).unwrap(); // rows
        let _ = read_unsigned_vint(&mut s).unwrap(); // tombstones
        let _ = read_unsigned_vint(&mut s).unwrap(); // data_size
        let min_ts = TIMESTAMP_EPOCH + read_unsigned_vint(&mut s).unwrap() as i64;
        let _min_ldt = read_unsigned_vint(&mut s).unwrap();
        let min_ttl = read_unsigned_vint(&mut s).unwrap();
        assert_eq!(min_ts, ts - 1);
        assert_eq!(min_ttl, 0);

        // 2. Empty map (4-byte 0 count) + positive TTL 60 -> no live cells -> min_ttl = 0
        let empty_map = 0i32.to_be_bytes();
        let ttl60 = 60i32.to_be_bytes();
        let (_, payload2, _, _) = try_encode_partition_update(
            &tpl,
            &[
                BoundParam::Value(&pk_bytes),
                BoundParam::Value(&empty_map),
                BoundParam::Value(&ttl60),
            ],
            Some(ts),
            Some(now),
        )
        .unwrap()
        .expect("should encode empty map");
        let mut s2 = payload2.as_slice();
        let pk_len2 = read_unsigned_vint(&mut s2).unwrap() as usize;
        s2 = &s2[pk_len2 + 1..];
        let _ = read_unsigned_vint(&mut s2).unwrap();
        let _ = read_unsigned_vint(&mut s2).unwrap();
        let _ = read_unsigned_vint(&mut s2).unwrap();
        let _ = read_unsigned_vint(&mut s2).unwrap();
        let _ = read_unsigned_vint(&mut s2).unwrap();
        assert_eq!(read_unsigned_vint(&mut s2).unwrap(), 0);

        // 3. All-UNSET UPDATE -> returns Ok(None) (fallback)
        assert!(
            try_encode_partition_update(
                &tpl,
                &[
                    BoundParam::Value(&pk_bytes),
                    BoundParam::Unset,
                    BoundParam::Unset,
                ],
                Some(ts),
                Some(now),
            )
            .unwrap()
            .is_none()
        );

        // 4. Malformed 0-byte map -> returns Ok(None) (fallback, not destructive delete)
        assert!(
            try_encode_partition_update(
                &tpl,
                &[
                    BoundParam::Value(&pk_bytes),
                    BoundParam::Value(&[]),
                    BoundParam::Unset,
                ],
                Some(ts),
                Some(now),
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn iterative_writer_handles_deep_keys_and_cursor_rejects_malformed_tries() {
        let deep_key = vec![0x42u8; 20_000];
        let entries = vec![
            TrieWriteEntry {
                key: Vec::new(),
                descent_payload: Some(vec![TYPE_PARTITION_MARKER]),
                ascent_payload: None,
            },
            TrieWriteEntry {
                key: deep_key.clone(),
                descent_payload: Some(vec![1, 2, 3]),
                ascent_payload: None,
            },
        ];
        let trie_bytes = write_deletion_aware_trie(&entries, &[]);
        let mut cur = OnDiskTrieCursor::new(&trie_bytes, trie_bytes.len(), false).unwrap();
        assert!(cur.next_payload().unwrap());
        assert!(cur.path().is_empty());
        assert!(cur.next_payload().unwrap());
        assert_eq!(cur.path(), deep_key.as_slice());
        assert_eq!(cur.payload_slice(), Some(&[1, 2, 3][..]));
        assert!(!cur.next_payload().unwrap());

        // Malformed tries: invalid PREFIX, out-of-bounds root_pos, chained PREFIX, chained RELAY
        assert!(OnDiskTrieCursor::new(&[0xF0], 1, false).is_err());
        assert!(OnDiskTrieCursor::new(&[0x00], 99, false).is_err());
        assert!(OnDiskTrieCursor::new(&[0x00, 0x00, 0xF5, 0x00, 0xF5], 5, false).is_err());
        // Chained RELAY: [LEAF(0) @ 1, RELAY(bpp=1, delta=0 -> 1) @ 3, RELAY(bpp=1, delta=0 -> 3) @ 5]
        let chained_relay = [0x00u8, 0x00, 0xF8, 0x00, 0xF8];
        assert!(OnDiskTrieCursor::new(&chained_relay, 5, false).is_err());
        assert!(OnDiskTrieCursor::open_child(&chained_relay, 5, 0x00, false).is_err());
    }

    #[test]
    fn empty_inet_duration_and_fixed_cell_path_oss50_round_trip() {
        // Empty inet and duration use escaped bytes (0x40 0x00) in clustering, not NULL (0x3F).
        let inet_ck = [ClusteringComponent {
            base_type: ColumnType::Native(NativeType::Inet),
            reversed: false,
        }];
        let enc_inet = encode_clustering(&inet_ck, &[Some(&[])]).unwrap();
        assert_eq!(enc_inet, vec![0x40, 0x00, 0x38]);
        let mut p = Peekable::new(&enc_inet);
        assert_eq!(
            decode_clustering(&inet_ck, &mut p).unwrap(),
            vec![Some(Vec::new())]
        );

        let dur_ck = [ClusteringComponent {
            base_type: ColumnType::Native(NativeType::Duration),
            reversed: false,
        }];
        let enc_dur = encode_clustering(&dur_ck, &[Some(&[])]).unwrap();
        assert_eq!(enc_dur, vec![0x40, 0x00, 0x38]);
        let mut p = Peekable::new(&enc_dur);
        assert_eq!(
            decode_clustering(&dur_ck, &mut p).unwrap(),
            vec![Some(Vec::new())]
        );

        // Empty fixed-length cell-path component (e.g. empty int map key) encodes as 0x3F 0x38.
        let int_ty = ColumnType::Native(NativeType::Int);
        let enc_cp = encode_cell_path(&int_ty, &[]).unwrap();
        assert_eq!(enc_cp, vec![0x3F, 0x38]);
        let mut p = Peekable::new(&enc_cp);
        let mut dec = Vec::new();
        decode_cell_path(&int_ty, &mut p, &mut dec).unwrap();
        assert!(dec.is_empty());
    }

    #[test]
    fn live_scalar_using_ttl_null_disables_default_ttl_expiration() {
        let tpl = TrieWriteTemplate {
            template_version: TEMPLATE_VERSION_1,
            table_id: uuid::Uuid::nil(),
            template_schema_fingerprint: 77,
            statement_kind: TEMPLATE_KIND_INSERT,
            default_ttl: 3600,
            partitioner_id: byte_comparable::PARTITIONER_MURMUR3,
            timestamp_bind_index: -1,
            ttl_bind_index: 2,
            pk_types: vec![ColumnType::Native(NativeType::Int)],
            pk_bind_indexes: vec![0],
            ck_components: vec![],
            ck_bind_indexes: vec![],
            column_bindings: vec![TrieColumnBinding {
                column_name: "v".to_string(),
                is_static: false,
                trie_col_id: 0,
                bind_index: 1,
                complex_kind: COMPLEX_NONE,
                cell_path_type: None,
                value_type: ColumnType::Native(NativeType::Text),
                is_deletion: false,
            }],
        };
        let pk_bytes = 5i32.to_be_bytes();
        let (_, payload, _, _) = try_encode_partition_update(
            &tpl,
            &[
                BoundParam::Value(&pk_bytes),
                BoundParam::Value(b"hello"),
                BoundParam::Null,
            ],
            Some(TIMESTAMP_EPOCH + 1000),
            Some(1_700_000_000),
        )
        .unwrap()
        .expect("should encode live scalar with USING TTL NULL");
        // Parse header EncodingStats: pkLen, pk, flags, staticCount, regularCount, minTs, minLdt, minTtl
        let mut s = payload.as_slice();
        let pk_len = read_unsigned_vint(&mut s).unwrap() as usize;
        s = &s[pk_len + 1..];
        let _ = read_unsigned_vint(&mut s).unwrap();
        let _ = read_unsigned_vint(&mut s).unwrap();
        let _ = read_unsigned_vint(&mut s).unwrap();
        let _ = read_unsigned_vint(&mut s).unwrap();
        let _ = read_unsigned_vint(&mut s).unwrap();
        assert_eq!(
            read_unsigned_vint(&mut s).unwrap(),
            0,
            "USING TTL NULL must disable expiration (min_ttl = 0) on live cell"
        );
    }

    #[test]
    fn placeholder_stats_widths_long_ttl_clamp_and_exact_data_size() {
        fn parse_header_stats(payload: &[u8]) -> (u64, i64, i64, u64) {
            let mut s = payload;
            let pk_len = read_unsigned_vint(&mut s).unwrap() as usize;
            s = &s[pk_len + 1..];
            let _rows = read_unsigned_vint(&mut s).unwrap();
            let _tombstones = read_unsigned_vint(&mut s).unwrap();
            let data_size = read_unsigned_vint(&mut s).unwrap();
            let min_ts = TIMESTAMP_EPOCH + read_unsigned_vint(&mut s).unwrap() as i64;
            let min_ldt = DELETION_TIME_EPOCH + read_unsigned_vint(&mut s).unwrap() as i64;
            let min_ttl = read_unsigned_vint(&mut s).unwrap();
            (data_size, min_ts, min_ldt, min_ttl)
        }

        let tpl = TrieWriteTemplate {
            template_version: TEMPLATE_VERSION_1,
            table_id: uuid::Uuid::nil(),
            template_schema_fingerprint: 88,
            statement_kind: TEMPLATE_KIND_INSERT,
            default_ttl: 0,
            partitioner_id: byte_comparable::PARTITIONER_MURMUR3,
            timestamp_bind_index: -1,
            ttl_bind_index: 2,
            pk_types: vec![ColumnType::Native(NativeType::Int)],
            pk_bind_indexes: vec![0],
            ck_components: vec![],
            ck_bind_indexes: vec![],
            column_bindings: vec![TrieColumnBinding {
                column_name: "v".to_string(),
                is_static: false,
                trie_col_id: 0,
                bind_index: 1,
                complex_kind: COMPLEX_NONE,
                cell_path_type: None,
                value_type: ColumnType::Native(NativeType::Text),
                is_deletion: false,
            }],
        };
        let pk_bytes = 1i32.to_be_bytes();

        // No client timestamp or now_in_sec: non-expiring INSERT -> liveness(8) + cell(20 + 5) = 33.
        let (_, payload, uses_client_ts, _) = try_encode_partition_update(
            &tpl,
            &[
                BoundParam::Value(&pk_bytes),
                BoundParam::Value(b"hello"),
                BoundParam::Unset,
            ],
            None,
            None,
        )
        .unwrap()
        .expect("should encode with placeholder timestamp");
        assert!(!uses_client_ts);
        let (data_size, min_ts, min_ldt, min_ttl) = parse_header_stats(&payload);
        assert_eq!(data_size, 33);
        assert!(min_ts > TIMESTAMP_EPOCH + 1_000_000_000);
        assert_eq!(min_ldt, DELETION_TIME_EPOCH);
        assert_eq!(min_ttl, 0);

        // Expiring INSERT with 15-year TTL and no client now_in_sec clamps placeholder now_base
        // instead of falling back, with data_size = liveness(20) + cell(20 + 5) = 45.
        let long_ttl = 15 * 365 * 24 * 60 * 60i32;
        let long_ttl_bytes = long_ttl.to_be_bytes();
        let (_, ttl_payload, _, _) = try_encode_partition_update(
            &tpl,
            &[
                BoundParam::Value(&pk_bytes),
                BoundParam::Value(b"hello"),
                BoundParam::Value(&long_ttl_bytes),
            ],
            None,
            None,
        )
        .unwrap()
        .expect("15-year TTL without client now_in_sec must clamp instead of falling back");
        let (ttl_data_size, _, ttl_min_ldt, ttl_min_ttl) = parse_header_stats(&ttl_payload);
        assert_eq!(ttl_data_size, 45);
        assert!(ttl_min_ldt > DELETION_TIME_EPOCH && ttl_min_ldt <= i64::from(i32::MAX) - 1);
        assert_eq!(ttl_min_ttl, long_ttl as u64);

        // Explicit now_in_sec + ttl == i32::MAX (legacy MAX_DELETION_TIME + 1) falls back cleanly.
        let at_limit_now = i64::from(i32::MAX) - 10;
        let ttl_10 = 10i32.to_be_bytes();
        assert!(
            try_encode_partition_update(
                &tpl,
                &[
                    BoundParam::Value(&pk_bytes),
                    BoundParam::Value(b"hello"),
                    BoundParam::Value(&ttl_10),
                ],
                Some(TIMESTAMP_EPOCH + 1000),
                Some(at_limit_now),
            )
            .unwrap()
            .is_none()
        );

        // Tombstone cell on INSERT: liveness(8) + tombstone_cell(20) = 28, placeholder min_ldt > epoch.
        let (_, null_payload, _, _) = try_encode_partition_update(
            &tpl,
            &[
                BoundParam::Value(&pk_bytes),
                BoundParam::Null,
                BoundParam::Unset,
            ],
            None,
            None,
        )
        .unwrap()
        .expect("should encode null cell tombstone");
        let (null_data_size, _, null_min_ldt, _) = parse_header_stats(&null_payload);
        assert_eq!(null_data_size, 28);
        assert!(null_min_ldt > DELETION_TIME_EPOCH + 1000);
    }
}
