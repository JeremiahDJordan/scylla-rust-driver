//! CEP-57 trie native protocol (`TRIE_FORMAT=1`): OSS50 byte-comparable codec, on-disk trie
//! cursor and writer, and zero-copy `TRIE_ROWS` decoder.

pub mod byte_comparable;
pub mod on_disk_trie;
pub mod vint;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;

use crate::frame::response::result::{ColumnSpec, ColumnType};

use self::byte_comparable::{
    ClusteringComponent, EXCLUDED, Peekable, decode_cell_path, decode_clustering,
    decode_decorated_key_raw_pk, decode_unsigned_varint, unpack_partition_key,
};
use self::on_disk_trie::OnDiskTrieCursor;
use self::vint::read_unsigned_vint;

pub const TRIE_FORMAT_OPTION: &str = "TRIE_FORMAT";
pub const TRIE_FORMAT_VERSION_1: &str = "1";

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
pub const SEGMENT_FLAG_HAS_COLUMN_REMAP: u8 = 1 << 4;
pub const SEGMENT_FLAGS_KNOWN: u8 = SEGMENT_FLAG_SINGLE_PARTITION
    | SEGMENT_FLAG_REVERSED
    | SEGMENT_FLAG_HAS_STATIC_ROW
    | SEGMENT_FLAG_HAS_ROW_ORDER
    | SEGMENT_FLAG_HAS_COLUMN_REMAP;

const TYPE_LIVENESS: u8 = 4;
#[cfg(test)]
const TYPE_COMPLEX_MARKER: u8 = 5;
const TYPE_PARTITION_MARKER: u8 = 6;
const TYPE_EMPTY_LIVENESS: u8 = 8;
const TYPE_CELL: u8 = 9;
const TYPE_PARTITION_DATA: u8 = 10;

const CELL_IS_DELETED: u8 = 0x01;
const CELL_IS_EXPIRING: u8 = 0x02;

type ComplexCellsMap = HashMap<usize, Vec<(Vec<u8>, (usize, usize))>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionSlot {
    pub source_kind: u8,
    /// Component position for `SOURCE_PK_COMP` and `SOURCE_CK_COMP`; 0 for static and regular slots.
    pub index: usize,
    pub complex_kind: u8,
    pub cell_path_type: Option<ColumnType<'static>>,
}

impl ProjectionSlot {
    #[inline]
    pub fn is_key_component(&self) -> bool {
        self.source_kind == SOURCE_PK_COMP || self.source_kind == SOURCE_CK_COMP
    }

    #[inline]
    pub fn is_static(&self) -> bool {
        self.source_kind == SOURCE_STATIC_SIMPLE || self.source_kind == SOURCE_STATIC_COMPLEX
    }

    #[inline]
    pub fn is_regular(&self) -> bool {
        self.source_kind == SOURCE_REGULAR_SIMPLE || self.source_kind == SOURCE_REGULAR_COMPLEX
    }
}

/// Table and projection layout of a `TRIE_ROWS` result, sent with its result metadata and
/// cached with it on the prepared statement for `SKIP_METADATA` executions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrieLayoutDescriptor {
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
    /// `(trieColId, resultSlot)` pairs of the static columns, set with `SEGMENT_FLAG_HAS_COLUMN_REMAP`.
    /// Without it the `j`-th static slot of the layout reads static trie column `j`.
    pub static_column_map: Vec<(usize, usize)>,
    /// `(trieColId, resultSlot)` pairs of the regular columns, set with `SEGMENT_FLAG_HAS_COLUMN_REMAP`.
    /// Without it the `j`-th regular slot of the layout reads regular trie column `j`.
    pub regular_column_map: Vec<(usize, usize)>,
    /// The live trie, whose root node ends the buffer.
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

    #[inline]
    pub fn has_column_remap(&self) -> bool {
        (self.segment_flags & SEGMENT_FLAG_HAS_COLUMN_REMAP) != 0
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

/// Owned backing storage for a `RESULT::TRIE_ROWS (0x40)` response.
#[derive(Debug)]
pub struct TrieRowsStorage {
    pub layout: Arc<TrieLayoutDescriptor>,
    pub segments: Vec<TrieSegment>,
    pub total_row_count: usize,
    decoded: OnceLock<Result<DecodedTrieIndex, String>>,
}

impl TrieRowsStorage {
    pub fn new(layout: Arc<TrieLayoutDescriptor>, segments: Vec<TrieSegment>) -> Self {
        Self::try_new(layout, segments).expect("TrieRowsStorage total row count overflow")
    }

    pub fn try_new(
        layout: Arc<TrieLayoutDescriptor>,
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
        if seg.segment_row_count == 0 {
            return Err("TRIE_ROWS segment must contain at least one row".to_string());
        }
        if seg.live_trie_bytes.is_empty() {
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

/// The trie columns a segment's projection slots read.
struct SegmentColumns<'l> {
    /// Trie column id read by each projection slot, `None` for key slots and unmapped slots.
    slot_trie_col: Vec<Option<usize>>,
    /// Mapped static trie column ids, with the cell path type of complex columns.
    static_cols: HashMap<usize, Option<&'l ColumnType<'static>>>,
    /// Mapped regular trie column ids, with the cell path type of complex columns.
    regular_cols: HashMap<usize, Option<&'l ColumnType<'static>>>,
}

impl<'l> SegmentColumns<'l> {
    fn bind(layout: &'l TrieLayoutDescriptor, seg: &TrieSegment) -> Result<Self, String> {
        let slots = &layout.projection_slots;
        let mut slot_trie_col = vec![None; slots.len()];
        if seg.has_column_remap() {
            for (map, is_static) in [
                (&seg.static_column_map, true),
                (&seg.regular_column_map, false),
            ] {
                for &(trie_col, slot_idx) in map {
                    let slot = slots.get(slot_idx).ok_or_else(|| {
                        format!("TRIE_ROWS column remap slot {slot_idx} out of range")
                    })?;
                    if (is_static && !slot.is_static()) || (!is_static && !slot.is_regular()) {
                        return Err(format!(
                            "TRIE_ROWS {} column remap targets slot {slot_idx} of source kind {}",
                            if is_static { "static" } else { "regular" },
                            slot.source_kind
                        ));
                    }
                    if slot_trie_col[slot_idx].replace(trie_col).is_some() {
                        return Err(format!("TRIE_ROWS column remap maps slot {slot_idx} twice"));
                    }
                }
            }
        } else {
            let (mut static_ordinal, mut regular_ordinal) = (0, 0);
            for (slot, trie_col) in slots.iter().zip(slot_trie_col.iter_mut()) {
                if slot.is_static() {
                    *trie_col = Some(static_ordinal);
                    static_ordinal += 1;
                } else if slot.is_regular() {
                    *trie_col = Some(regular_ordinal);
                    regular_ordinal += 1;
                }
            }
        }

        let mut static_cols = HashMap::new();
        let mut regular_cols = HashMap::new();
        for (slot, trie_col) in slots.iter().zip(&slot_trie_col) {
            let Some(trie_col) = *trie_col else {
                continue;
            };
            let cols = if slot.is_static() {
                &mut static_cols
            } else {
                &mut regular_cols
            };
            cols.insert(trie_col, slot.cell_path_type.as_ref());
        }
        Ok(Self {
            slot_trie_col,
            static_cols,
            regular_cols,
        })
    }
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
    let root_pos = buf.len();
    let is_reversed_single = seg.is_single_partition() && seg.is_reversed();
    let columns = SegmentColumns::bind(layout, seg)?;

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
                        &columns,
                        seg_idx,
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
                    &columns.slot_trie_col,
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
                                &columns,
                                seg_idx,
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
                        &columns,
                        seg_idx,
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
                &columns.slot_trie_col,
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
            &columns.slot_trie_col,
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
    columns: &SegmentColumns<'_>,
    seg_idx: u32,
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
    let trie_col_id = usize::try_from(decode_unsigned_varint(&mut peek)?)
        .map_err(|_| "TRIE_ROWS trie column id out of range".to_string())?;
    let mapped = if is_static {
        &columns.static_cols
    } else {
        &columns.regular_cols
    };
    let Some(&path_type) = mapped.get(&trie_col_id) else {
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
            trie_col_id,
            TrieCellRef::LiveTrie {
                seg_idx,
                start: start_u32,
                len: len_u32,
            },
        );
    } else {
        let Some(pt) = path_type else {
            return Ok(());
        };
        let mut cell_path_bytes = Vec::new();
        decode_cell_path(pt, &mut peek, &mut cell_path_bytes)?;
        complex_map
            .entry(trie_col_id)
            .or_default()
            .push((cell_path_bytes, (val_start, val_len)));
    }
    Ok(())
}

#[expect(clippy::too_many_arguments)]
fn emit_row(
    layout: &TrieLayoutDescriptor,
    slot_trie_col: &[Option<usize>],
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
        let trie_col = slot_trie_col[slot_idx];
        let cell_ref = match (slot.source_kind, trie_col) {
            (SOURCE_PK_COMP, _) => pk_refs
                .get(slot.index)
                .copied()
                .unwrap_or(TrieCellRef::Null),
            (SOURCE_CK_COMP, _) if !static_only => ck_refs
                .get(slot.index)
                .copied()
                .unwrap_or(TrieCellRef::Null),
            (SOURCE_STATIC_SIMPLE, Some(tc)) => {
                static_simple.get(&tc).copied().unwrap_or(TrieCellRef::Null)
            }
            (SOURCE_STATIC_COMPLEX, Some(tc)) => {
                if let Some(&cached) = static_complex_cached.get(&tc) {
                    cached
                } else if let Some(c) = static_complex.get(&tc) {
                    let assembled =
                        assemble_complex(slot.complex_kind, c, buf, specs.get(slot_idx), arena)?;
                    static_complex_cached.insert(tc, assembled);
                    assembled
                } else {
                    TrieCellRef::Null
                }
            }
            (SOURCE_REGULAR_SIMPLE, Some(tc)) if !static_only => {
                row_simple.get(&tc).copied().unwrap_or(TrieCellRef::Null)
            }
            (SOURCE_REGULAR_COMPLEX, Some(tc)) if !static_only => match row_complex.get(&tc) {
                Some(c) => assemble_complex(slot.complex_kind, c, buf, specs.get(slot_idx), arena)?,
                None => TrieCellRef::Null,
            },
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

#[cfg(test)]
mod tests {
    use super::byte_comparable::{encode_cell_path, encode_clustering, encode_unsigned_varint};
    use super::on_disk_trie::{TrieWriteEntry, write_deletion_aware_trie};
    use super::*;
    use crate::frame::response::result::{CollectionType, NativeType, TableSpec, UserDefinedType};
    use std::borrow::Cow;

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

    fn live_cell(value: &[u8]) -> Vec<u8> {
        // Flags 0 and a zero timestamp delta.
        let mut cell = vec![TYPE_CELL, 0, 0];
        cell.extend_from_slice(value);
        cell
    }

    fn entry(key: Vec<u8>, payload: Vec<u8>) -> TrieWriteEntry {
        TrieWriteEntry {
            key,
            descent_payload: Some(payload),
            ascent_payload: None,
        }
    }

    fn slot(source_kind: u8, index: usize) -> ProjectionSlot {
        ProjectionSlot {
            source_kind,
            index,
            complex_kind: COMPLEX_NONE,
            cell_path_type: None,
        }
    }

    fn int_ck_layout(projection_slots: Vec<ProjectionSlot>) -> TrieLayoutDescriptor {
        TrieLayoutDescriptor {
            partitioner_id: byte_comparable::PARTITIONER_MURMUR3,
            partition_key_types: vec![ColumnType::Native(NativeType::Int)],
            clustering_components: vec![ClusteringComponent {
                base_type: ColumnType::Native(NativeType::Int),
                reversed: false,
            }],
            projection_slots,
        }
    }

    fn int_specs(count: usize) -> Vec<ColumnSpec<'static>> {
        (0..count)
            .map(|i| {
                ColumnSpec::owned(
                    format!("c{i}"),
                    ColumnType::Native(NativeType::Int),
                    TableSpec::borrowed("ks", "t"),
                )
            })
            .collect()
    }

    /// Single-partition live trie of `(pk int, ck int, s0 int static, s1 int static, v0 int,
    /// v1 int, PRIMARY KEY (pk, ck))`: static trie column `j` holds `100 + j`, and regular trie
    /// column `j` of row `ck` holds `ck * 10 + j`.
    fn static_and_regular_trie(cks: &[i32]) -> Bytes {
        let mut live = vec![
            entry(Vec::new(), vec![TYPE_PARTITION_MARKER]),
            entry(vec![EXCLUDED], vec![TYPE_EMPTY_LIVENESS]),
        ];
        for j in 0..2 {
            let mut key = vec![EXCLUDED];
            encode_unsigned_varint(j, &mut key);
            live.push(entry(key, live_cell(&(100 + j as i32).to_be_bytes())));
        }
        let cks_layout = int_ck_layout(Vec::new()).clustering_components;
        for &ck in cks {
            let row_key = encode_clustering(&cks_layout, &[Some(&ck.to_be_bytes())]).unwrap();
            live.push(entry(row_key.clone(), vec![TYPE_EMPTY_LIVENESS]));
            for j in 0..2 {
                let mut key = row_key.clone();
                encode_unsigned_varint(j, &mut key);
                live.push(entry(key, live_cell(&(ck * 10 + j as i32).to_be_bytes())));
            }
        }
        Bytes::from(write_deletion_aware_trie(&live, &[]))
    }

    /// Static and regular `(trieColId, resultSlot)` pairs.
    type ColumnRemap = (Vec<(usize, usize)>, Vec<(usize, usize)>);

    /// Decodes a single-partition segment of `static_and_regular_trie(cks)` for `pk = 7` into
    /// rows of `i32` cells.
    fn decode_int_rows(
        layout: TrieLayoutDescriptor,
        cks: &[i32],
        column_remap: Option<ColumnRemap>,
    ) -> Result<Vec<Vec<Option<i32>>>, String> {
        let slot_count = layout.projection_slots.len();
        let mut flags = SEGMENT_FLAG_SINGLE_PARTITION | SEGMENT_FLAG_HAS_STATIC_ROW;
        let (static_column_map, regular_column_map) = match column_remap {
            Some(maps) => {
                flags |= SEGMENT_FLAG_HAS_COLUMN_REMAP;
                maps
            }
            None => (Vec::new(), Vec::new()),
        };
        let seg = TrieSegment {
            segment_flags: flags,
            segment_row_count: cks.len(),
            single_partition_key: Some(Bytes::copy_from_slice(&7i32.to_be_bytes())),
            static_column_map,
            regular_column_map,
            live_trie_bytes: static_and_regular_trie(cks),
            row_order: None,
        };
        let storage = TrieRowsStorage::new(Arc::new(layout), vec![seg]);
        let decoded = storage.ensure_decoded(&int_specs(slot_count))?;
        Ok(decoded
            .cells
            .chunks(slot_count)
            .map(|row| {
                row.iter()
                    .map(|&c| {
                        storage
                            .resolve_cell(decoded, c)
                            .map(|b| i32::from_be_bytes(b.try_into().unwrap()))
                    })
                    .collect()
            })
            .collect())
    }

    #[test]
    fn identity_column_mapping_reads_jth_static_and_regular_slots() {
        let layout = int_ck_layout(vec![
            slot(SOURCE_PK_COMP, 0),
            slot(SOURCE_CK_COMP, 0),
            slot(SOURCE_REGULAR_SIMPLE, 0),
            slot(SOURCE_STATIC_SIMPLE, 0),
            slot(SOURCE_REGULAR_SIMPLE, 0),
            slot(SOURCE_STATIC_SIMPLE, 0),
        ]);
        assert_eq!(
            decode_int_rows(layout, &[1, 2], None).unwrap(),
            vec![
                vec![Some(7), Some(1), Some(10), Some(100), Some(11), Some(101)],
                vec![Some(7), Some(2), Some(20), Some(100), Some(21), Some(101)],
            ]
        );
    }

    #[test]
    fn identity_column_mapping_ignores_trie_columns_without_slot() {
        let layout = int_ck_layout(vec![
            slot(SOURCE_CK_COMP, 0),
            slot(SOURCE_REGULAR_SIMPLE, 0),
        ]);
        assert_eq!(
            decode_int_rows(layout, &[3], None).unwrap(),
            vec![vec![Some(3), Some(30)]]
        );
    }

    #[test]
    fn column_remap_maps_duplicate_and_subset_projections() {
        // SELECT v1, pk, v1, s1, v0 where the trie holds v0 and v1, s0 and s1.
        let layout = int_ck_layout(vec![
            slot(SOURCE_REGULAR_SIMPLE, 0),
            slot(SOURCE_PK_COMP, 0),
            slot(SOURCE_REGULAR_SIMPLE, 0),
            slot(SOURCE_STATIC_SIMPLE, 0),
            slot(SOURCE_REGULAR_SIMPLE, 0),
        ]);
        let static_map = vec![(1, 3)];
        let regular_map = vec![(1, 0), (1, 2), (0, 4)];
        assert_eq!(
            decode_int_rows(layout, &[1, 2], Some((static_map, regular_map))).unwrap(),
            vec![
                vec![Some(11), Some(7), Some(11), Some(101), Some(10)],
                vec![Some(21), Some(7), Some(21), Some(101), Some(20)],
            ]
        );
    }

    #[test]
    fn column_remap_leaves_unmapped_slots_null() {
        let layout = int_ck_layout(vec![
            slot(SOURCE_STATIC_SIMPLE, 0),
            slot(SOURCE_REGULAR_SIMPLE, 0),
            slot(SOURCE_REGULAR_SIMPLE, 0),
        ]);
        assert_eq!(
            decode_int_rows(layout, &[4], Some((Vec::new(), vec![(0, 2)]))).unwrap(),
            vec![vec![None, None, Some(40)]]
        );
    }

    #[test]
    fn column_remap_rejects_slot_of_other_column_kind() {
        let layout = int_ck_layout(vec![
            slot(SOURCE_STATIC_SIMPLE, 0),
            slot(SOURCE_REGULAR_SIMPLE, 0),
        ]);
        let err =
            decode_int_rows(layout.clone(), &[1], Some((vec![(0, 1)], Vec::new()))).unwrap_err();
        assert!(err.contains("static column remap targets slot 1"), "{err}");
        let err = decode_int_rows(layout, &[1], Some((Vec::new(), vec![(0, 0)]))).unwrap_err();
        assert!(err.contains("regular column remap targets slot 0"), "{err}");
    }

    #[test]
    fn round_trips_reversed_trie_rows_with_static_and_zero_copy_slices() {
        let layout = int_ck_layout(vec![
            slot(SOURCE_PK_COMP, 0),
            slot(SOURCE_CK_COMP, 0),
            slot(SOURCE_STATIC_SIMPLE, 0),
            slot(SOURCE_REGULAR_SIMPLE, 0),
        ]);

        let mut live = vec![
            entry(Vec::new(), vec![TYPE_PARTITION_MARKER]),
            entry(vec![EXCLUDED], vec![TYPE_EMPTY_LIVENESS]),
        ];
        let mut st_col_key = vec![EXCLUDED];
        encode_unsigned_varint(0, &mut st_col_key);
        live.push(entry(st_col_key, live_cell(b"st")));

        for ck in [1i32, 2i32] {
            let ck_bytes = ck.to_be_bytes();
            let ck_key =
                encode_clustering(&layout.clustering_components, &[Some(&ck_bytes)]).unwrap();
            live.push(entry(ck_key.clone(), vec![TYPE_EMPTY_LIVENESS]));
            let mut c_key = ck_key;
            encode_unsigned_varint(0, &mut c_key);
            live.push(entry(c_key, live_cell(&(ck * 100).to_be_bytes())));
        }

        let seg = TrieSegment {
            segment_flags: SEGMENT_FLAG_SINGLE_PARTITION
                | SEGMENT_FLAG_REVERSED
                | SEGMENT_FLAG_HAS_STATIC_ROW,
            segment_row_count: 2,
            single_partition_key: Some(Bytes::copy_from_slice(&7i32.to_be_bytes())),
            static_column_map: Vec::new(),
            regular_column_map: Vec::new(),
            live_trie_bytes: Bytes::from(write_deletion_aware_trie(&live, &[])),
            row_order: None,
        };
        let storage = TrieRowsStorage::new(Arc::new(layout), vec![seg]);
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
        // Scalar cells borrow from live_trie_bytes.
        assert!(matches!(decoded.cells[3], TrieCellRef::LiveTrie { .. }));
    }

    #[test]
    fn preserves_ascending_complex_order_on_reversed_trie_rows() {
        let layout = int_ck_layout(vec![
            slot(SOURCE_PK_COMP, 0),
            ProjectionSlot {
                source_kind: SOURCE_REGULAR_COMPLEX,
                index: 0,
                complex_kind: COMPLEX_LIST,
                cell_path_type: Some(ColumnType::Native(NativeType::Int)),
            },
        ]);
        let ck_key =
            encode_clustering(&layout.clustering_components, &[Some(&1i32.to_be_bytes())]).unwrap();
        let mut col_key = ck_key.clone();
        encode_unsigned_varint(0, &mut col_key);
        let mut live = vec![
            entry(Vec::new(), vec![TYPE_PARTITION_MARKER]),
            entry(ck_key, vec![TYPE_EMPTY_LIVENESS]),
            entry(col_key.clone(), vec![TYPE_COMPLEX_MARKER]),
        ];
        for (i, label) in [(1i32, b"a"), (2i32, b"b"), (3i32, b"c")] {
            let mut k = col_key.clone();
            k.extend_from_slice(
                &encode_cell_path(&ColumnType::Native(NativeType::Int), &i.to_be_bytes()).unwrap(),
            );
            live.push(entry(k, live_cell(label)));
        }
        let seg = TrieSegment {
            segment_flags: SEGMENT_FLAG_SINGLE_PARTITION | SEGMENT_FLAG_REVERSED,
            segment_row_count: 1,
            single_partition_key: Some(Bytes::copy_from_slice(&7i32.to_be_bytes())),
            static_column_map: Vec::new(),
            regular_column_map: Vec::new(),
            live_trie_bytes: Bytes::from(write_deletion_aware_trie(&live, &[])),
            row_order: None,
        };
        let storage = TrieRowsStorage::new(Arc::new(layout), vec![seg]);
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
        let mut expected = Vec::new();
        expected.extend_from_slice(&3i32.to_be_bytes());
        for s in [b"a", b"b", b"c"] {
            expected.extend_from_slice(&1i32.to_be_bytes());
            expected.extend_from_slice(s);
        }
        assert_eq!(list_bytes, expected.as_slice());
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
}
