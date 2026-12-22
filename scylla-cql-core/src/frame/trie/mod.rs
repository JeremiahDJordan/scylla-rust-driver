//! `TRIE_ROWS` results (CEP-57, `TRIE_FORMAT=1`), whose rows are in byte-comparable tries.

mod byte_comparable;
mod on_disk_trie;

use std::ops::Range;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use thiserror::Error;

use self::byte_comparable::{
    EXCLUDED, Reader, decode_cell_path, decode_clustering_component, decode_decorated_key,
    decode_unsigned_varint, split_partition_key,
};
use self::on_disk_trie::{Payload, TrieCursor};
use crate::frame::response::result::{ColumnSpec, ColumnType};
use crate::frame::types::unsigned_vint_decode;

pub use self::byte_comparable::Partitioner;

// The first bytes of payloads.
const COMPLEX_COLUMN: u8 = 0x05;
const PARTITION: u8 = 0x06;
const EMPTY_LIVENESS: u8 = 0x08;
const PARTITION_DATA: u8 = 0x0A;
/// The liveness of a row, with flags in the bits below this one.
const LIVENESS: u8 = 0x20;
/// A cell, with flags in the bits below this one.
const CELL: u8 = 0x40;
const LAST_CELL: u8 = 0x5F;
/// All cells of a complex column, see [`PackedCells`].
const PACKED_CELLS: u8 = 0x80;

const CELL_IS_DELETED: u8 = 0x01;
const CELL_IS_EXPIRING: u8 = 0x02;
/// The timestamp follows, and the expiration time and the TTL if the cell expires. Without this flag
/// the cell has the times of its row or of the segment.
const CELL_HAS_TIMES: u8 = 0x04;
/// Set in the header of the first packed cell if it is that of all cells and the others have none.
const CELL_HAS_COMMON_HEADER: u8 = 0x10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusteringComponent {
    pub base_type: ColumnType<'static>,
    pub reversed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComplexKind {
    Map,
    Set,
    List,
    UserDefinedType,
}

/// A column with a cell for each of its elements or fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplexColumn {
    pub kind: ComplexKind,
    /// The type of the path of the cells: the key of a map, the element of a set, the timeuuid of a
    /// list element, or the index of a field as a smallint.
    pub cell_path_type: ColumnType<'static>,
}

/// Where the value of a result column comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectionSlot {
    /// A component of the partition key.
    PartitionKey(usize),
    /// A component of the clustering key.
    ClusteringKey(usize),
    Static(Option<ComplexColumn>),
    Regular(Option<ComplexColumn>),
}

/// Table and projection layout of a `TRIE_ROWS` result, sent with its result metadata and
/// cached with it on the prepared statement for `SKIP_METADATA` executions.
///
/// The indexes in `projection_slots` are those of existing components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrieLayoutDescriptor {
    pub partitioner: Partitioner,
    pub partition_key_types: Vec<ColumnType<'static>>,
    pub clustering_components: Vec<ClusteringComponent>,
    pub projection_slots: Vec<ProjectionSlot>,
}

/// The projection slots that the static and regular columns of a trie are read into, as pairs of the
/// index of the column in the trie and the slot.
#[derive(Debug, Clone)]
pub struct ColumnMap {
    pub statics: Vec<(usize, usize)>,
    pub regulars: Vec<(usize, usize)>,
}

#[derive(Debug, Clone)]
pub struct TrieSegment {
    pub row_count: usize,
    /// The key of the only partition, which is then not in the trie.
    pub partition_key: Option<Bytes>,
    /// Whether the rows of the only partition are in descending order.
    pub is_reversed: bool,
    /// Without a map, the `j`-th static or regular slot of the layout has the static or regular
    /// column `j` of the trie.
    pub column_map: Option<ColumnMap>,
    /// The trie, whose root node ends the buffer.
    pub trie: Bytes,
    /// The index in the trie of each row of the result, a permutation of `0..row_count`. Only the
    /// segment of a response with a single one can have it.
    pub row_order: Option<Vec<usize>>,
}

/// Reference to the serialized value of a column of a row.
#[derive(Debug, Clone, Copy)]
enum TrieCellRef {
    Null,
    /// A value in the trie of a segment.
    Trie {
        segment: u32,
        start: u32,
        len: u32,
    },
    /// A key component or complex column that was decoded into the arena.
    Arena {
        start: u32,
        len: u32,
    },
}

/// The trie of a `TRIE_ROWS` response is malformed.
#[derive(Debug, Clone, Error)]
#[error("Failed to decode the rows of a TRIE_ROWS result: {0}")]
pub struct TrieRowsDecodingError(String);

#[derive(Debug)]
struct DecodedRows {
    arena: Bytes,
    /// The values of the columns of all rows, row by row.
    cells: Vec<TrieCellRef>,
}

/// The segments of a `TRIE_ROWS` response, and its rows once they are decoded.
#[derive(Debug)]
pub struct TrieRowsStorage {
    layout: Arc<TrieLayoutDescriptor>,
    segments: Vec<TrieSegment>,
    row_count: usize,
    decoded: OnceLock<Result<DecodedRows, TrieRowsDecodingError>>,
}

/// A decoded row, whose values borrow from the response.
// `ColumnIterator` has either this or a `FrameSlice`. If this was larger, it would slow down
// reading serialized rows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TrieRow<'frame> {
    segments: &'frame Vec<TrieSegment>,
    rows: &'frame DecodedRows,
    /// The index of the first column of the row in the cells of all rows.
    first_cell: usize,
}

impl TrieRowsStorage {
    pub fn new(
        layout: Arc<TrieLayoutDescriptor>,
        segments: Vec<TrieSegment>,
    ) -> Result<Self, String> {
        let row_count = segments
            .iter()
            .try_fold(0usize, |sum, segment| sum.checked_add(segment.row_count))
            .ok_or_else(|| "Too many rows".to_string())?;
        Ok(Self {
            layout,
            segments,
            row_count,
            decoded: OnceLock::new(),
        })
    }

    #[inline]
    pub fn layout(&self) -> &Arc<TrieLayoutDescriptor> {
        &self.layout
    }

    #[inline]
    pub fn row_count(&self) -> usize {
        self.row_count
    }

    /// Returns the serialized size of the tries.
    pub fn bytes_size(&self) -> usize {
        self.segments.iter().map(|s| s.trie.len()).sum()
    }

    /// Returns a row with the columns `specs`. The first call decodes all rows, and any call fails
    /// if that did.
    ///
    /// # Panics
    ///
    /// If the number of `specs` is not that of the projection slots. If `row` is not less than
    /// `row_count`, this panics if the rows have an order of their own, and otherwise reading a
    /// column of the row does.
    pub(crate) fn row(
        &self,
        specs: &[ColumnSpec<'_>],
        row: usize,
    ) -> Result<TrieRow<'_>, TrieRowsDecodingError> {
        let decoded = self
            .decoded
            .get_or_init(|| {
                decode_segments(&self.layout, &self.segments, specs).map_err(TrieRowsDecodingError)
            })
            .as_ref()
            .map_err(Clone::clone)?;
        let row = match self.segments.as_slice() {
            [
                TrieSegment {
                    row_order: Some(order),
                    ..
                },
            ] => order[row],
            _ => row,
        };
        let columns = self.layout.projection_slots.len();
        assert_eq!(specs.len(), columns);
        Ok(TrieRow {
            segments: &self.segments,
            rows: decoded,
            first_cell: row * columns,
        })
    }
}

impl<'frame> TrieRow<'frame> {
    /// Returns the serialized value of a column and the buffer it is in, or `None` if it is null.
    #[inline]
    pub(crate) fn column(&self, index: usize) -> Option<(&'frame Bytes, &'frame [u8])> {
        let (buf, start, len) = match self.rows.cells[self.first_cell + index] {
            TrieCellRef::Null => return None,
            TrieCellRef::Trie {
                segment,
                start,
                len,
            } => (&self.segments[segment as usize].trie, start, len),
            TrieCellRef::Arena { start, len } => (&self.rows.arena, start, len),
        };
        Some((buf, &buf[start as usize..][..len as usize]))
    }
}

fn offset(position: usize) -> Result<u32, String> {
    u32::try_from(position).map_err(|_| "TRIE_ROWS response too large".to_string())
}

/// Returns a reference to the bytes of `arena` from `start` to its end.
fn arena_ref(arena: &[u8], start: usize) -> Result<TrieCellRef, String> {
    Ok(TrieCellRef::Arena {
        start: offset(start)?,
        len: offset(arena.len() - start)?,
    })
}

fn decode_segments(
    layout: &TrieLayoutDescriptor,
    segments: &[TrieSegment],
    specs: &[ColumnSpec<'_>],
) -> Result<DecodedRows, String> {
    let columns = layout.projection_slots.len();
    if specs.len() != columns {
        return Err(format!(
            "TRIE_ROWS layout has {columns} projection slots for {} result columns",
            specs.len()
        ));
    }
    let mut arena = Vec::new();
    let mut cells = Vec::new();
    for (i, segment) in segments.iter().enumerate() {
        SegmentReader::new(layout, specs, offset(i)?, segment).read_rows(&mut cells, &mut arena)?;
    }
    Ok(DecodedRows {
        arena: Bytes::from(arena),
        cells,
    })
}

impl ColumnMap {
    /// Maps the static and regular columns of a trie to the slots in the order of these.
    fn identity(slots: &[ProjectionSlot]) -> Self {
        let mut map = Self {
            statics: Vec::new(),
            regulars: Vec::new(),
        };
        for (i, slot) in slots.iter().enumerate() {
            let columns = match slot {
                ProjectionSlot::Static(_) => &mut map.statics,
                ProjectionSlot::Regular(_) => &mut map.regulars,
                ProjectionSlot::PartitionKey(_) | ProjectionSlot::ClusteringKey(_) => continue,
            };
            columns.push((columns.len(), i));
        }
        map
    }
}

/// Returns the pairs of `columns`, which is sorted, that have the index `column` in the trie.
#[inline]
fn slots_of(columns: &[(usize, usize)], column: usize) -> &[(usize, usize)] {
    let columns = &columns[columns.partition_point(|&(c, _)| c < column)..];
    let count = columns.iter().take_while(|&&(c, _)| c == column).count();
    &columns[..count]
}

/// A cell of a complex column that has a payload of its own.
struct ComplexCell {
    /// Range of the serialized cell path in `SegmentReader::complex_paths`.
    path: Range<usize>,
    /// Range of the value in the trie.
    value: Range<usize>,
}

struct SegmentReader<'a> {
    layout: &'a TrieLayoutDescriptor,
    specs: &'a [ColumnSpec<'a>],
    index: u32,
    segment: &'a TrieSegment,
    /// The number of rows that were read.
    row_count: usize,
    columns: ColumnMap,
    /// The index in the trie of the column whose cells are in `complex_cells`.
    complex_column: usize,
    complex_cells: Vec<ComplexCell>,
    complex_paths: Vec<u8>,
}

impl<'a> SegmentReader<'a> {
    fn new(
        layout: &'a TrieLayoutDescriptor,
        specs: &'a [ColumnSpec<'a>],
        index: u32,
        segment: &'a TrieSegment,
    ) -> Self {
        let mut columns = match &segment.column_map {
            Some(map) => map.clone(),
            None => ColumnMap::identity(&layout.projection_slots),
        };
        columns.statics.sort_unstable();
        columns.regulars.sort_unstable();
        Self {
            layout,
            specs,
            index,
            segment,
            row_count: 0,
            columns,
            complex_column: 0,
            complex_cells: Vec::new(),
            complex_paths: Vec::new(),
        }
    }

    /// Appends the columns of all rows to `cells`.
    fn read_rows(
        &mut self,
        cells: &mut Vec<TrieCellRef>,
        arena: &mut Vec<u8>,
    ) -> Result<(), String> {
        if self.segment.trie.is_empty() {
            return self.check_row_count();
        }
        let is_reversed = self.segment.is_reversed;
        // The key and static columns of the partition and the clustering of its last row, which each
        // row starts from.
        let mut partition = vec![TrieCellRef::Null; self.layout.projection_slots.len()];
        let mut has_static_cells = false;
        let mut has_rows = false;
        // The length of the partition key in the path of the cursor, if it is in a partition.
        let mut key_end = None;
        let mut key = Vec::new();
        // The clustering components of the last row, and where each ends in the path of the cursor.
        let mut clustering: Vec<(TrieCellRef, usize)> =
            Vec::with_capacity(self.layout.clustering_components.len());

        if let Some(key) = &self.segment.partition_key {
            self.set_partition_key(key, &mut partition, arena)?;
            key_end = Some(0);
            if is_reversed {
                // The static row comes last in descending order, but all rows have its values.
                has_static_cells = self.read_first_static_row(&mut partition, arena)?;
            }
        }

        let mut cursor = TrieCursor::new(&self.segment.trie, is_reversed);
        let mut next = cursor.next_payload()?;
        while let Some(payload) = next {
            match payload.header {
                PARTITION | PARTITION_DATA => {
                    if self.segment.partition_key.is_none() {
                        if has_static_cells && !has_rows {
                            self.add_row(&partition, cells)?;
                        }
                        key.clear();
                        let mut path = Reader::new(cursor.path());
                        decode_decorated_key(self.layout.partitioner, &mut path, &mut key)?;
                        key_end = Some(path.pos());
                        partition.fill(TrieCellRef::Null);
                        self.set_partition_key(&key, &mut partition, arena)?;
                        has_static_cells = false;
                        has_rows = false;
                        clustering.clear();
                        cursor.mark_path();
                    }
                    next = cursor.next_payload()?;
                }
                EMPTY_LIVENESS | LIVENESS..CELL => {
                    let unchanged = cursor.unchanged_path_len();
                    let Some(key_end) = key_end.filter(|&end| end <= unchanged) else {
                        return Err("TRIE_ROWS row outside of a partition".to_string());
                    };
                    cursor.mark_path();

                    if cursor.path().get(key_end) == Some(&EXCLUDED) {
                        clustering.clear();
                        if is_reversed {
                            next = Self::skip_row(&mut cursor, key_end + 1)?;
                        } else {
                            (next, has_static_cells) = self.read_cells(
                                &mut cursor,
                                key_end + 1,
                                true,
                                &mut partition,
                                arena,
                            )?;
                        }
                        continue;
                    }

                    // A component is the same as in the last row if its bytes are, and the separator
                    // after them, which could also be part of an escaped value.
                    let reused = clustering
                        .iter()
                        .take_while(|&&(_, end)| end < unchanged)
                        .count();
                    clustering.truncate(reused);
                    let start = clustering.last().map_or(key_end, |&(_, end)| end);
                    let mut path = Reader::new(&cursor.path()[start..]);
                    for component in &self.layout.clustering_components[reused..] {
                        let value_start = arena.len();
                        let value = if decode_clustering_component(component, &mut path, arena)? {
                            arena_ref(arena, value_start)?
                        } else {
                            TrieCellRef::Null
                        };
                        clustering.push((value, start + path.pos()));
                    }
                    path.expect_end()?;
                    let row_end = start + path.pos();
                    for (i, slot) in self.layout.projection_slots.iter().enumerate() {
                        if let ProjectionSlot::ClusteringKey(component) = slot {
                            partition[i] = clustering[*component].0;
                        }
                    }

                    let row = cells.len();
                    self.add_row(&partition, cells)?;
                    (next, _) =
                        self.read_cells(&mut cursor, row_end, false, &mut cells[row..], arena)?;
                    has_rows = true;
                }
                header => {
                    return Err(format!(
                        "Unexpected TRIE_ROWS payload 0x{header:02x} outside of a row"
                    ));
                }
            }
        }
        if has_static_cells && !has_rows {
            self.add_row(&partition, cells)?;
        }
        self.check_row_count()
    }

    fn add_row(&mut self, row: &[TrieCellRef], cells: &mut Vec<TrieCellRef>) -> Result<(), String> {
        if self.row_count == self.segment.row_count {
            return Err(format!(
                "TRIE_ROWS segment of {} rows has more rows in its trie",
                self.segment.row_count
            ));
        }
        self.row_count += 1;
        cells.extend_from_slice(row);
        Ok(())
    }

    fn check_row_count(&self) -> Result<(), String> {
        if self.row_count != self.segment.row_count {
            return Err(format!(
                "TRIE_ROWS segment of {} rows has {} rows in its trie",
                self.segment.row_count, self.row_count
            ));
        }
        Ok(())
    }

    fn set_partition_key(
        &self,
        key: &[u8],
        partition: &mut [TrieCellRef],
        arena: &mut Vec<u8>,
    ) -> Result<(), String> {
        let components = split_partition_key(key, self.layout.partition_key_types.len())?;
        for (i, slot) in self.layout.projection_slots.iter().enumerate() {
            if let ProjectionSlot::PartitionKey(component) = slot {
                let start = arena.len();
                arena.extend_from_slice(components[*component]);
                partition[i] = arena_ref(arena, start)?;
            }
        }
        Ok(())
    }

    /// Reads the static row of the only partition, which comes first in ascending order. Returns
    /// whether it has cells.
    fn read_first_static_row(
        &mut self,
        partition: &mut [TrieCellRef],
        arena: &mut Vec<u8>,
    ) -> Result<bool, String> {
        let mut cursor = TrieCursor::new(&self.segment.trie, false);
        while cursor.next_payload()?.is_some() {
            if let Some(&first) = cursor.path().first() {
                if first != EXCLUDED {
                    break;
                }
                cursor.mark_path();
                let (_, has_cells) = self.read_cells(&mut cursor, 1, true, partition, arena)?;
                return Ok(has_cells);
            }
        }
        Ok(false)
    }

    /// Goes to the payload after the row whose path ends at `row_end`.
    fn skip_row(cursor: &mut TrieCursor<'_>, row_end: usize) -> Result<Option<Payload>, String> {
        loop {
            let next = cursor.next_payload()?;
            if next.is_none() || cursor.unchanged_path_len() < row_end {
                return Ok(next);
            }
        }
    }

    /// Reads the cells below the row whose path ends at `row_end` into `row`. Returns the payload
    /// after them, and whether there were cells.
    fn read_cells(
        &mut self,
        cursor: &mut TrieCursor<'_>,
        row_end: usize,
        is_static: bool,
        row: &mut [TrieCellRef],
        arena: &mut Vec<u8>,
    ) -> Result<(Option<Payload>, bool), String> {
        let mut has_cells = false;
        loop {
            let next = cursor.next_payload()?;
            let payload = match next {
                Some(payload) if cursor.unchanged_path_len() >= row_end => payload,
                _ => {
                    self.finish_complex_column(is_static, row, arena)?;
                    return Ok((next, has_cells));
                }
            };
            match payload.header {
                COMPLEX_COLUMN => {}
                CELL..=LAST_CELL | PACKED_CELLS.. => {
                    has_cells = true;
                    self.read_cell(&cursor.path()[row_end..], payload, is_static, row, arena)?;
                }
                header => {
                    return Err(format!(
                        "Unexpected TRIE_ROWS payload 0x{header:02x} below a row"
                    ));
                }
            }
        }
    }

    /// Reads a payload with one cell or with all cells of a column. The cells of a complex column
    /// that have payloads of their own are collected until `finish_complex_column`.
    fn read_cell(
        &mut self,
        path: &[u8],
        payload: Payload,
        is_static: bool,
        row: &mut [TrieCellRef],
        arena: &mut Vec<u8>,
    ) -> Result<(), String> {
        let buf: &'a [u8] = &self.segment.trie;
        let bytes = &buf[payload.start..payload.end];
        let mut value = bytes;
        if payload.header < PACKED_CELLS {
            if payload.header & CELL_HAS_COMMON_HEADER != 0 {
                return Err(format!(
                    "Invalid header of a TRIE_ROWS cell: 0x{:02x}",
                    payload.header
                ));
            }
            skip_times(payload.header, &mut value)?;
        }

        let mut path = Reader::new(path);
        let column = decode_unsigned_varint(&mut path)?;
        let column = i32::try_from(column)
            .ok()
            .and_then(|column| usize::try_from(column).ok())
            .ok_or_else(|| format!("TRIE_ROWS column index out of range: {column}"))?;
        if payload.header >= PACKED_CELLS && !path.is_at_end() {
            return Err(format!(
                "Packed cells below the node of the TRIE_ROWS column {column}"
            ));
        }
        let slots = self.slots(is_static, column);
        let Some(&(_, first_slot)) = slots.first() else {
            // The cells of a column that is not selected have to be valid too.
            if payload.header >= PACKED_CELLS {
                PackedCells::new(payload.header, bytes)?.try_for_each(|cell| cell.map(|_| ()))?;
            }
            return Ok(());
        };
        let value_ref = match (self.complex_column_of(first_slot), payload.header) {
            (Some(complex), PACKED_CELLS..) => {
                let cells = PackedCells::new(payload.header, bytes)?;
                assemble_complex(
                    complex.kind,
                    cells.remaining,
                    cells,
                    self.specs[first_slot].typ(),
                    arena,
                )?
            }
            (None, ..=LAST_CELL) if path.is_at_end() => TrieCellRef::Trie {
                segment: self.index,
                start: offset(payload.end - value.len())?,
                len: offset(value.len())?,
            },
            (Some(complex), ..=LAST_CELL) if !path.is_at_end() => {
                if self.complex_column != column {
                    self.finish_complex_column(is_static, row, arena)?;
                    self.complex_column = column;
                }
                let start = self.complex_paths.len();
                decode_cell_path(&complex.cell_path_type, &mut path, &mut self.complex_paths)?;
                self.complex_cells.push(ComplexCell {
                    path: start..self.complex_paths.len(),
                    value: payload.end - value.len()..payload.end,
                });
                return Ok(());
            }
            _ => {
                return Err(format!(
                    "TRIE_ROWS payload 0x{:02x} does not match the type of its column",
                    payload.header
                ));
            }
        };
        for &(_, slot) in self.slots(is_static, column) {
            row[slot] = value_ref;
        }
        Ok(())
    }

    fn slots(&self, is_static: bool, column: usize) -> &[(usize, usize)] {
        let columns = if is_static {
            &self.columns.statics
        } else {
            &self.columns.regulars
        };
        slots_of(columns, column)
    }

    fn complex_column_of(&self, slot: usize) -> Option<&'a ComplexColumn> {
        match &self.layout.projection_slots[slot] {
            ProjectionSlot::Static(complex) | ProjectionSlot::Regular(complex) => complex.as_ref(),
            ProjectionSlot::PartitionKey(_) | ProjectionSlot::ClusteringKey(_) => None,
        }
    }

    /// Assembles the collected cells of a complex column.
    fn finish_complex_column(
        &mut self,
        is_static: bool,
        row: &mut [TrieCellRef],
        arena: &mut Vec<u8>,
    ) -> Result<(), String> {
        if self.complex_cells.is_empty() {
            return Ok(());
        }
        if self.segment.is_reversed && !is_static {
            // The static row is always read in ascending order.
            self.complex_cells.reverse();
        }
        let slots = self.slots(is_static, self.complex_column);
        let first_slot = slots[0].1;
        if let Some(complex) = self.complex_column_of(first_slot) {
            let cells = self.complex_cells.iter().map(|cell| {
                Ok((
                    &self.complex_paths[cell.path.clone()],
                    &self.segment.trie[cell.value.clone()],
                ))
            });
            let value_ref = assemble_complex(
                complex.kind,
                self.complex_cells.len(),
                cells,
                self.specs[first_slot].typ(),
                arena,
            )?;
            for &(_, slot) in slots {
                row[slot] = value_ref;
            }
        }
        self.complex_cells.clear();
        self.complex_paths.clear();
        Ok(())
    }
}

/// Skips the times between the header and the value of a live cell.
fn skip_times(header: u8, cell: &mut &[u8]) -> Result<(), String> {
    if header & CELL_IS_DELETED != 0 {
        return Err(format!("Deleted cell in TRIE_ROWS: 0x{header:02x}"));
    }
    let count = match (header & CELL_HAS_TIMES != 0, header & CELL_IS_EXPIRING != 0) {
        (false, _) => 0,
        (true, false) => 1,
        (true, true) => 3,
    };
    for _ in 0..count {
        read_vint(cell)?;
    }
    Ok(())
}

fn read_vint(buf: &mut &[u8]) -> Result<u64, String> {
    unsigned_vint_decode(buf).map_err(|_| "Truncated number in a TRIE_ROWS payload".to_string())
}

/// The paths and values of the cells of a complex column that are in one payload:
///
/// ```text
/// header, vint count * 2, count * ([cell header, times], [path length], path, [value length], value)
/// ```
///
/// The paths are in serialized form. The payload header has [`Self::HAS_ONLY_ROW_TIMES`] if no cell
/// has a header, and codes for the length that all paths and that all values have. If the header of
/// the first cell has [`CELL_HAS_COMMON_HEADER`], the others have none.
struct PackedCells<'a> {
    rest: &'a [u8],
    remaining: usize,
    has_cell_header: bool,
    is_first: bool,
    path_len: Option<usize>,
    value_len: Option<usize>,
}

impl<'a> PackedCells<'a> {
    const HAS_ONLY_ROW_TIMES: u8 = 0x40;
    /// The lengths by their code. With the code 0, each path or value has its own.
    const LENGTHS: [Option<usize>; 7] =
        [None, Some(0), Some(1), Some(2), Some(4), Some(8), Some(16)];

    fn new(header: u8, mut rest: &'a [u8]) -> Result<Self, String> {
        let len_of = |code: u8| {
            Self::LENGTHS
                .get(usize::from(code & 7))
                .copied()
                .ok_or_else(|| format!("Invalid header of packed cells: 0x{header:02x}"))
        };
        let path_len = len_of(header >> 3)?;
        let value_len = len_of(header)?;
        let number = read_vint(&mut rest)?;
        if number & 1 != 0 {
            return Err("Deletion of a column in TRIE_ROWS".to_string());
        }
        // Only a single cell can take no space, as the empty element of a set does.
        let remaining = usize::try_from(number / 2)
            .ok()
            .filter(|&count| count == 1 || (1..=rest.len()).contains(&count))
            .ok_or_else(|| format!("Invalid number of packed cells: {}", number / 2))?;
        Ok(Self {
            rest,
            remaining,
            has_cell_header: header & Self::HAS_ONLY_ROW_TIMES == 0,
            is_first: true,
            path_len,
            value_len,
        })
    }

    fn read_bytes(&mut self, common_len: Option<usize>) -> Result<&'a [u8], String> {
        let len = match common_len {
            Some(len) => Some(len),
            None => usize::try_from(read_vint(&mut self.rest)?).ok(),
        };
        len.and_then(|len| self.rest.split_off(..len))
            .ok_or_else(|| "Truncated packed cell".to_string())
    }

    fn read_cell(&mut self) -> Result<(&'a [u8], &'a [u8]), String> {
        if self.has_cell_header {
            let &header = self
                .rest
                .split_off_first()
                .ok_or_else(|| "Truncated packed cell".to_string())?;
            let is_common = header & CELL_HAS_COMMON_HEADER != 0;
            if !(CELL..=LAST_CELL).contains(&header) || is_common && !self.is_first {
                return Err(format!("Invalid header of a packed cell: 0x{header:02x}"));
            }
            skip_times(header, &mut self.rest)?;
            self.has_cell_header = !is_common;
        }
        self.is_first = false;
        let path = self.read_bytes(self.path_len)?;
        let value = self.read_bytes(self.value_len)?;
        if self.remaining == 0 && !self.rest.is_empty() {
            return Err(format!(
                "{} bytes after the last packed cell",
                self.rest.len()
            ));
        }
        Ok((path, value))
    }
}

impl<'a> Iterator for PackedCells<'a> {
    type Item = Result<(&'a [u8], &'a [u8]), String>;

    fn next(&mut self) -> Option<Self::Item> {
        self.remaining = self.remaining.checked_sub(1)?;
        Some(self.read_cell())
    }
}

/// Appends the value of a complex column as in `ROWS` to `arena`. `cells` are the paths and values
/// of its cells, in ascending order.
fn assemble_complex<'c>(
    kind: ComplexKind,
    count: usize,
    cells: impl Iterator<Item = Result<(&'c [u8], &'c [u8]), String>>,
    typ: &ColumnType<'_>,
    arena: &mut Vec<u8>,
) -> Result<TrieCellRef, String> {
    let start = arena.len();
    if kind == ComplexKind::UserDefinedType {
        let ColumnType::UserDefinedType { definition, .. } = typ else {
            return Err(format!("Cells of a user type in a column of type {typ:?}"));
        };
        let mut fields = vec![None; definition.field_types.len()];
        for cell in cells {
            let (path, value) = cell?;
            let index = <[u8; 2]>::try_from(path)
                .ok()
                .and_then(|path| usize::try_from(i16::from_be_bytes(path)).ok())
                .ok_or_else(|| format!("Invalid index of a user type field: {path:02x?}"))?;
            // The type of the result may not have a field that was just added.
            if let Some(field) = fields.get_mut(index) {
                *field = Some(value);
            }
        }
        for field in fields {
            match field {
                Some(value) => push_bytes(arena, value)?,
                None => arena.extend_from_slice(&(-1i32).to_be_bytes()),
            }
        }
    } else {
        let count = i32::try_from(count).map_err(|_| "Too many cells in a column".to_string())?;
        arena.extend_from_slice(&count.to_be_bytes());
        for cell in cells {
            let (path, value) = cell?;
            if kind != ComplexKind::List {
                push_bytes(arena, path)?;
            }
            if kind != ComplexKind::Set {
                push_bytes(arena, value)?;
            }
        }
    }
    arena_ref(arena, start)
}

fn push_bytes(arena: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let len = i32::try_from(bytes.len()).map_err(|_| "Cell too large".to_string())?;
    arena.extend_from_slice(&len.to_be_bytes());
    arena.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::on_disk_trie::writer::write_trie;
    use super::*;
    use crate::frame::response::result::{CollectionType, NativeType, TableSpec, UserDefinedType};

    const INT: ColumnType<'static> = ColumnType::Native(NativeType::Int);
    const TEXT: ColumnType<'static> = ColumnType::Native(NativeType::Text);

    type Entry = (Vec<u8>, Vec<u8>);
    /// The serialized values of the columns of a row.
    type RowValues = Vec<Option<Vec<u8>>>;

    fn int(value: i32) -> Option<Vec<u8>> {
        Some(value.to_be_bytes().to_vec())
    }

    fn escaped(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in bytes.chunk_by(|a, b| (*a == 0) == (*b == 0)) {
            if chunk[0] != 0 {
                out.extend_from_slice(chunk);
                continue;
            }
            out.push(0);
            out.resize(out.len() + chunk.len(), 0xFE);
            *out.last_mut().unwrap() = 0xFF;
        }
        match out.last_mut() {
            // The last zeros have no end.
            Some(last) if bytes.last() == Some(&0) => *last = 0xFE,
            _ => out.push(0),
        }
        out
    }

    /// The path of the partition with an `int` key and some token.
    fn partition(token: u8, key: i32) -> Vec<u8> {
        [
            &[0x40, token, 1, 2, 3, 4, 5, 6, 7, 0x40],
            &escaped(&key.to_be_bytes())[..],
            &[0x38],
        ]
        .concat()
    }

    /// The path of the row with an ascending `int` clustering.
    fn clustering(ck: i32) -> Vec<u8> {
        let [first, rest @ ..] = ck.to_be_bytes();
        [&[0x40, first ^ 0x80], &rest[..], &[0x38]].concat()
    }

    fn entry(path: &[&[u8]], payload: &[u8]) -> Entry {
        (path.concat(), payload.to_vec())
    }

    fn slots(columns: &[ProjectionSlot]) -> TrieLayoutDescriptor {
        TrieLayoutDescriptor {
            partitioner: Partitioner::Murmur3,
            partition_key_types: vec![INT],
            clustering_components: vec![ClusteringComponent {
                base_type: INT,
                reversed: false,
            }],
            projection_slots: columns.to_vec(),
        }
    }

    /// A segment with the partition 7.
    fn segment(entries: &[Entry], row_count: usize, is_reversed: bool) -> TrieSegment {
        TrieSegment {
            row_count,
            partition_key: int(7).map(Bytes::from),
            is_reversed,
            column_map: None,
            trie: Bytes::from(write_trie(entries, is_reversed)),
            row_order: None,
        }
    }

    fn read_with_types(
        layout: &TrieLayoutDescriptor,
        types: &[ColumnType<'static>],
        segment: TrieSegment,
    ) -> Result<Vec<RowValues>, String> {
        let specs: Vec<_> = types
            .iter()
            .map(|typ| ColumnSpec::borrowed("c", typ.clone(), TableSpec::borrowed("ks", "t")))
            .collect();
        let storage = TrieRowsStorage::new(Arc::new(layout.clone()), vec![segment])?;
        (0..storage.row_count())
            .map(|i| {
                let row = storage.row(&specs, i).map_err(|err| err.0)?;
                Ok((0..specs.len())
                    .map(|column| row.column(column).map(|(_, value)| value.to_vec()))
                    .collect())
            })
            .collect()
    }

    fn read(layout: &TrieLayoutDescriptor, segment: TrieSegment) -> Result<Vec<RowValues>, String> {
        let types = vec![INT; layout.projection_slots.len()];
        read_with_types(layout, &types, segment)
    }

    const PK: ProjectionSlot = ProjectionSlot::PartitionKey(0);
    const CK: ProjectionSlot = ProjectionSlot::ClusteringKey(0);
    const STATIC: ProjectionSlot = ProjectionSlot::Static(None);
    const REGULAR: ProjectionSlot = ProjectionSlot::Regular(None);

    /// Partition with the static values 100 and 101, and `ck * 10` and `ck * 10 + 1` in each row.
    fn two_static_and_two_regular_columns(cks: &[i32]) -> Vec<Entry> {
        let mut entries = vec![
            entry(&[], &[PARTITION]),
            entry(&[&[EXCLUDED]], &[EMPTY_LIVENESS]),
        ];
        let rows = std::iter::once((vec![EXCLUDED], 100))
            .chain(cks.iter().map(|&ck| (clustering(ck), ck * 10)));
        for (row, value) in rows {
            if value != 100 || row != [EXCLUDED] {
                entries.push(entry(&[&row], &[EMPTY_LIVENESS]));
            }
            for column in 0..2u8 {
                let value = (value + i32::from(column)).to_be_bytes();
                entries.push(entry(&[&row, &[column]], &[&[0x48], &value[..]].concat()));
            }
        }
        entries
    }

    #[test]
    fn reads_columns_in_the_order_of_their_slots() {
        let entries = two_static_and_two_regular_columns(&[1, 2]);
        let layout = slots(&[PK, CK, REGULAR, STATIC, REGULAR, STATIC]);
        assert_eq!(
            read(&layout, segment(&entries, 2, false)).unwrap(),
            [1, 2].map(|ck| vec![
                int(7),
                int(ck),
                int(ck * 10),
                int(100),
                int(ck * 10 + 1),
                int(101)
            ])
        );
        // Columns without a slot are skipped.
        let layout = slots(&[CK, REGULAR]);
        assert_eq!(
            read(&layout, segment(&entries, 2, true)).unwrap(),
            [2, 1].map(|ck| vec![int(ck), int(ck * 10)])
        );
    }

    #[test]
    fn returns_rows_in_their_order() {
        let entries = two_static_and_two_regular_columns(&[1, 2, 3]);
        let segment = TrieSegment {
            row_order: Some(vec![2, 0, 1]),
            ..segment(&entries, 3, false)
        };
        assert_eq!(
            read(&slots(&[CK, REGULAR]), segment).unwrap(),
            [3, 1, 2].map(|ck| vec![int(ck), int(ck * 10)])
        );
    }

    #[test]
    fn reads_columns_with_a_map() {
        let entries = two_static_and_two_regular_columns(&[1, 2]);
        let layout = slots(&[REGULAR, PK, REGULAR, STATIC, REGULAR, REGULAR]);
        let segment = TrieSegment {
            column_map: Some(ColumnMap {
                statics: vec![(1, 3)],
                regulars: vec![(1, 0), (0, 4), (1, 2)],
            }),
            ..segment(&entries, 2, false)
        };
        assert_eq!(
            read(&layout, segment).unwrap(),
            [10, 20].map(|v| vec![int(v + 1), int(7), int(v + 1), int(101), int(v), None])
        );
    }

    #[test]
    fn reads_rows_of_several_partitions() {
        let layout = slots(&[PK, CK, STATIC, REGULAR]);
        // The payload of a partition can have more than fits in the code of a leaf, and bytes that
        // are the first ones of other payloads.
        for payload in [
            &[PARTITION][..],
            &[PARTITION_DATA],
            &[&[PARTITION_DATA], &[CELL; 100][..]].concat(),
        ] {
            let mut entries = Vec::new();
            let mut expected = Vec::new();
            for (token, static_value, cks) in [
                (1u8, Some(5), &[1, 2][..]),
                (2, Some(6), &[]),
                (3, None, &[2, 3]),
            ] {
                let key = i32::from(token) * 10;
                let path = partition(token, key);
                entries.push(entry(&[&path], payload));
                if let Some(value) = static_value {
                    entries.push(entry(&[&path, &[EXCLUDED]], &[EMPTY_LIVENESS]));
                    let value = [&[CELL], &i32::to_be_bytes(value)[..]].concat();
                    entries.push(entry(&[&path, &[EXCLUDED, 0]], &value));
                }
                for &ck in cks {
                    let row = [&path[..], &clustering(ck)].concat();
                    entries.push(entry(&[&row], &[LIVENESS]));
                    let value = [&[CELL], &i32::to_be_bytes(ck * 10)[..]].concat();
                    entries.push(entry(&[&row, &[0]], &value));
                    expected.push(vec![
                        int(key),
                        int(ck),
                        static_value.and_then(int),
                        int(ck * 10),
                    ]);
                }
                if cks.is_empty() {
                    expected.push(vec![int(key), None, static_value.and_then(int), None]);
                }
            }
            let segment = TrieSegment {
                partition_key: None,
                ..segment(&entries, expected.len(), false)
            };
            assert_eq!(read(&layout, segment).unwrap(), expected);
        }
    }

    #[test]
    fn reads_the_row_of_a_partition_with_only_static_columns() {
        // The static columns count for the partition even if none of them is selected.
        let entries = two_static_and_two_regular_columns(&[]);
        for is_reversed in [false, true] {
            assert_eq!(
                read(
                    &slots(&[PK, CK, REGULAR]),
                    segment(&entries, 1, is_reversed)
                )
                .unwrap(),
                [[int(7), None, None]]
            );
            assert_eq!(
                read(&slots(&[CK, STATIC]), segment(&entries, 1, is_reversed)).unwrap(),
                [[None, int(100)]]
            );
        }
    }

    #[test]
    fn reads_segments_without_rows() {
        let layout = slots(&[CK]);
        let empty = TrieSegment {
            trie: Bytes::new(),
            ..segment(&[entry(&[], &[PARTITION])], 0, false)
        };
        let row = segment(&two_static_and_two_regular_columns(&[1]), 1, false);
        let segments = vec![empty.clone(), row, empty.clone()];
        let storage = TrieRowsStorage::new(Arc::new(layout.clone()), segments).unwrap();
        assert_eq!(storage.row_count(), 1);
        let specs = [ColumnSpec::borrowed(
            "c",
            INT,
            TableSpec::borrowed("ks", "t"),
        )];
        let row = storage.row(&specs, 0).unwrap();
        assert_eq!(row.column(0).unwrap().1, 1i32.to_be_bytes());

        let missing = TrieSegment {
            row_count: 1,
            ..empty
        };
        assert_eq!(
            read(&layout, missing).unwrap_err(),
            "TRIE_ROWS segment of 1 rows has 0 rows in its trie"
        );
    }

    #[test]
    fn rejects_rows_outside_of_a_partition() {
        for partitions_with_payload in [0, 1] {
            let mut entries = Vec::new();
            for i in 0..2 {
                let path = partition(i, 7);
                if i < partitions_with_payload {
                    entries.push(entry(&[&path], &[PARTITION]));
                }
                entries.push(entry(&[&path, &clustering(1)], &[EMPTY_LIVENESS]));
            }
            let segment = TrieSegment {
                partition_key: None,
                ..segment(&entries, 2, false)
            };
            let err = read(&slots(&[PK, CK]), segment).unwrap_err();
            assert_eq!(err, "TRIE_ROWS row outside of a partition");
        }
    }

    #[test]
    fn rejects_unexpected_payloads_and_row_counts() {
        let layout = slots(&[CK, REGULAR]);
        let row = clustering(1);
        let entries = |row_payload: &[u8], cell: &[u8]| {
            vec![
                entry(&[], &[PARTITION]),
                entry(&[&row], row_payload),
                entry(&[&row, &[0]], cell),
            ]
        };
        for (entries, expected) in [
            (entries(&[8], &[0x41, 1]), "Deleted cell in TRIE_ROWS: 0x41"),
            (entries(&[8], &[0x49, 1]), "Deleted cell in TRIE_ROWS: 0x49"),
            (
                entries(&[8], &[0x58, 1]),
                "Invalid header of a TRIE_ROWS cell: 0x58",
            ),
            (
                entries(&[8], &[0x46, 1]),
                "Truncated number in a TRIE_ROWS payload",
            ),
            (
                entries(&[8], &[0x60, 1]),
                "Unexpected TRIE_ROWS payload 0x60 below a row",
            ),
            (
                entries(&[8], &[0x7F, 1]),
                "Unexpected TRIE_ROWS payload 0x7f below a row",
            ),
            (
                entries(&[8], &[0x08]),
                "Unexpected TRIE_ROWS payload 0x08 below a row",
            ),
            (
                entries(&[0x60], &[0x48]),
                "Unexpected TRIE_ROWS payload 0x60 outside of a row",
            ),
            (
                entries(&[0x07], &[0x48]),
                "Unexpected TRIE_ROWS payload 0x07 outside of a row",
            ),
            (
                entries(&[8], &[0xC0, 0]),
                "TRIE_ROWS payload 0xc0 does not match the type of its column",
            ),
        ] {
            assert_eq!(
                read(&layout, segment(&entries, 1, false)).unwrap_err(),
                expected
            );
        }
        let entries = entries(&[8], &[0x48]);
        assert_eq!(
            read(&layout, segment(&entries, 2, false)).unwrap_err(),
            "TRIE_ROWS segment of 2 rows has 1 rows in its trie"
        );
        let two_rows = two_static_and_two_regular_columns(&[1, 2]);
        assert_eq!(
            read(&layout, segment(&two_rows, 1, false)).unwrap_err(),
            "TRIE_ROWS segment of 1 rows has more rows in its trie"
        );
        assert_eq!(
            read_with_types(&layout, &[INT], segment(&entries, 1, false)).unwrap_err(),
            "TRIE_ROWS layout has 2 projection slots for 1 result columns"
        );
    }

    #[test]
    fn reads_cells_with_and_without_times() {
        // A timestamp of 200 and an expiration time of 300, which take two bytes, and a TTL of 5.
        let cells: [(&[u8], &[u8]); 7] = [
            (&[0x40], &[LIVENESS]),
            (&[0x42], &[LIVENESS]),
            (&[0x44, 0x80, 200], &[LIVENESS]),
            (&[0x46, 0x80, 200, 0x81, 0x2C, 5], &[LIVENESS]),
            (&[0x48], &[LIVENESS | 0x04, 0x80, 200]),
            (&[0x48], &[LIVENESS | 0x06, 0x80, 200, 0x81, 0x2C, 5]),
            // A row without a liveness that only has the times of its cells.
            (&[0x48], &[LIVENESS | 0x05, 0x80, 200]),
        ];
        let mut entries = vec![entry(&[], &[PARTITION])];
        for (ck, (header, row_payload)) in (0..).zip(cells) {
            let row = clustering(ck);
            entries.push(entry(&[&row], row_payload));
            let value = (ck + 100).to_be_bytes();
            entries.push(entry(&[&row, &[0]], &[header, &value].concat()));
        }
        assert_eq!(
            read(&slots(&[CK, REGULAR]), segment(&entries, 7, false)).unwrap(),
            (0..7)
                .map(|ck| vec![int(ck), int(ck + 100)])
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn reads_empty_value_at_the_start_of_the_trie() {
        let row = clustering(1);
        let entries = [
            entry(&[], &[PARTITION]),
            entry(&[&row], &[EMPTY_LIVENESS]),
            entry(&[&row, &[0]], &[0x48]),
            entry(&[&row, &[1]], &[0x48, b'a']),
        ];
        let segment = segment(&entries, 1, false);
        assert_eq!(segment.trie[0], 0x10);
        assert_eq!(
            read(&slots(&[REGULAR, REGULAR, REGULAR]), segment).unwrap(),
            [[Some(vec![]), Some(b"a".to_vec()), None]]
        );
    }

    #[test]
    fn reads_clusterings_that_share_bytes_with_the_last_row() {
        // Values whose encodings start with that of another one, nulls, and rows with the same first
        // component.
        let texts: [Option<&[u8]>; 7] = [
            None,
            Some(b""),
            Some(b"\0"),
            Some(b"\0\0"),
            Some(b"a"),
            Some(b"a\0"),
            Some(b"a\0b"),
        ];
        for order in [[false, false], [false, true], [true, false], [true, true]] {
            let mut layout = slots(&[
                ProjectionSlot::ClusteringKey(0),
                ProjectionSlot::ClusteringKey(1),
            ]);
            layout.clustering_components = order
                .map(|reversed| ClusteringComponent {
                    base_type: TEXT,
                    reversed,
                })
                .to_vec();
            let mut rows = Vec::new();
            for first in texts {
                for second in texts {
                    let mut path = Vec::new();
                    for (value, reversed) in [first, second].into_iter().zip(order) {
                        let Some(value) = value else {
                            path.push(0x3E);
                            continue;
                        };
                        path.push(0x40);
                        let flip = if reversed { 0xFF } else { 0 };
                        path.extend(escaped(value).iter().map(|b| b ^ flip));
                    }
                    path.push(0x38);
                    rows.push((
                        path,
                        [first, second].map(|v| v.map(<[u8]>::to_vec)).to_vec(),
                    ));
                }
            }
            rows.sort();
            let mut entries = vec![entry(&[], &[PARTITION])];
            entries.extend(
                rows.iter()
                    .map(|(path, _)| entry(&[path], &[EMPTY_LIVENESS])),
            );
            for is_reversed in [false, true] {
                let mut expected: Vec<_> = rows.iter().map(|(_, row)| row.clone()).collect();
                if is_reversed {
                    expected.reverse();
                }
                let segment = segment(&entries, rows.len(), is_reversed);
                assert_eq!(read(&layout, segment).unwrap(), expected);
            }
        }
    }

    fn complex(kind: ComplexKind) -> (Option<ComplexColumn>, ColumnType<'static>) {
        let collection = |typ| ColumnType::Collection { frozen: false, typ };
        let native = ColumnType::Native;
        let (cell_path_type, typ) = match kind {
            ComplexKind::Map => (
                TEXT,
                collection(CollectionType::Map(Box::new(TEXT), Box::new(TEXT))),
            ),
            ComplexKind::Set => (
                native(NativeType::BigInt),
                collection(CollectionType::Set(Box::new(native(NativeType::BigInt)))),
            ),
            ComplexKind::List => (
                native(NativeType::Timeuuid),
                collection(CollectionType::List(Box::new(TEXT))),
            ),
            ComplexKind::UserDefinedType => (
                native(NativeType::SmallInt),
                ColumnType::UserDefinedType {
                    frozen: false,
                    definition: Arc::new(UserDefinedType {
                        name: Cow::Borrowed("u"),
                        keyspace: Cow::Borrowed("ks"),
                        field_types: ["a", "b", "c"]
                            .map(|name| (Cow::Borrowed(name), TEXT))
                            .to_vec(),
                    }),
                },
            ),
        };
        (
            Some(ComplexColumn {
                kind,
                cell_path_type,
            }),
            typ,
        )
    }

    /// Serializes values after the length of each.
    fn with_lengths(values: &[Option<&[u8]>]) -> Vec<u8> {
        let mut out = Vec::new();
        for value in values {
            out.extend_from_slice(&value.map_or(-1, |v| v.len() as i32).to_be_bytes());
            out.extend_from_slice(value.unwrap_or_default());
        }
        out
    }

    fn collection(count: i32, values: &[&[u8]]) -> Option<Vec<u8>> {
        let values: Vec<_> = values.iter().copied().map(Some).collect();
        Some([&count.to_be_bytes()[..], &with_lengths(&values)].concat())
    }

    /// Reads a complex column with the given payload.
    fn read_packed(kind: ComplexKind, payload: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let (column, typ) = complex(kind);
        let row = clustering(1);
        let entries = [
            entry(&[], &[PARTITION]),
            entry(&[&row], &[LIVENESS]),
            entry(&[&row, &[0]], payload),
        ];
        let layout = slots(&[ProjectionSlot::Regular(column)]);
        let mut rows = read_with_types(&layout, &[typ], segment(&entries, 1, false))?;
        Ok(rows.remove(0).remove(0))
    }

    #[test]
    fn reads_packed_collections() {
        let map = |payload: &[u8]| read_packed(ComplexKind::Map, payload).unwrap();
        assert_eq!(
            map(b"\xC0\x04\x01a\x01x\x02bc\x02yz"),
            collection(2, &[b"a", b"x", b"bc", b"yz"])
        );
        // Keys of 2 bytes and values of 1, and keys of 4 bytes and values of 16.
        assert_eq!(
            map(b"\xDA\x04abxcdy"),
            collection(2, &[b"ab", b"x", b"cd", b"y"])
        );
        assert_eq!(
            map(b"\xE6\x02abcd0123456789abcdef"),
            collection(1, &[b"abcd", b"0123456789abcdef"])
        );
        let long = [b'a'; 300];
        assert_eq!(
            map(&[&b"\xC0\x02\x01k\x81\x2C"[..], &long].concat()),
            collection(1, &[b"k", &long])
        );

        let (one, two) = (1i64.to_be_bytes(), 2i64.to_be_bytes());
        assert_eq!(
            read_packed(ComplexKind::Set, &[&[0xE9, 4], &one[..], &two].concat()).unwrap(),
            collection(2, &[&one, &two])
        );
        // The only element is empty and takes no space.
        assert_eq!(
            read_packed(ComplexKind::Set, &[0xC9, 2]).unwrap(),
            collection(1, &[b""])
        );

        // The paths of the elements of a list are not part of it.
        let id = [1; 16];
        assert_eq!(
            read_packed(
                ComplexKind::List,
                &[&[0xF0, 4], &id[..], b"\x03one", &id, b"\x00"].concat()
            )
            .unwrap(),
            collection(2, &[b"one", b""])
        );
    }

    #[test]
    fn reads_packed_user_types() {
        let read = |payload: &[u8]| read_packed(ComplexKind::UserDefinedType, payload);
        // The second field is not set, and the third one is empty.
        assert_eq!(
            read(b"\xD8\x04\x00\x00\x01a\x00\x02\x00").unwrap(),
            Some(with_lengths(&[Some(b"a"), None, Some(b"")]))
        );
        // The type of the result does not have the fourth field yet.
        assert_eq!(
            read(b"\xDA\x04\x00\x01a\x00\x03b").unwrap(),
            Some(with_lengths(&[None, Some(b"a"), None]))
        );
        assert_eq!(
            read(b"\xD2\x02\x00a").unwrap_err(),
            "Invalid index of a user type field: [00]"
        );
        assert_eq!(
            read(b"\xDA\x02\xFF\xFFa").unwrap_err(),
            "Invalid index of a user type field: [ff, ff]"
        );
    }

    #[test]
    fn reads_packed_cells_with_times() {
        let expected = collection(3, &[b"a", b"x", b"b", b"y", b"c", b"z"]);
        for payload in [
            // Each cell has a header: its own timestamp, the times of the row, or its own expiration.
            &b"\x92\x06\x44\x80\xC8ax\x48by\x46\x05\x81\x2C\x07cz"[..],
            // The header of the first cell is that of all.
            b"\x92\x06\x50axbycz",
            b"\x92\x06\x52axbycz",
            b"\x92\x06\x58axbycz",
            b"\x92\x06\x54\x80\xC8axbycz",
            b"\x92\x06\x56\x80\xC8\x05\x81\x2Caxbycz",
        ] {
            assert_eq!(read_packed(ComplexKind::Map, payload).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_malformed_packed_cells() {
        for (payload, expected) in [
            (&b"\xC0\x00"[..], "Invalid number of packed cells: 0"),
            (b"\x80\x00", "Invalid number of packed cells: 0"),
            (b"\xC0\x00\xFF", "Invalid number of packed cells: 0"),
            (b"\xC9\x7E", "Invalid number of packed cells: 63"),
            (
                b"\xC0\x05\x01a\x01x\x01b\x01y",
                "Deletion of a column in TRIE_ROWS",
            ),
            (b"\xC0", "Truncated number in a TRIE_ROWS payload"),
            (b"\xC7\x02\x01a", "Invalid header of packed cells: 0xc7"),
            (b"\xF8\x02\x01a", "Invalid header of packed cells: 0xf8"),
            (b"\x80\x02\x41\x01a\x01x", "Deleted cell in TRIE_ROWS: 0x41"),
            (
                b"\x80\x02\x20\x01a\x01x",
                "Invalid header of a packed cell: 0x20",
            ),
            (
                b"\x80\x02\x60\x01a\x01x",
                "Invalid header of a packed cell: 0x60",
            ),
            (
                b"\x92\x04\x48ax\x58by",
                "Invalid header of a packed cell: 0x58",
            ),
            (b"\x89\x02", "Truncated packed cell"),
            (
                b"\x80\x02\x46\x01\x02",
                "Truncated number in a TRIE_ROWS payload",
            ),
            (b"\xC0\x02\x05a", "Truncated packed cell"),
            (b"\xC0\x02\x01a\x05x", "Truncated packed cell"),
            (
                b"\xC0\x02\x01a\x01x\x00",
                "1 bytes after the last packed cell",
            ),
        ] {
            let err = read_packed(ComplexKind::Map, payload).unwrap_err();
            assert_eq!(err, expected, "{payload:02x?}");
        }
    }

    #[test]
    fn rejects_malformed_columns_that_are_not_selected() {
        let row = clustering(1);
        let read = |column: &[u8], payload: &[u8]| {
            let entries = [
                entry(&[], &[PARTITION]),
                entry(&[&row], &[LIVENESS]),
                entry(&[&row, column], payload),
            ];
            read(&slots(&[CK]), segment(&entries, 1, false))
        };
        assert_eq!(read(&[3], b"\xC0\x02\x01a\x01x").unwrap(), [[int(1)]]);
        for (payload, expected) in [
            (&b"\xC0\x00"[..], "Invalid number of packed cells: 0"),
            (b"\xC7\x02\x01a", "Invalid header of packed cells: 0xc7"),
            (b"\x80\x02\x41\x01a\x01x", "Deleted cell in TRIE_ROWS: 0x41"),
            (b"\xC0\x02\x01a\x05x", "Truncated packed cell"),
        ] {
            assert_eq!(read(&[3], payload).unwrap_err(), expected);
        }
        assert_eq!(
            read(&[3, 0x38], b"\xC0\x02\x01a\x01x").unwrap_err(),
            "Packed cells below the node of the TRIE_ROWS column 3"
        );

        // The largest index, and the one after it.
        assert!(read(&[0xF0, 0x7F, 0xFF, 0xFF, 0xFF], &[0x48]).is_ok());
        assert_eq!(
            read(&[0xF0, 0x80, 0, 0, 0], &[0x48]).unwrap_err(),
            "TRIE_ROWS column index out of range: 2147483648"
        );
    }

    #[test]
    fn reads_complex_columns_in_both_forms() {
        let (map, map_type) = complex(ComplexKind::Map);
        let mut entries = vec![
            entry(&[], &[PARTITION]),
            entry(&[&[EXCLUDED]], &[EMPTY_LIVENESS]),
            entry(&[&[EXCLUDED, 0]], &[COMPLEX_COLUMN]),
            entry(&[&[EXCLUDED, 0], b"\x40s\0\x38"], b"\x48t"),
            entry(&[&[EXCLUDED, 0], b"\x40u\0\x38"], b"\x48v"),
        ];
        for ck in 1..=2 {
            let row = clustering(ck);
            let value = b"012"[ck as usize];
            entries.push(entry(&[&row], &[LIVENESS]));
            entries.push(entry(
                &[&row, &[0]],
                &[b"\xD2\x04a", &[value][..], b"b", &[value]].concat(),
            ));
            entries.push(entry(&[&row, &[1]], &[COMPLEX_COLUMN]));
            for key in [&b""[..], b"k", b"l"] {
                entries.push(entry(
                    &[&row, &[1, 0x40], &escaped(key), &[0x38]],
                    &[0x48, value],
                ));
            }
            entries.push(entry(&[&row, &[2]], &[0x48, value]));
        }
        let layout = slots(&[
            ProjectionSlot::Static(map.clone()),
            ProjectionSlot::Regular(map.clone()),
            ProjectionSlot::Regular(map),
            REGULAR,
        ]);
        let types = [map_type.clone(), map_type.clone(), map_type, TEXT];
        let mut expected: Vec<RowValues> = [b"1", b"2"]
            .map(|v| {
                vec![
                    collection(2, &[b"s", b"t", b"u", b"v"]),
                    collection(2, &[b"a", v, b"b", v]),
                    collection(3, &[b"", v, b"k", v, b"l", v]),
                    Some(v.to_vec()),
                ]
            })
            .to_vec();
        for is_reversed in [false, true] {
            let segment = segment(&entries, 2, is_reversed);
            assert_eq!(read_with_types(&layout, &types, segment).unwrap(), expected);
            expected.reverse();
        }
    }
}
