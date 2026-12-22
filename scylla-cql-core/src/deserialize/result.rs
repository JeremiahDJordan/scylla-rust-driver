//! Provides types for dealing with query result deserialization.
//!
//! Those yield raw rows, whose deserialization is handled by
//! the `row` module.

use super::row::{
    BuiltinDeserializationErrorKind, ColumnIterator, DeserializeRow, mk_deser_err,
    mk_raw_column_err,
};
use super::{DeserializationError, FrameSlice, TypeCheckError};
use crate::frame::response::result::ColumnSpec;
use crate::frame::trie::{DecodedTrieIndex, TrieRowsStorage};
use std::marker::PhantomData;

#[derive(Debug)]
enum RawRowIteratorSource<'frame> {
    Frame(FrameSlice<'frame>),
    Trie {
        storage: &'frame TrieRowsStorage,
        decoded: Option<Result<&'frame DecodedTrieIndex, String>>,
        row_idx: usize,
    },
}

/// Iterates over the whole result, returning raw rows.
#[derive(Debug)]
pub struct RawRowIterator<'frame, 'metadata> {
    specs: &'metadata [ColumnSpec<'metadata>],
    remaining: usize,
    source: RawRowIteratorSource<'frame>,
}

impl<'frame, 'metadata> RawRowIterator<'frame, 'metadata> {
    /// Creates a new iterator over raw rows from a serialized response.
    ///
    /// - `remaining` - number of the remaining rows in the serialized response,
    /// - `specs` - information about columns of the serialized response,
    /// - `slice` - a [FrameSlice] that points to the serialized rows data.
    #[inline]
    pub fn new(
        remaining: usize,
        specs: &'metadata [ColumnSpec<'metadata>],
        slice: FrameSlice<'frame>,
    ) -> Self {
        Self {
            specs,
            remaining,
            source: RawRowIteratorSource::Frame(slice),
        }
    }

    /// Creates a new iterator over raw rows backed by a `RESULT::TRIE_ROWS` payload.
    #[inline]
    pub fn new_trie(
        specs: &'metadata [ColumnSpec<'metadata>],
        storage: &'frame TrieRowsStorage,
    ) -> Self {
        Self {
            specs,
            remaining: storage.total_row_count,
            source: RawRowIteratorSource::Trie {
                storage,
                decoded: None,
                row_idx: 0,
            },
        }
    }

    /// Returns information about the columns of rows that are iterated over.
    #[inline]
    pub fn specs(&self) -> &'metadata [ColumnSpec<'metadata>] {
        self.specs
    }

    /// Returns the remaining number of rows that this iterator is supposed
    /// to return.
    #[inline]
    pub fn rows_remaining(&self) -> usize {
        self.remaining
    }
}

// Kept out of line so `RawRowIterator::next` stays small enough to inline.
#[inline(never)]
fn next_trie_row<'frame, 'metadata>(
    specs: &'metadata [ColumnSpec<'metadata>],
    storage: &'frame TrieRowsStorage,
    decoded: &mut Option<Result<&'frame DecodedTrieIndex, String>>,
    row_idx: &mut usize,
) -> Result<ColumnIterator<'frame, 'metadata>, DeserializationError> {
    let mk_err = |kind, msg: String| {
        mk_deser_err::<RawRowIterator>(
            BuiltinDeserializationErrorKind::RawColumnDeserializationFailed {
                column_index: 0,
                column_name: specs
                    .first()
                    .map(|s| s.name().to_owned())
                    .unwrap_or_default(),
                err: DeserializationError::new(std::io::Error::new(kind, msg)),
            },
        )
    };
    match decoded.get_or_insert_with(|| storage.ensure_decoded(specs)) {
        Ok(idx) if *row_idx >= idx.row_count => Err(mk_err(
            std::io::ErrorKind::UnexpectedEof,
            format!("TRIE_ROWS decoded {} rows, expected more", idx.row_count),
        )),
        Ok(idx) => {
            let offset = *row_idx * idx.cols_per_row;
            *row_idx += 1;
            Ok(ColumnIterator::new_trie(specs, storage, idx, offset))
        }
        Err(msg) => Err(mk_err(std::io::ErrorKind::InvalidData, msg.clone())),
    }
}

impl<'frame, 'metadata> Iterator for RawRowIterator<'frame, 'metadata> {
    type Item = Result<ColumnIterator<'frame, 'metadata>, DeserializationError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.remaining = self.remaining.checked_sub(1)?;

        match &mut self.source {
            RawRowIteratorSource::Frame(slice) => {
                let iter = ColumnIterator::new(self.specs, *slice);

                // Skip the row here, manually
                for (column_index, spec) in self.specs.iter().enumerate() {
                    if let Err(err) = slice.read_cql_bytes() {
                        return Some(Err(mk_raw_column_err::<Self>(column_index, spec, err)));
                    }
                }

                Some(Ok(iter))
            }
            RawRowIteratorSource::Trie {
                storage,
                decoded,
                row_idx,
            } => Some(next_trie_row(self.specs, storage, decoded, row_idx)),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        // The iterator will always return exactly `self.remaining`
        // elements: Oks until an error is encountered and then Errs
        // containing that same first encountered error.
        (self.remaining, Some(self.remaining))
    }
}

// This iterator always yields exactly `self.remaining` items.
impl<'frame, 'metadata> ExactSizeIterator for RawRowIterator<'frame, 'metadata> {}

/// A typed version of [RawRowIterator] which deserializes the rows before
/// returning them.
#[derive(Debug)]
pub struct TypedRowIterator<'frame, 'metadata, R> {
    inner: RawRowIterator<'frame, 'metadata>,
    _phantom: PhantomData<R>,
}

impl<'frame, 'metadata, R> TypedRowIterator<'frame, 'metadata, R>
where
    R: DeserializeRow<'frame, 'metadata>,
{
    /// Creates a new [TypedRowIterator] from given [RawRowIterator].
    ///
    /// Calls `R::type_check` and fails if the type check fails.
    #[inline]
    pub fn new(raw: RawRowIterator<'frame, 'metadata>) -> Result<Self, TypeCheckError> {
        R::type_check(raw.specs())?;
        Ok(Self {
            inner: raw,
            _phantom: PhantomData,
        })
    }

    /// Returns information about the columns of rows that are iterated over.
    #[inline]
    pub fn specs(&self) -> &'metadata [ColumnSpec<'metadata>] {
        self.inner.specs()
    }

    /// Returns the remaining number of rows that this iterator is supposed
    /// to return.
    #[inline]
    pub fn rows_remaining(&self) -> usize {
        self.inner.rows_remaining()
    }
}

impl<'frame, 'metadata, R> Iterator for TypedRowIterator<'frame, 'metadata, R>
where
    R: DeserializeRow<'frame, 'metadata>,
{
    type Item = Result<R, DeserializationError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.inner
            .next()
            .map(|raw| raw.and_then(|raw| R::deserialize(raw)))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

// This iterator only yields `None` if underlying `RawRowIterator` yields `None`.
// `RawRowIterator` is `ExactSizeIterator`, so this one can be as well.
impl<'frame, 'metadata, R> ExactSizeIterator for TypedRowIterator<'frame, 'metadata, R> where
    R: DeserializeRow<'frame, 'metadata>
{
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::Bytes;

    use crate::deserialize::DeserializationError;
    use crate::deserialize::row::{
        BuiltinDeserializationErrorKind, ColumnIterator, RawColumn, mk_deser_err,
    };
    use crate::frame::frame_errors::LowLevelDeserializationError;
    use crate::frame::response::result::{ColumnSpec, ColumnType, NativeType};
    use crate::frame::trie::{
        DecodedTrieIndex, TrieCellRef, TrieLayoutDescriptor, TrieRowsStorage, TrieSegment,
    };

    use super::super::tests::{CELL1, CELL2, Xorshift, serialize_cells, spec};
    use super::{FrameSlice, RawRowIterator, TypedRowIterator};

    // Parsed column (index, name, raw bytes) or formatted error.
    type Column<'a> = Result<(usize, &'a str, Option<&'a [u8]>), String>;

    fn column<'a>(column: Result<RawColumn<'a, 'a>, DeserializationError>) -> Column<'a> {
        column
            .map(|c| (c.index, c.spec.name(), c.slice.map(|s| s.as_slice())))
            .map_err(|err| err.to_string())
    }

    fn column_error<T>(
        index: usize,
        spec: &ColumnSpec,
        err: impl std::error::Error + Send + Sync + 'static,
    ) -> String {
        mk_deser_err::<T>(
            BuiltinDeserializationErrorKind::RawColumnDeserializationFailed {
                column_index: index,
                column_name: spec.name().to_owned(),
                err: DeserializationError::new(err),
            },
        )
        .to_string()
    }

    // Checks RawRowIterator and ColumnIterator on generated valid, truncated, and bad-length rows.
    #[test]
    fn test_raw_row_iterator_generated_rows() {
        let mut random = Xorshift::default();
        let specs =
            ["a", "b", "c", "d", "e"].map(|n| spec(n, ColumnType::Native(NativeType::Blob)));
        for i in 0..3000 {
            let rows = 1 + random.below(4);
            let cells = (0..rows * specs.len())
                .map(|_| (random.below(4) != 0).then(|| random.bytes(20)))
                .collect::<Vec<_>>();
            // Byte offset where each cell starts, plus the total frame length.
            let mut starts = vec![0];
            for cell in &cells {
                starts.push(starts.last().unwrap() + 4 + cell.as_ref().map_or(0, Vec::len));
            }
            let mut raw = serialize_cells(cells.iter().map(Option::as_ref)).to_vec();
            assert_eq!(raw.len(), *starts.last().unwrap());

            // Index of the injected malformed cell and its expected error, if any.
            let malformed = match i % 3 {
                0 => None,
                1 => {
                    let end = random.below(raw.len());
                    raw.truncate(end);
                    let cell = starts.iter().rposition(|&start| start <= end).unwrap();
                    let left = end - starts[cell];
                    let err = if left < 4 {
                        std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()
                    } else {
                        LowLevelDeserializationError::TooFewBytesReceived {
                            expected: cells[cell].as_ref().unwrap().len(),
                            received: left - 4,
                        }
                    };
                    Some((cell, err))
                }
                _ => {
                    let cell = random.below(cells.len());
                    let received = raw.len() - starts[cell] - 4;
                    let expected = received + 1 + random.below(1000);
                    raw[starts[cell]..][..4].copy_from_slice(&(expected as i32).to_be_bytes());
                    let err =
                        LowLevelDeserializationError::TooFewBytesReceived { expected, received };
                    Some((cell, err))
                }
            };
            let raw = Bytes::from(raw);

            let whole = malformed.as_ref().map_or(cells.len(), |&(cell, _)| cell);
            let value = |row: usize, index: usize| {
                let cell = row * specs.len() + index;
                Ok((index, specs[index].name(), cells[cell].as_deref()))
            };
            let mut iter = RawRowIterator::new(rows, &specs, FrameSlice::new(&raw));
            for row in 0..rows {
                let columns = iter.next().unwrap();
                assert_eq!(iter.rows_remaining(), rows - row - 1);
                let first = row * specs.len();
                if first + specs.len() <= whole {
                    let columns = columns.unwrap().map(column).collect::<Vec<_>>();
                    let expected = (0..specs.len()).map(|c| value(row, c)).collect::<Vec<_>>();
                    assert_eq!(columns, expected);
                    continue;
                }

                // RawRowIterator stops at the malformed cell.
                let bad = whole.saturating_sub(first);
                let err = &malformed.as_ref().unwrap().1;
                let expected = column_error::<RawRowIterator>(bad, &specs[bad], err.clone());
                assert_eq!(columns.unwrap_err().to_string(), expected);

                // The columns before it can still be read.
                let mut rest = FrameSlice::new(&raw);
                *rest.as_slice_mut() = &raw[starts[whole.min(first)]..];
                let columns = ColumnIterator::new(&specs, rest).map(column);
                let expected = (0..specs.len()).map(|c| {
                    if c < bad {
                        value(row, c)
                    } else {
                        Err(column_error::<ColumnIterator>(c, &specs[c], err.clone()))
                    }
                });
                assert_eq!(columns.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
            }
            assert!(iter.next().is_none());
        }
    }

    #[test]
    fn test_trie_row_errors() {
        let specs = ["a", "b"].map(|n| spec(n, ColumnType::Native(NativeType::Blob)));
        let segment = TrieSegment {
            segment_flags: 0,
            segment_row_count: 2,
            single_partition_key: None,
            static_column_map: vec![],
            regular_column_map: vec![],
            live_trie_bytes: Bytes::from_static(CELL1),
            row_order: None,
        };
        let layout = Arc::new(TrieLayoutDescriptor {
            partitioner_id: 0,
            partition_key_types: vec![],
            clustering_components: vec![],
            projection_slots: vec![],
        });
        let storage = TrieRowsStorage::new(layout, vec![segment]);

        // The segment isn't a trie.
        let msg = storage.ensure_decoded(&specs).unwrap_err();
        let err = std::io::Error::new(std::io::ErrorKind::InvalidData, msg);
        let expected = column_error::<RawRowIterator>(0, &specs[0], err);
        let rows = RawRowIterator::new_trie(&specs, &storage);
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row.unwrap_err().to_string(), expected);
        }

        let cell = |start, len| TrieCellRef::Arena { start, len };
        let decoded = |cells, cols_per_row| DecodedTrieIndex {
            arena: Bytes::from_static(CELL2),
            cells,
            cols_per_row,
            row_count: 1,
        };
        let read = |decoded: &DecodedTrieIndex| {
            ColumnIterator::new_trie(&specs, &storage, decoded, 0)
                .map(|c| column(c).map(|(i, name, v)| (i, name.to_owned(), v.map(<[u8]>::to_vec))))
                .collect::<Vec<_>>()
        };
        let first = Ok((0, "a".to_owned(), Some(CELL2[1..3].to_vec())));

        let whole = read(&decoded(vec![cell(1, 2), TrieCellRef::Null], 2));
        assert_eq!(whole, [first.clone(), Ok((1, "b".to_owned(), None))]);

        let err = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TRIE_ROWS column index 1 out of bounds for layout (1 slots)",
        );
        let too_few_slots = read(&decoded(vec![cell(1, 2)], 1));
        let expected = Err(column_error::<ColumnIterator>(1, &specs[1], err));
        assert_eq!(too_few_slots, [first.clone(), expected]);

        let err = std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "TRIE_ROWS decoded cell index out of bounds",
        );
        let too_few_cells = read(&decoded(vec![cell(1, 2)], 2));
        let expected = Err(column_error::<ColumnIterator>(1, &specs[1], err));
        assert_eq!(too_few_cells, [first, expected]);
    }

    #[test]
    fn test_raw_row_iterator_basic_parse() {
        let raw_data = serialize_cells([Some(CELL1), Some(CELL2), Some(CELL2), Some(CELL1)]);
        let specs = [
            spec("b1", ColumnType::Native(NativeType::Blob)),
            spec("b2", ColumnType::Native(NativeType::Blob)),
        ];
        let mut iter = RawRowIterator::new(2, &specs, FrameSlice::new(&raw_data));

        let mut row1 = iter.next().unwrap().unwrap();
        let c11 = row1.next().unwrap().unwrap();
        assert_eq!(c11.slice.unwrap().as_slice(), CELL1);
        let c12 = row1.next().unwrap().unwrap();
        assert_eq!(c12.slice.unwrap().as_slice(), CELL2);
        assert!(row1.next().is_none());

        let mut row2 = iter.next().unwrap().unwrap();
        let c21 = row2.next().unwrap().unwrap();
        assert_eq!(c21.slice.unwrap().as_slice(), CELL2);
        let c22 = row2.next().unwrap().unwrap();
        assert_eq!(c22.slice.unwrap().as_slice(), CELL1);
        assert!(row2.next().is_none());

        assert!(iter.next().is_none());
    }

    #[test]
    fn test_raw_row_iterator_too_few_rows() {
        let raw_data = serialize_cells([Some(CELL1), Some(CELL2)]);
        let specs = [
            spec("b1", ColumnType::Native(NativeType::Blob)),
            spec("b2", ColumnType::Native(NativeType::Blob)),
        ];
        let mut iter = RawRowIterator::new(2, &specs, FrameSlice::new(&raw_data));

        iter.next().unwrap().unwrap();
        iter.next().unwrap().unwrap_err();
    }

    #[test]
    fn test_typed_row_iterator_basic_parse() {
        let raw_data = serialize_cells([Some(CELL1), Some(CELL2), Some(CELL2), Some(CELL1)]);
        let specs = [
            spec("b1", ColumnType::Native(NativeType::Blob)),
            spec("b2", ColumnType::Native(NativeType::Blob)),
        ];
        let iter = RawRowIterator::new(2, &specs, FrameSlice::new(&raw_data));
        let mut iter = TypedRowIterator::<'_, '_, (&[u8], Vec<u8>)>::new(iter).unwrap();

        let (c11, c12) = iter.next().unwrap().unwrap();
        assert_eq!(c11, CELL1);
        assert_eq!(c12, CELL2);

        let (c21, c22) = iter.next().unwrap().unwrap();
        assert_eq!(c21, CELL2);
        assert_eq!(c22, CELL1);

        assert!(iter.next().is_none());
    }

    #[test]
    fn test_typed_row_iterator_wrong_type() {
        let raw_data = Bytes::new();
        let specs = [
            spec("b1", ColumnType::Native(NativeType::Blob)),
            spec("b2", ColumnType::Native(NativeType::Blob)),
        ];
        let iter = RawRowIterator::new(0, &specs, FrameSlice::new(&raw_data));
        assert!(TypedRowIterator::<'_, '_, (i32, i64)>::new(iter).is_err());
    }
}
