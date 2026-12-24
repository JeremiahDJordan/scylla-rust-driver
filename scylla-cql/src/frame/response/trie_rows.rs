//! Deserialization of the layout and segments of `RESULT:Trie_rows` (CEP-57, `TRIE_FORMAT=1`).

use std::result::Result as StdResult;
use std::sync::Arc;

use bytes::Bytes;

use super::result::deser_type_owned;
use crate::frame::trie::{
    ClusteringComponent, ColumnMap, ComplexColumn, ComplexKind, Partitioner, ProjectionSlot,
    TrieLayoutDescriptor, TrieRowsStorage, TrieSegment,
};
use crate::frame::types;

const SEGMENT_FLAG_SINGLE_PARTITION: u8 = 0x01;
const SEGMENT_FLAG_REVERSED: u8 = 0x02;
/// Set if a selected static column is in the trie, which can have a static row without it too.
const SEGMENT_FLAG_HAS_STATIC_ROW: u8 = 0x04;
const SEGMENT_FLAG_HAS_ROW_ORDER: u8 = 0x08;
const SEGMENT_FLAG_HAS_COLUMN_REMAP: u8 = 0x10;
const SEGMENT_FLAGS: u8 = SEGMENT_FLAG_SINGLE_PARTITION
    | SEGMENT_FLAG_REVERSED
    | SEGMENT_FLAG_HAS_STATIC_ROW
    | SEGMENT_FLAG_HAS_ROW_ORDER
    | SEGMENT_FLAG_HAS_COLUMN_REMAP;

fn read_byte(buf: &mut &[u8]) -> StdResult<u8, String> {
    types::read_byte(buf).map_err(|err| err.to_string())
}

/// Reads an unsigned vint that is at most `i32::MAX`.
fn read_vint(buf: &mut &[u8], what: &str) -> StdResult<usize, String> {
    let value = types::unsigned_vint_decode(buf).map_err(|err| format!("{what}: {err}"))?;
    i32::try_from(value)
        .ok()
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| format!("{what} out of range: {value}"))
}

/// Reads the number of elements that follow, each of which takes at least a byte.
fn read_count(buf: &mut &[u8], what: &str) -> StdResult<usize, String> {
    let count = read_vint(buf, what)?;
    if count > buf.len() {
        return Err(format!(
            "{what} {count} exceeds the {} bytes that are left",
            buf.len()
        ));
    }
    Ok(count)
}

/// Reads bytes that follow their length.
fn read_bytes(buf: &mut &[u8], frame: &Bytes, what: &str) -> StdResult<Bytes, String> {
    let len = read_count(buf, what)?;
    let (bytes, rest) = buf.split_at(len);
    *buf = rest;
    Ok(frame.slice_ref(bytes))
}

fn deser_trie_layout(buf: &mut &[u8]) -> StdResult<TrieLayoutDescriptor, String> {
    let partitioner = match read_byte(buf)? {
        0 => Partitioner::Murmur3,
        1 => Partitioner::ByteOrdered,
        2 => Partitioner::Random,
        id => return Err(format!("Unknown partitioner: {id}")),
    };
    let deser_type = |buf: &mut &[u8]| deser_type_owned(buf).map_err(|err| err.to_string());
    let partition_key_types = (0..read_count(buf, "Partition key component count")?)
        .map(|_| deser_type(buf))
        .collect::<StdResult<Vec<_>, _>>()?;
    let clustering_components = (0..read_count(buf, "Clustering key component count")?)
        .map(|_| {
            Ok(ClusteringComponent {
                base_type: deser_type(buf)?,
                reversed: read_byte(buf)? != 0,
            })
        })
        .collect::<StdResult<Vec<_>, String>>()?;

    let deser_component = |buf: &mut &[u8], count: usize| {
        let index = read_vint(buf, "Key component index")?;
        if index >= count {
            return Err(format!(
                "Key component {index} out of range for {count} components"
            ));
        }
        Ok(index)
    };
    let deser_complex = |buf: &mut &[u8]| {
        let kind = match read_byte(buf)? {
            0 => ComplexKind::Map,
            1 => ComplexKind::Set,
            2 => ComplexKind::List,
            3 => ComplexKind::UserDefinedType,
            kind => return Err(format!("Unknown kind of a complex column: {kind}")),
        };
        Ok(Some(ComplexColumn {
            kind,
            cell_path_type: deser_type(buf)?,
        }))
    };
    let projection_slots = (0..read_count(buf, "Projection slot count")?)
        .map(|_| {
            Ok(match read_byte(buf)? {
                0 => ProjectionSlot::PartitionKey(deser_component(buf, partition_key_types.len())?),
                1 => ProjectionSlot::ClusteringKey(deser_component(
                    buf,
                    clustering_components.len(),
                )?),
                2 => ProjectionSlot::Static(None),
                3 => ProjectionSlot::Static(deser_complex(buf)?),
                4 => ProjectionSlot::Regular(None),
                5 => ProjectionSlot::Regular(deser_complex(buf)?),
                source => return Err(format!("Unknown source of a projection slot: {source}")),
            })
        })
        .collect::<StdResult<Vec<_>, String>>()?;

    Ok(TrieLayoutDescriptor {
        partitioner,
        partition_key_types,
        clustering_components,
        projection_slots,
    })
}

/// Reads the pairs of a trie column and a result slot of the static or regular columns. Marks the
/// slots in `is_mapped`, as each has at most one column.
fn deser_column_map(
    buf: &mut &[u8],
    slots: &[ProjectionSlot],
    is_mapped: &mut [bool],
    is_static: bool,
) -> StdResult<Vec<(usize, usize)>, String> {
    (0..read_count(buf, "Column map size")?)
        .map(|_| {
            let column = read_vint(buf, "Trie column index")?;
            let slot = read_vint(buf, "Result slot")?;
            let has_kind = match slots.get(slot) {
                Some(ProjectionSlot::Static(_)) => is_static,
                Some(ProjectionSlot::Regular(_)) => !is_static,
                _ => false,
            };
            if !has_kind {
                return Err(format!(
                    "Column map has slot {slot}, which is not one of a {} column",
                    if is_static { "static" } else { "regular" }
                ));
            }
            if std::mem::replace(&mut is_mapped[slot], true) {
                return Err(format!("Column map has slot {slot} twice"));
            }
            Ok((column, slot))
        })
        .collect()
}

/// Deserializes what follows the result metadata: the layout and the segments. If there is no
/// metadata, `cached_layout` is the layout cached with that, and `frame` only has the segments.
/// `col_count` is the number of columns in the metadata.
pub(super) fn deser_trie_rows(
    frame: &Bytes,
    cached_layout: Option<Option<Arc<TrieLayoutDescriptor>>>,
    col_count: usize,
) -> StdResult<TrieRowsStorage, String> {
    let buf = &mut frame.as_ref();
    let layout = match cached_layout {
        Some(layout) => layout.ok_or("no layout is cached for a response without one")?,
        None => Arc::new(deser_trie_layout(buf)?),
    };
    let slot_count = layout.projection_slots.len();
    if slot_count != col_count {
        return Err(format!(
            "Layout has {slot_count} projection slots for {col_count} result columns"
        ));
    }
    let segments = (0..read_count(buf, "Segment count")?)
        .map(|_| deser_trie_segment(buf, frame, &layout.projection_slots))
        .collect::<StdResult<Vec<_>, _>>()?;
    if segments.len() > 1 && segments.iter().any(|s| s.row_order.is_some()) {
        return Err(format!("Row order in one of {} segments", segments.len()));
    }
    if !buf.is_empty() {
        return Err(format!("{} bytes after the last segment", buf.len()));
    }
    TrieRowsStorage::new(layout, segments)
}

/// Reads the indexes in the trie of the rows of the result.
fn deser_row_order(buf: &mut &[u8], row_count: usize) -> StdResult<Vec<usize>, String> {
    if row_count > buf.len() {
        return Err(format!(
            "Row order of {row_count} rows exceeds the {} bytes that are left",
            buf.len()
        ));
    }
    let mut is_ordered = vec![false; row_count];
    (0..row_count)
        .map(|_| {
            let row = read_vint(buf, "Index in a row order")?;
            match is_ordered.get_mut(row) {
                Some(is_ordered) if !*is_ordered => *is_ordered = true,
                Some(_) => return Err(format!("Row order has the row {row} twice")),
                None => return Err(format!("Row order has the row {row} of {row_count}")),
            }
            Ok(row)
        })
        .collect()
}

fn deser_trie_segment(
    buf: &mut &[u8],
    frame: &Bytes,
    slots: &[ProjectionSlot],
) -> StdResult<TrieSegment, String> {
    let flags = read_byte(buf)?;
    if flags & !SEGMENT_FLAGS != 0 {
        return Err(format!("Unknown segment flags: 0x{flags:02x}"));
    }
    let is_single_partition = flags & SEGMENT_FLAG_SINGLE_PARTITION != 0;
    let is_reversed = flags & SEGMENT_FLAG_REVERSED != 0;
    if is_reversed && !is_single_partition {
        return Err("Reversed segment with several partitions".to_string());
    }
    let row_count = read_vint(buf, "Row count")?;
    let partition_key = if is_single_partition {
        Some(read_bytes(buf, frame, "Partition key length")?)
    } else {
        None
    };
    let column_map = if flags & SEGMENT_FLAG_HAS_COLUMN_REMAP != 0 {
        let mut is_mapped = vec![false; slots.len()];
        Some(ColumnMap {
            statics: deser_column_map(buf, slots, &mut is_mapped, true)?,
            regulars: deser_column_map(buf, slots, &mut is_mapped, false)?,
        })
    } else {
        None
    };
    let trie = read_bytes(buf, frame, "Trie length")?;
    // Each row has a node in the trie. The count is relied on before the trie is read.
    if row_count > trie.len() {
        return Err(format!(
            "Segment has {row_count} rows in a trie of {} bytes",
            trie.len()
        ));
    }
    let row_order = if flags & SEGMENT_FLAG_HAS_ROW_ORDER != 0 {
        Some(deser_row_order(buf, row_count)?)
    } else {
        None
    };
    Ok(TrieSegment {
        row_count,
        partition_key,
        is_reversed,
        column_map,
        trie,
        row_order,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::deserialize::result::RawRowLendingIterator;
    use crate::frame::ProtocolVersion;
    use crate::frame::frame_errors::{CqlResultParseError, ResultMetadataAndRowsCountParseError};
    use crate::frame::protocol_features::ProtocolFeatures;
    use crate::frame::response::result::{
        DeserializedMetadataAndRawRows, Result as CqlResult, ResultMetadata,
    };

    fn features(version: ProtocolVersion, trie_format_enabled: bool) -> ProtocolFeatures {
        let mut features = ProtocolFeatures::default();
        features.protocol_version = version;
        features.trie_format_enabled = trie_format_enabled;
        features
    }

    /// Deserializes RESULT:Trie_rows with the given bytes after the kind of the result.
    fn deserialize(
        body: &[u8],
        cached_metadata: Option<&Arc<ResultMetadata<'static>>>,
    ) -> StdResult<DeserializedMetadataAndRawRows, String> {
        let frame = Bytes::from([&[0, 0, 0, 0x40], body].concat());
        match CqlResult::deserialize(frame, cached_metadata, &features(ProtocolVersion::V5, true)) {
            Ok(CqlResult::Rows((rows, _))) => Ok(rows),
            Err(CqlResultParseError::ResultMetadataParseError(
                ResultMetadataAndRowsCountParseError::MalformedTrieRows(err),
            )) => Err(err),
            other => panic!("unexpected result {other:?}"),
        }
    }

    fn from_hex(hex: &str) -> Vec<u8> {
        let digits: Vec<_> = hex.bytes().filter(|b| *b != b' ').collect();
        digits
            .chunks(2)
            .map(|digits| u8::from_str_radix(str::from_utf8(digits).unwrap(), 16).unwrap())
            .collect()
    }

    /// Returns the serialized values of all rows.
    fn values(rows: DeserializedMetadataAndRawRows) -> Vec<Vec<Option<Vec<u8>>>> {
        let count = rows.rows_count();
        let mut values = Vec::new();
        let mut iter = RawRowLendingIterator::new(rows);
        while let Some(row) = iter.next() {
            values.push(
                row.unwrap()
                    .map(|column| column.unwrap().slice.map(|s| s.as_slice().to_vec()))
                    .collect(),
            );
        }
        assert_eq!(values.len(), count);
        values
    }

    #[test]
    fn reads_results_of_cassandra_like_its_rows() {
        let results: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/trie-rows-golden-vectors.json"
        ))
        .unwrap();
        for result in results.as_array().unwrap() {
            let description = format!("{}: {}", result["source"], result["query"]);
            let body = from_hex(result["trie_rows"].as_str().unwrap());
            let expected: Vec<Vec<_>> = result["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    let row = row.as_array().unwrap();
                    row.iter()
                        .map(|value| value.as_str().map(from_hex))
                        .collect()
                })
                .collect();
            assert_eq!(
                values(deserialize(&body, None).unwrap()),
                expected,
                "{description}"
            );
        }
    }

    /// The metadata of `SELECT pk, s, v, m FROM ks.t`, where `m` is a `map<int, int>`.
    const METADATA: &str = "00000001 00000004 0002 6B73 0001 74 \
        0002 706B 0009  0001 73 0009  0001 76 0009  0001 6D 0021 0009 0009 ";
    /// The layout of a table with an `int` partition key and no clustering.
    const LAYOUT: &str = "00  01 0009  00  04 00 00  02  04  05 00 0009 ";
    /// Metadata flags without metadata.
    const NO_METADATA: &str = "00000004 00000004 ";
    /// The partition 7.
    const KEY: &str = "04 00000007 ";
    /// A row with 1 in the first regular column.
    const TRIE: &str = "0C  00000001 14  00 70  08 01 F5  38 70 ";

    fn hex(parts: &[&str]) -> Vec<u8> {
        from_hex(&parts.concat())
    }

    type TestRow = (i32, Option<i32>, Option<i32>, Option<BTreeMap<i32, i32>>);

    fn rows(rows: &DeserializedMetadataAndRawRows) -> Vec<TestRow> {
        rows.rows_iter().unwrap().map(|row| row.unwrap()).collect()
    }

    #[test]
    fn rejects_trie_rows_unless_negotiated() {
        let frame = Bytes::from(hex(&["00000040", METADATA, LAYOUT, "00"]));
        for features in [
            features(ProtocolVersion::V5, false),
            features(ProtocolVersion::V4, true),
        ] {
            let result = CqlResult::deserialize(frame.clone(), None, &features);
            assert!(
                matches!(result, Err(CqlResultParseError::UnknownResultId(0x40))),
                "{result:?}"
            );
        }
    }

    #[test]
    fn reads_segments() {
        let body = hex(&[
            METADATA,
            LAYOUT,
            "02 01 01",
            KEY,
            TRIE,
            "01 01 04 00000008",
            TRIE,
        ]);
        let result = deserialize(&body, None).unwrap();
        assert_eq!(result.rows_bytes_size(), 2 * 0x0C);
        assert_eq!(
            rows(&result),
            [(7, None, Some(1), None), (8, None, Some(1), None)]
        );

        let body = hex(&[METADATA, LAYOUT, "00"]);
        assert_eq!(rows(&deserialize(&body, None).unwrap()), []);
    }

    #[test]
    fn reads_partition_with_only_static_columns_that_are_not_selected() {
        // SELECT ck, v of a table with an `int` clustering.
        let metadata = "00000001 00000002 0002 6B73 0001 74  0002 636B 0009  0001 76 0009 ";
        let layout = "00  01 0009  01 0009 00  02 01 00  04 ";
        // The static row has a cell in the first static column.
        let trie = "09  61 11  00 70  08 01 F5  18 70 ";
        // In both orders, without the flag that is only set for selected static columns.
        for flags in ["01 ", "03 "] {
            let body = hex(&[metadata, layout, "01 ", flags, "01 ", KEY, trie]);
            let result = deserialize(&body, None).unwrap();
            let rows: Vec<(Option<i32>, Option<i32>)> = result
                .rows_iter()
                .unwrap()
                .map(|row| row.unwrap())
                .collect();
            assert_eq!(rows, [(None, None)], "{flags}");
        }
    }

    #[test]
    fn reads_segments_with_the_cached_layout() {
        let result = deserialize(&hex(&[METADATA, LAYOUT, "00"]), None).unwrap();
        let layout = Arc::clone(result.trie_rows().unwrap().layout());
        let without_layout = Arc::new(result.metadata().clone().into_owned());
        let cached = without_layout
            .as_ref()
            .clone()
            .with_trie_layout(Some(layout));

        let body = hex(&[NO_METADATA, "01 01 01", KEY, TRIE]);
        let result = deserialize(&body, Some(&Arc::new(cached))).unwrap();
        assert!(result.metadata_is_cached());
        assert_eq!(rows(&result), [(7, None, Some(1), None)]);

        for metadata in [None, Some(&without_layout)] {
            let err = deserialize(&body, metadata).unwrap_err();
            assert_eq!(err, "no layout is cached for a response without one");
        }
    }

    #[test]
    fn reads_segments_with_a_column_map() {
        // The column 0 of the trie is the slot 2 of the result, and the column 5 the slot 3.
        let body = hex(&[
            METADATA,
            LAYOUT,
            "01 11 01",
            KEY,
            "00  02 05 03 00 02",
            TRIE,
        ]);
        let result = deserialize(&body, None).unwrap();
        assert_eq!(rows(&result), [(7, None, Some(1), None)]);

        for (map, expected) in [
            (
                "00  01 00 04",
                "Column map has slot 4, which is not one of a regular column",
            ),
            (
                "00  01 00 01",
                "Column map has slot 1, which is not one of a regular column",
            ),
            (
                "01 00 02  00",
                "Column map has slot 2, which is not one of a static column",
            ),
            ("00  02 00 02 01 02", "Column map has slot 2 twice"),
        ] {
            let body = hex(&[METADATA, LAYOUT, "01 11 01", KEY, map, TRIE]);
            assert_eq!(deserialize(&body, None).unwrap_err(), expected);
        }
    }

    #[test]
    fn rejects_malformed_row_orders() {
        for (order, expected) in [
            ("00 01 00", "Row order has the row 0 twice"),
            ("00 01 03", "Row order has the row 3 of 3"),
            (
                "00 01",
                "Row order of 3 rows exceeds the 2 bytes that are left",
            ),
            ("00 01 80", "Index in a row order: unexpected end of file"),
        ] {
            let body = hex(&[METADATA, LAYOUT, "01 09 03", KEY, TRIE, order]);
            assert_eq!(deserialize(&body, None).unwrap_err(), expected);
        }

        let segment = ["09 01", KEY, TRIE, "00"].concat();
        let body = hex(&[METADATA, LAYOUT, "02", &segment, &segment]);
        assert_eq!(
            deserialize(&body, None).unwrap_err(),
            "Row order in one of 2 segments"
        );
    }

    #[test]
    fn rejects_malformed_layouts_and_segments() {
        for (layout, segments, expected) in [
            ("03", "", "Unknown partitioner: 3"),
            (
                "00  01 0009  00  01 00 01",
                "",
                "Key component 1 out of range for 1 components",
            ),
            (
                "00  01 0009  00  01 01 00",
                "",
                "Key component 0 out of range for 0 components",
            ),
            (
                "00  01 0009  00  01 05 04 0009",
                "",
                "Unknown kind of a complex column: 4",
            ),
            (
                "00  01 0009  00  01 06",
                "",
                "Unknown source of a projection slot: 6",
            ),
            (
                "00  05 0009",
                "",
                "Partition key component count 5 exceeds the 2 bytes that are left",
            ),
            (LAYOUT, "01 20 01", "Unknown segment flags: 0x20"),
            (
                LAYOUT,
                "01 02 01",
                "Reversed segment with several partitions",
            ),
            (
                LAYOUT,
                "01 01 01 05 00",
                "Partition key length 5 exceeds the 1 bytes that are left",
            ),
            (
                LAYOUT,
                "01 00 01 02 00",
                "Trie length 2 exceeds the 1 bytes that are left",
            ),
            (
                LAYOUT,
                "01 00 F0 80 00 00 00",
                "Row count out of range: 2147483648",
            ),
            (
                "00  01 0009  00  01 04",
                "00",
                "Layout has 1 projection slots for 4 result columns",
            ),
            (LAYOUT, "00 00", "1 bytes after the last segment"),
            (
                LAYOUT,
                "01 00 02 01 01",
                "Segment has 2 rows in a trie of 1 bytes",
            ),
        ] {
            let err = deserialize(&hex(&[METADATA, layout, segments]), None).unwrap_err();
            assert_eq!(err, expected);
        }
    }

    #[test]
    fn fails_to_iterate_over_a_malformed_trie() {
        let body = hex(&[METADATA, LAYOUT, "01 01 01", KEY, "02 01 C4"]);
        let result = deserialize(&body, None).unwrap();
        let mut iter = result.rows_iter::<TestRow>().unwrap();
        let err = iter.next().unwrap().unwrap_err();
        let expected = "Failed to decode the rows of a TRIE_ROWS result: Unknown trie node 0xc4";
        assert!(err.to_string().ends_with(expected), "{err}");
        assert!(iter.next().is_none());
    }
}
