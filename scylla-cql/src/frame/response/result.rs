//! CQL protocol-level representation of a `RESULT` response.

use crate::deserialize::result::{RawRowIterator, TypedRowIterator};
use crate::deserialize::row::DeserializeRow;
use crate::deserialize::{FrameSlice, TypeCheckError};
use crate::frame::frame_errors::CustomTypeParseError;
use crate::frame::frame_errors::{
    ColumnSpecParseError, ColumnSpecParseErrorKind, CqlResultParseError, CqlTypeParseError,
    LowLevelDeserializationError, PreparedMetadataParseError, PreparedParseError,
    ResultMetadataAndRowsCountParseError, ResultMetadataParseError, SchemaChangeEventParseError,
    SetKeyspaceParseError, TableSpecParseError,
};
use crate::frame::protocol_features::ProtocolFeatures;
use crate::frame::request::query::PagingStateResponse;
use crate::frame::response::event::SchemaChangeEvent;
use crate::frame::trie::byte_comparable::ClusteringComponent;
use crate::frame::trie::vint::read_unsigned_vint_u32;
use crate::frame::trie::{
    COMPLEX_LIST, COMPLEX_MAP, COMPLEX_NONE, COMPLEX_SET, COMPLEX_UDT, ProjectionSlot,
    SEGMENT_FLAG_HAS_COLUMN_REMAP, SEGMENT_FLAG_HAS_ROW_ORDER, SEGMENT_FLAG_SINGLE_PARTITION,
    SEGMENT_FLAGS_KNOWN, SOURCE_CK_COMP, SOURCE_PK_COMP, SOURCE_REGULAR_COMPLEX,
    SOURCE_REGULAR_SIMPLE, SOURCE_STATIC_COMPLEX, TrieLayoutDescriptor, TrieRowsStorage,
    TrieSegment,
};
use crate::frame::types;
use bytes::Bytes;
use std::borrow::Cow;
use std::sync::{Arc, LazyLock};
use std::{result::Result as StdResult, str};

/// Represents a CQL `RESULT::SetKeyspace` response.
#[derive(Debug)]
pub struct SetKeyspace {
    /// The name of the keyspace that was set as an effect
    /// of the executed request.
    pub keyspace_name: String,
}

/// Represents a CQL `RESULT::Prepared` response,
/// which is sent in response to a `PREPARE` request.
#[derive(Debug)]
pub struct Prepared {
    /// ID of the prepared statement.
    pub id: Bytes,
    /// Metadata about the bound values which need to be provided
    /// by the driver when the prepared statement is executed.
    pub prepared_metadata: PreparedMetadata,
    /// Metadata about the result set which will be returned
    /// by the server when the prepared statement is executed.
    pub result_metadata: ResultMetadata<'static>,
}

/// Represents a CQL `RESULT::SchemaChange` response,
/// which indicates that a schema changed as an effect
/// of the executed request.
#[derive(Debug)]
pub struct SchemaChange {
    /// Event that describes the schema change.
    pub event: SchemaChangeEvent,
}

pub use scylla_cql_core::frame::response::result::{
    CollectionType, ColumnSpec, ColumnType, NativeType, PartitionKeyIndex, PreparedMetadata,
    TableSpec, UserDefinedType,
};

pub mod cow_bytes {
    use bytes::Bytes;

    /// Represents a byte slice that can be either borrowed or owned.
    /// We can't use FrameSlice, because it doesn't have owned variant,
    /// and also `types::` functions operate on raw slices.
    //TODO: Consider using FrameSlice here (requires significant refactor).
    #[derive(Debug, Clone, Eq)]
    #[non_exhaustive]
    pub enum CowBytes<'a> {
        Borrowed(&'a [u8]),
        Owned(Bytes),
    }

    impl PartialEq<CowBytes<'_>> for CowBytes<'_> {
        fn eq(&self, other: &CowBytes<'_>) -> bool {
            self.as_ref() == other.as_ref()
        }
    }

    impl<'a> From<&'a [u8]> for CowBytes<'a> {
        fn from(bytes: &'a [u8]) -> Self {
            CowBytes::Borrowed(bytes)
        }
    }

    impl CowBytes<'_> {
        pub(crate) fn into_owned(self) -> CowBytes<'static> {
            match self {
                CowBytes::Borrowed(bytes) => CowBytes::Owned(Bytes::copy_from_slice(bytes)),
                CowBytes::Owned(bytes) => CowBytes::Owned(bytes),
            }
        }
    }

    impl AsRef<[u8]> for CowBytes<'_> {
        fn as_ref(&self) -> &[u8] {
            match self {
                CowBytes::Borrowed(bytes) => bytes,
                CowBytes::Owned(bytes) => bytes,
            }
        }
    }
}

/// Metadata of a result set.
///
/// Includes the number of columns and their specifications.
#[derive(Debug, Clone)]
pub struct ResultMetadata<'a> {
    id: Option<cow_bytes::CowBytes<'a>>,
    col_count: usize,
    // A boxed slice is smaller than a `Vec`, and the specs never change after
    // parsing. The parsed `Vec`s have exact capacity, so converting doesn't
    // reallocate.
    col_specs: Box<[ColumnSpec<'a>]>,
    // CEP-57 `TRIE_ROWS` layout for these result columns, kept with the metadata cached
    // in a prepared statement so that responses without metadata can be decoded.
    trie_layout: Option<Arc<TrieLayoutDescriptor>>,
}

impl<'a> ResultMetadata<'a> {
    /// Retrieves the ID of the result set.
    pub fn id(&self) -> Option<&[u8]> {
        self.id.as_ref().map(|id| id.as_ref())
    }

    /// Retrieves the number of columns in the result set.
    #[inline]
    pub fn col_count(&self) -> usize {
        self.col_count
    }

    /// Retrieves the specifications of the columns in the result set.
    #[inline]
    pub fn col_specs(&self) -> &[ColumnSpec<'a>] {
        &self.col_specs
    }

    /// Retrieves the CEP-57 `TRIE_ROWS` layout cached with this metadata, if any.
    #[inline]
    pub fn trie_layout(&self) -> Option<&Arc<TrieLayoutDescriptor>> {
        self.trie_layout.as_ref()
    }

    /// Returns this metadata with the given CEP-57 `TRIE_ROWS` layout attached.
    pub fn with_trie_layout(self, trie_layout: Option<Arc<TrieLayoutDescriptor>>) -> Self {
        Self {
            trie_layout,
            ..self
        }
    }

    /// Creates a new mock empty [ResultMetadata] with 0 columns.
    /// Used only for testing purposes.
    // Preferred to implementing Default, because users shouldn't be encouraged to create
    // empty ResultMetadata.
    #[inline]
    pub(crate) fn mock_empty() -> Self {
        Self {
            id: None,
            col_count: 0,
            col_specs: Box::default(),
            trie_layout: None,
        }
    }

    pub fn into_owned(self) -> ResultMetadata<'static> {
        ResultMetadata {
            id: self.id.map(|id| id.into_owned()),
            col_count: self.col_count,
            col_specs: self
                .col_specs
                .into_iter()
                .map(|spec| spec.into_owned())
                .collect(),
            trie_layout: self.trie_layout,
        }
    }
}

/// Versatile container for [ResultMetadata]. Allows 2 types of ownership
/// of `ResultMetadata`:
/// 1. owning it in a borrowed form, self-borrowed from the RESULT:Rows frame;
/// 2. sharing ownership of metadata cached in PreparedStatement.
#[derive(Debug, Clone)]
pub(crate) enum ResultMetadataHolder {
    /// [ResultMetadata] that is self-borrowed from the RESULT:Rows frame.
    ///
    /// Boxed, because the container is several times larger than the other
    /// variant, and every RESULT:Rows response holds a [ResultMetadataHolder].
    /// The box allocates only for responses that carry metadata, which already
    /// allocate its column specs. Responses to prepared statements usually don't
    /// carry it, if the server supports ScyllaDB's metadata id extension or cached
    /// result metadata is enabled.
    SelfBorrowed(Box<SelfBorrowedMetadataContainer>),
    /// [ResultMetadata] that is shared and cached in PreparedStatement.
    SharedCached(Arc<ResultMetadata<'static>>),
}

impl ResultMetadataHolder {
    /// Returns reference to the stored [ResultMetadata].
    ///
    /// Note that [ResultMetadataHolder] cannot implement [Deref](std::ops::Deref),
    /// because `Deref` does not permit that `Deref::Target`'s lifetime depend on
    /// lifetime of `&self`.
    #[inline]
    pub(crate) fn inner(&self) -> &ResultMetadata<'_> {
        match self {
            ResultMetadataHolder::SelfBorrowed(c) => c.metadata(),
            ResultMetadataHolder::SharedCached(s) => s,
        }
    }

    /// Creates an empty [ResultMetadataHolder].
    #[inline]
    pub(crate) fn mock_empty() -> Self {
        // Shared, so that creating it doesn't allocate.
        static EMPTY: LazyLock<Arc<ResultMetadata<'static>>> =
            LazyLock::new(|| Arc::new(ResultMetadata::mock_empty()));
        Self::SharedCached(Arc::clone(&EMPTY))
    }
}

#[derive(Debug, Clone)]
enum MetadataPresence {
    NoMetadata,
    JustMetadata,
    MetadataWithNewId,
}

mod self_borrowed_metadata {
    use std::ops::Deref;

    use bytes::Bytes;
    use yoke::{Yoke, Yokeable};

    use super::ResultMetadata;

    // A trivial wrapper over Bytes, introduced to circumvent the orphan rule.
    // (neither `bytes` nor `stable_deref_trait` crate wants to implement
    //  `StableDeref` for `Bytes`, so we need a wrapper for that)
    #[derive(Debug, Clone)]
    struct BytesWrapper {
        inner: Bytes,
    }

    impl Deref for BytesWrapper {
        type Target = [u8];

        fn deref(&self) -> &Self::Target {
            &self.inner
        }
    }

    // SAFETY:
    // StableDeref requires that a type dereferences to a stable address, even when moved.
    // `Bytes` satisfy this requirement, because they dereference to their heap allocation.
    unsafe impl stable_deref_trait::StableDeref for BytesWrapper {}

    // SAFETY:
    // Citing `CloneableCart`'s docstring:
    // > Safety
    // > This trait is safe to implement on StableDeref types which, once Cloned, point to the same underlying data and retain ownership.
    //
    // `Bytes` satisfy this requirement.
    unsafe impl yoke::CloneableCart for BytesWrapper {}

    // A trivial wrapper over [ResultMetadata], introduced to keep ResultMetadata free of Yoke.
    // This way Yoke does not appear in any public types/APIs.
    #[derive(Debug, Clone, Yokeable)]
    struct ResultMetadataWrapper<'frame>(ResultMetadata<'frame>);

    /// A container that can be considered an `Arc<ResultMetadata>` with an additional capability
    /// of containing metadata in a borrowed form.
    ///
    /// The borrow comes from the `Bytes` that this container holds internally. Therefore,
    /// the held `ResultMetadata`'s lifetime is covariant with the lifetime of this container
    /// itself.
    #[derive(Debug, Clone)]
    pub(crate) struct SelfBorrowedMetadataContainer {
        metadata_and_raw_rows: Yoke<ResultMetadataWrapper<'static>, BytesWrapper>,
    }

    impl SelfBorrowedMetadataContainer {
        /// Returns a reference to the contained [ResultMetadata].
        pub(crate) fn metadata(&self) -> &ResultMetadata<'_> {
            &self.metadata_and_raw_rows.get().0
        }

        // Returns Self (deserialized metadata) and the rest of the bytes,
        // which contain rows count and then rows themselves.
        pub(super) fn make_deserialized_metadata<F, ErrorT>(
            frame: Bytes,
            deserializer: F,
        ) -> Result<(Self, Bytes), ErrorT>
        where
            // This constraint is modelled after `Yoke::try_attach_to_cart`.
            F: for<'frame> FnOnce(&mut &'frame [u8]) -> Result<ResultMetadata<'frame>, ErrorT>,
        {
            let deserialized_metadata_and_raw_rows: Yoke<
                (ResultMetadataWrapper<'static>, &'static [u8]),
                BytesWrapper,
            > = Yoke::try_attach_to_cart(BytesWrapper { inner: frame }, |mut slice| {
                let metadata = deserializer(&mut slice)?;
                let row_count_and_raw_rows = slice;
                Ok((ResultMetadataWrapper(metadata), row_count_and_raw_rows))
            })?;

            let (_metadata, raw_rows) = deserialized_metadata_and_raw_rows.get();
            let raw_rows_with_count = deserialized_metadata_and_raw_rows
                .backing_cart()
                .inner
                .slice_ref(raw_rows);

            Ok((
                Self {
                    metadata_and_raw_rows: deserialized_metadata_and_raw_rows
                        .map_project(|(metadata, _), _| metadata),
                },
                raw_rows_with_count,
            ))
        }
    }
}
use self_borrowed_metadata::SelfBorrowedMetadataContainer;

use super::custom_type_parser::CustomTypeParser;

/// RESULT:Rows response, in partially serialized form.
///
/// Paging state and metadata are deserialized, rows remain serialized.
#[derive(Debug, Clone)]
pub struct DeserializedMetadataAndRawRows {
    metadata: ResultMetadataHolder,
    rows_count: usize,
    raw_rows: Bytes,
    trie_rows: Option<Arc<TrieRowsStorage>>,
    raw_metadata_and_rows_bytes_size: usize,
}

impl DeserializedMetadataAndRawRows {
    /// Returns the metadata associated with this response
    /// (table and column specifications).
    #[inline]
    pub fn metadata(&self) -> &ResultMetadata<'_> {
        self.metadata.inner()
    }

    /// Whether the metadata is the cached metadata the request was sent with,
    /// because the server sent none, rather than metadata from the response.
    #[inline]
    pub fn metadata_is_cached(&self) -> bool {
        matches!(self.metadata, ResultMetadataHolder::SharedCached(_))
    }

    /// Returns the number of rows that the RESULT:Rows contain.
    #[inline]
    pub fn rows_count(&self) -> usize {
        self.rows_count
    }

    /// Returns the serialized size of the raw rows.
    #[inline]
    pub fn rows_bytes_size(&self) -> usize {
        match &self.trie_rows {
            Some(trie) => trie.raw_bytes_size(),
            None => self.raw_rows.len(),
        }
    }

    /// Returns the serialized size of the raw metadata and raw rows.
    #[inline]
    pub fn metadata_and_rows_bytes_size(&self) -> usize {
        self.raw_metadata_and_rows_bytes_size
    }

    /// Creates an empty [DeserializedMetadataAndRawRows].
    // Preferred to implementing Default, because users shouldn't be encouraged to create
    // empty DeserializedMetadataAndRawRows.
    #[inline]
    pub fn mock_empty() -> Self {
        Self {
            metadata: ResultMetadataHolder::mock_empty(),
            rows_count: 0,
            raw_rows: Bytes::new(),
            trie_rows: None,
            raw_metadata_and_rows_bytes_size: 0,
        }
    }

    pub(crate) fn into_inner(
        self,
    ) -> (
        ResultMetadataHolder,
        usize,
        Bytes,
        Option<Arc<TrieRowsStorage>>,
    ) {
        (
            self.metadata,
            self.rows_count,
            self.raw_rows,
            self.trie_rows,
        )
    }

    /// Creates a typed iterator over the rows that lazily deserializes
    /// rows in the result.
    ///
    /// Returns Err if the schema of returned result doesn't match R.
    #[inline]
    pub fn rows_iter<'frame, 'metadata, R: DeserializeRow<'frame, 'metadata>>(
        &'frame self,
    ) -> StdResult<TypedRowIterator<'frame, 'metadata, R>, TypeCheckError>
    where
        'frame: 'metadata,
    {
        let raw = match &self.trie_rows {
            Some(trie) => RawRowIterator::new_trie(self.metadata.inner().col_specs(), trie),
            None => RawRowIterator::new(
                self.rows_count,
                self.metadata.inner().col_specs(),
                FrameSlice::new(&self.raw_rows),
            ),
        };
        TypedRowIterator::new(raw)
    }

    /// Returns the backing `TRIE_ROWS` storage if this response was received as `RESULT::TrieRows (0x40)`.
    pub fn trie_rows(&self) -> Option<&Arc<TrieRowsStorage>> {
        self.trie_rows.as_ref()
    }

    /// Allows to retrieve raw rows, without the need for deserialization.
    pub fn raw_rows(&self) -> &Bytes {
        &self.raw_rows
    }
}

/// Represents the result of a CQL `RESULT` response.
#[derive(Debug)]
pub enum Result {
    /// A result with no associated data.
    Void,
    /// A result with metadata and rows.
    Rows((DeserializedMetadataAndRawRows, PagingStateResponse)),
    /// A result indicating that a keyspace was set as an effect
    /// of the executed request.
    SetKeyspace(SetKeyspace),
    /// A result indicating that a statement was prepared
    /// as an effect of the `PREPARE` request.
    Prepared(Prepared),
    /// A result indicating that a schema change occurred
    /// as an effect of the executed request.
    SchemaChange(SchemaChange),
}

fn deser_type_generic<'frame, 'result, StrT: Into<Cow<'result, str>>>(
    buf: &mut &'frame [u8],
    read_string: fn(&mut &'frame [u8]) -> StdResult<StrT, LowLevelDeserializationError>,
    read_custom_type: fn(&'frame str) -> StdResult<ColumnType<'result>, CustomTypeParseError>,
) -> StdResult<ColumnType<'result>, CqlTypeParseError> {
    use ColumnType::*;
    use NativeType::*;
    let id =
        types::read_short(buf).map_err(|err| CqlTypeParseError::TypeIdParseError(err.into()))?;
    Ok(match id {
        0x0000 => {
            let type_str: &'frame str =
                types::read_string(buf).map_err(CqlTypeParseError::CustomTypeNameParseError)?;
            read_custom_type(type_str).map_err(CqlTypeParseError::CustomTypeParseError)?
        }
        0x0001 => Native(Ascii),
        0x0002 => Native(BigInt),
        0x0003 => Native(Blob),
        0x0004 => Native(Boolean),
        0x0005 => Native(Counter),
        0x0006 => Native(Decimal),
        0x0007 => Native(Double),
        0x0008 => Native(Float),
        0x0009 => Native(Int),
        0x000B => Native(Timestamp),
        0x000C => Native(Uuid),
        0x000D => Native(Text),
        0x000E => Native(Varint),
        0x000F => Native(Timeuuid),
        0x0010 => Native(Inet),
        0x0011 => Native(Date),
        0x0012 => Native(Time),
        0x0013 => Native(SmallInt),
        0x0014 => Native(TinyInt),
        0x0015 => Native(Duration),
        0x0020 => Collection {
            frozen: false,
            typ: CollectionType::List(Box::new(deser_type_generic(
                buf,
                read_string,
                read_custom_type,
            )?)),
        },
        0x0021 => Collection {
            frozen: false,
            typ: CollectionType::Map(
                Box::new(deser_type_generic(buf, read_string, read_custom_type)?),
                Box::new(deser_type_generic(buf, read_string, read_custom_type)?),
            ),
        },
        0x0022 => Collection {
            frozen: false,
            typ: CollectionType::Set(Box::new(deser_type_generic(
                buf,
                read_string,
                read_custom_type,
            )?)),
        },
        0x0030 => {
            let keyspace_name =
                read_string(buf).map_err(CqlTypeParseError::UdtKeyspaceNameParseError)?;
            let type_name = read_string(buf).map_err(CqlTypeParseError::UdtNameParseError)?;
            let fields_size: usize = types::read_short(buf)
                .map_err(|err| CqlTypeParseError::UdtFieldsCountParseError(err.into()))?
                .into();

            let mut field_types: Vec<(Cow<'result, str>, ColumnType)> =
                Vec::with_capacity(fields_size);

            for _ in 0..fields_size {
                let field_name =
                    read_string(buf).map_err(CqlTypeParseError::UdtFieldNameParseError)?;
                let field_type = deser_type_generic(buf, read_string, read_custom_type)?;

                field_types.push((field_name.into(), field_type));
            }

            UserDefinedType {
                frozen: false,
                definition: Arc::new(self::UserDefinedType {
                    name: type_name.into(),
                    keyspace: keyspace_name.into(),
                    field_types,
                }),
            }
        }
        0x0031 => {
            let len: usize = types::read_short(buf)
                .map_err(|err| CqlTypeParseError::TupleLengthParseError(err.into()))?
                .into();
            let mut types = Vec::with_capacity(len);
            for _ in 0..len {
                types.push(deser_type_generic(buf, read_string, read_custom_type)?);
            }
            Tuple(types)
        }
        id => {
            return Err(CqlTypeParseError::TypeNotImplemented(id));
        }
    })
}

fn deser_type_borrowed<'frame>(
    buf: &mut &'frame [u8],
) -> StdResult<ColumnType<'frame>, CqlTypeParseError> {
    deser_type_generic(buf, |buf| types::read_string(buf), CustomTypeParser::parse)
}

fn deser_type_owned(buf: &mut &[u8]) -> StdResult<ColumnType<'static>, CqlTypeParseError> {
    deser_type_generic(
        buf,
        |buf| types::read_string(buf).map(ToOwned::to_owned),
        |type_str| CustomTypeParser::parse(type_str).map(|t| t.into_owned()),
    )
}

/// Deserializes a table spec, be it per-column one or a global one,
/// in the borrowed form.
///
/// This function does not allocate.
/// To obtain TableSpec<'static>, use `.into_owned()` on its result.
fn deser_table_spec<'frame>(
    buf: &mut &'frame [u8],
) -> StdResult<TableSpec<'frame>, TableSpecParseError> {
    let ks_name = types::read_string(buf).map_err(TableSpecParseError::MalformedKeyspaceName)?;
    let table_name = types::read_string(buf).map_err(TableSpecParseError::MalformedTableName)?;
    Ok(TableSpec::borrowed(ks_name, table_name))
}

fn mk_col_spec_parse_error(
    col_idx: usize,
    err: impl Into<ColumnSpecParseErrorKind>,
) -> ColumnSpecParseError {
    ColumnSpecParseError::new(col_idx, err.into())
}

fn deser_col_specs_generic<'frame, 'result>(
    buf: &mut &'frame [u8],
    global_table_spec: Option<TableSpec<'frame>>,
    col_count: usize,
    make_col_spec: fn(&'frame str, ColumnType<'result>, TableSpec<'frame>) -> ColumnSpec<'result>,
    deser_type: fn(&mut &'frame [u8]) -> StdResult<ColumnType<'result>, CqlTypeParseError>,
) -> StdResult<Vec<ColumnSpec<'result>>, ColumnSpecParseError> {
    let mut col_specs = Vec::with_capacity(col_count);
    for col_idx in 0..col_count {
        let table_spec = match global_table_spec {
            // If global table spec was provided, we simply clone it to each column spec.
            Some(ref known_spec) => known_spec.clone(),

            // Else, we deserialize the table spec for a column.
            None => deser_table_spec(buf).map_err(|err| mk_col_spec_parse_error(col_idx, err))?,
        };

        let name = types::read_string(buf).map_err(|err| mk_col_spec_parse_error(col_idx, err))?;
        let typ = deser_type(buf).map_err(|err| mk_col_spec_parse_error(col_idx, err))?;
        let col_spec = make_col_spec(name, typ, table_spec);
        col_specs.push(col_spec);
    }
    Ok(col_specs)
}

/// Deserializes col specs (part of ResultMetadata or PreparedMetadata)
/// in the borrowed form.
///
/// To avoid needless allocations, it is advised to pass `global_table_spec`
/// in the borrowed form, so that cloning it is cheap.
fn deser_col_specs_borrowed<'frame>(
    buf: &mut &'frame [u8],
    global_table_spec: Option<TableSpec<'frame>>,
    col_count: usize,
) -> StdResult<Vec<ColumnSpec<'frame>>, ColumnSpecParseError> {
    deser_col_specs_generic(
        buf,
        global_table_spec,
        col_count,
        ColumnSpec::borrowed,
        deser_type_borrowed,
    )
}

/// Deserializes col specs (part of ResultMetadata or PreparedMetadata)
/// in the owned form.
///
/// To avoid needless allocations, it is advised to pass `global_table_spec`
/// in the borrowed form, so that cloning it is cheap.
fn deser_col_specs_owned<'frame>(
    buf: &mut &'frame [u8],
    global_table_spec: Option<TableSpec<'frame>>,
    col_count: usize,
) -> StdResult<Vec<ColumnSpec<'static>>, ColumnSpecParseError> {
    let result: StdResult<Vec<ColumnSpec<'static>>, ColumnSpecParseError> = deser_col_specs_generic(
        buf,
        global_table_spec,
        col_count,
        |name: &str, typ, table_spec: TableSpec| {
            ColumnSpec::owned(name.to_owned(), typ, table_spec.into_owned())
        },
        deser_type_owned,
    );

    result
}

/// The flags, column count and paging state, which start result metadata.
struct ResultMetadataHeader {
    col_count: usize,
    global_tables_spec: bool,
    metadata_presence: MetadataPresence,
    paging_state: PagingStateResponse,
}

impl ResultMetadataHeader {
    fn deserialize(
        buf: &mut &[u8],
        features: &ProtocolFeatures,
    ) -> StdResult<Self, ResultMetadataParseError> {
        let flags = types::read_int(buf)
            .map_err(|err| ResultMetadataParseError::FlagsParseError(err.into()))?;
        let global_tables_spec = flags & 0x0001 != 0;
        let has_more_pages = flags & 0x0002 != 0;
        let no_metadata = flags & 0x0004 != 0;
        let metadata_changed = features.result_metadata_id_in_use() && (flags & 0x0008 != 0);

        let metadata_presence = match (no_metadata, metadata_changed) {
            (true, true) => {
                return Err(ResultMetadataParseError::IdPresentForEmptyMetadata);
            }
            (true, false) => MetadataPresence::NoMetadata,
            (false, true) => MetadataPresence::MetadataWithNewId,
            (false, false) => MetadataPresence::JustMetadata,
        };

        let col_count =
            types::read_int_length(buf).map_err(ResultMetadataParseError::ColumnCountParseError)?;

        let raw_paging_state = has_more_pages
            .then(|| {
                types::read_bytes(buf).map_err(ResultMetadataParseError::PagingStateParseError)
            })
            .transpose()?;

        let paging_state = PagingStateResponse::new_from_raw_bytes(raw_paging_state);

        Ok(Self {
            col_count,
            global_tables_spec,
            metadata_presence,
            paging_state,
        })
    }
}

fn deser_result_metadata(
    buf: &mut &[u8],
    features: &ProtocolFeatures,
) -> StdResult<(ResultMetadata<'static>, PagingStateResponse), ResultMetadataParseError> {
    let ResultMetadataHeader {
        col_count,
        global_tables_spec,
        metadata_presence,
        paging_state,
    } = ResultMetadataHeader::deserialize(buf, features)?;

    let metadata_changed = matches!(metadata_presence, MetadataPresence::MetadataWithNewId);
    let metadata = if matches!(metadata_presence, MetadataPresence::NoMetadata) {
        // The header rules out a new metadata id without metadata.
        ResultMetadata {
            id: None,
            col_count,
            col_specs: Box::default(),
            trie_layout: None,
        }
    } else {
        deser_result_metadata_body_owned(buf, col_count, global_tables_spec, metadata_changed)?
    };
    Ok((metadata, paging_state))
}

impl DeserializedMetadataAndRawRows {
    /// Deserializes RESULT:Rows: its metadata and rows count. Keeps rows in the serialized form.
    ///
    /// If metadata is cached (in the PreparedStatement), it is reused (shared) from cache
    /// instead of deserializing.
    fn deserialize(
        mut frame: Bytes,
        cached_metadata: Option<&Arc<ResultMetadata<'static>>>,
        features: &ProtocolFeatures,
    ) -> StdResult<(Self, PagingStateResponse), ResultMetadataAndRowsCountParseError> {
        let ResultMetadataHeader {
            col_count,
            global_tables_spec,
            metadata_presence,
            paging_state,
        } = types::parse_prefix(&mut frame, |buf| {
            ResultMetadataHeader::deserialize(buf, features)
        })?;
        let no_metadata = matches!(metadata_presence, MetadataPresence::NoMetadata);

        let raw_metadata_and_rows_bytes_size = frame.len();
        let (metadata_deserialized, row_count_and_raw_rows) = match cached_metadata {
            Some(cached) if no_metadata => {
                // Server sent no metadata, but we have metadata cached. This means that we asked the server
                // not to send metadata in the response as an optimization. We use cached metadata instead.
                (
                    ResultMetadataHolder::SharedCached(Arc::clone(cached)),
                    frame,
                )
            }
            None if no_metadata => {
                // Server sent no metadata and we have no metadata cached. Having no metadata cached,
                // we wouldn't have asked the server for skipping metadata. Therefore, this is most probably
                // not a SELECT, because in such case the server would send empty metadata both in Prepared
                // and in Result responses.
                (ResultMetadataHolder::mock_empty(), frame)
            }
            Some(_) | None => {
                // Two possibilities:
                // 1) no cached_metadata provided. Server is supposed to provide the result metadata.
                // 2) cached metadata present (so we should have asked for skipping metadata),
                //    but the server sent result metadata anyway.
                // In case 1 we have to deserialize result metadata. In case 2 we choose to do that,
                // too, because it's suspicious, so we had better use the new metadata just in case.
                // Also, we simply need to advance the buffer pointer past metadata, and this requires
                // parsing metadata.

                let metadata_changed =
                    matches!(metadata_presence, MetadataPresence::MetadataWithNewId);
                let (metadata_container, raw_rows_with_count) =
                    self_borrowed_metadata::SelfBorrowedMetadataContainer::make_deserialized_metadata(
                        frame,
                        |buf| {
                            deser_result_metadata_body_borrowed(
                                buf,
                                col_count,
                                global_tables_spec,
                                metadata_changed,
                            )
                        },
                    )?;
                (
                    ResultMetadataHolder::SelfBorrowed(Box::new(metadata_container)),
                    raw_rows_with_count,
                )
            }
        };

        let mut raw_rows = row_count_and_raw_rows;
        let rows_count = types::parse_prefix(&mut raw_rows, types::read_int_length)
            .map_err(ResultMetadataAndRowsCountParseError::RowsCountParseError)?;

        let rows = Self {
            metadata: metadata_deserialized,
            rows_count,
            raw_rows,
            trie_rows: None,
            raw_metadata_and_rows_bytes_size,
        };

        Ok((rows, paging_state))
    }

    /// Deserializes `RESULT:TrieRows (0x40)`: metadata, `TrieLayoutDescriptor`, and zero-copy
    /// `TrieSegment` slices directly referencing the incoming frame `Bytes`.
    ///
    /// A response without metadata carries no layout either; the layout cached with the
    /// statement's metadata is used instead.
    fn deserialize_trie_rows(
        mut frame: Bytes,
        cached_metadata: Option<&Arc<ResultMetadata<'static>>>,
        features: &ProtocolFeatures,
    ) -> StdResult<(Self, PagingStateResponse), ResultMetadataAndRowsCountParseError> {
        let ResultMetadataHeader {
            col_count,
            global_tables_spec,
            metadata_presence,
            paging_state,
        } = types::parse_prefix(&mut frame, |buf| {
            ResultMetadataHeader::deserialize(buf, features)
        })?;

        let raw_metadata_and_rows_bytes_size = frame.len();
        let (metadata_deserialized, cached_layout, trie_payload_bytes) = match metadata_presence {
            MetadataPresence::NoMetadata => {
                let Some(cached) = cached_metadata else {
                    return Err(ResultMetadataAndRowsCountParseError::TrieRowsParseError(
                        "TRIE_ROWS without metadata, but no metadata is cached".to_string(),
                    ));
                };
                let Some(layout) = cached.trie_layout() else {
                    return Err(ResultMetadataAndRowsCountParseError::TrieRowsParseError(
                        "TRIE_ROWS without metadata, but no TRIE_ROWS layout is cached".to_string(),
                    ));
                };
                (
                    ResultMetadataHolder::SharedCached(Arc::clone(cached)),
                    Some(Arc::clone(layout)),
                    frame,
                )
            }
            MetadataPresence::JustMetadata | MetadataPresence::MetadataWithNewId => {
                let metadata_changed =
                    matches!(metadata_presence, MetadataPresence::MetadataWithNewId);
                let (metadata_container, remaining) =
                    self_borrowed_metadata::SelfBorrowedMetadataContainer::make_deserialized_metadata(
                        frame,
                        |buf| {
                            deser_result_metadata_body_borrowed(
                                buf,
                                col_count,
                                global_tables_spec,
                                metadata_changed,
                            )
                        },
                    )?;
                (
                    ResultMetadataHolder::SelfBorrowed(Box::new(metadata_container)),
                    None,
                    remaining,
                )
            }
        };

        let storage = deser_trie_rows_body(&trie_payload_bytes, cached_layout)
            .map_err(ResultMetadataAndRowsCountParseError::TrieRowsParseError)?;
        let rows_count = storage.total_row_count;
        let rows = Self {
            metadata: metadata_deserialized,
            rows_count,
            raw_rows: Bytes::new(),
            trie_rows: Some(Arc::new(storage)),
            raw_metadata_and_rows_bytes_size,
        };

        Ok((rows, paging_state))
    }
}

/// [`deser_col_specs_borrowed`] or [`deser_col_specs_owned`].
type DeserColSpecs<'frame, 'result> =
    fn(
        &mut &'frame [u8],
        Option<TableSpec<'frame>>,
        usize,
    ) -> StdResult<Vec<ColumnSpec<'result>>, ColumnSpecParseError>;

fn deser_result_metadata_body_generic<'frame, 'result>(
    buf: &mut &'frame [u8],
    col_count: usize,
    global_tables_spec: bool,
    metadata_changed: bool,
    make_id: fn(&'frame [u8]) -> cow_bytes::CowBytes<'result>,
    deser_col_specs: DeserColSpecs<'frame, 'result>,
) -> StdResult<ResultMetadata<'result>, ResultMetadataParseError> {
    let new_metadata_id = metadata_changed
        .then(|| {
            types::read_short_bytes(buf).map_err(ResultMetadataParseError::NewMetadataIdParseError)
        })
        .transpose()?
        .map(make_id);
    let global_table_spec = global_tables_spec
        .then(|| deser_table_spec(buf))
        .transpose()?;

    let col_specs = deser_col_specs(buf, global_table_spec, col_count)?;

    Ok(ResultMetadata {
        id: new_metadata_id,
        col_count,
        col_specs: col_specs.into_boxed_slice(),
        trie_layout: None,
    })
}

/// Deserializes the result metadata that follows its header, in the borrowed form.
fn deser_result_metadata_body_borrowed<'frame>(
    buf: &mut &'frame [u8],
    col_count: usize,
    global_tables_spec: bool,
    metadata_changed: bool,
) -> StdResult<ResultMetadata<'frame>, ResultMetadataParseError> {
    deser_result_metadata_body_generic(
        buf,
        col_count,
        global_tables_spec,
        metadata_changed,
        cow_bytes::CowBytes::Borrowed,
        deser_col_specs_borrowed,
    )
}

/// Deserializes the result metadata that follows its header, in the owned form.
fn deser_result_metadata_body_owned(
    buf: &mut &[u8],
    col_count: usize,
    global_tables_spec: bool,
    metadata_changed: bool,
) -> StdResult<ResultMetadata<'static>, ResultMetadataParseError> {
    deser_result_metadata_body_generic(
        buf,
        col_count,
        global_tables_spec,
        metadata_changed,
        |id| cow_bytes::CowBytes::from(id).into_owned(),
        deser_col_specs_owned,
    )
}

fn deser_prepared_metadata(
    buf: &mut &[u8],
) -> StdResult<PreparedMetadata, PreparedMetadataParseError> {
    let flags = types::read_int(buf)
        .map_err(|err| PreparedMetadataParseError::FlagsParseError(err.into()))?;
    let global_tables_spec = flags & 0x0001 != 0;

    let col_count =
        types::read_int_length(buf).map_err(PreparedMetadataParseError::ColumnCountParseError)?;

    let pk_count: usize =
        types::read_int_length(buf).map_err(PreparedMetadataParseError::PkCountParseError)?;

    let mut pk_indexes = Vec::with_capacity(pk_count);
    for i in 0..pk_count {
        pk_indexes.push(PartitionKeyIndex {
            index: types::read_short(buf)
                .map_err(|err| PreparedMetadataParseError::PkIndexParseError(err.into()))?,
            sequence: i as u16,
        });
    }
    pk_indexes.sort_unstable_by_key(|pki| pki.index);

    let global_table_spec = global_tables_spec
        .then(|| deser_table_spec(buf))
        .transpose()?;

    let col_specs = deser_col_specs_owned(buf, global_table_spec, col_count)?;

    Ok(PreparedMetadata {
        flags,
        col_count,
        pk_indexes,
        col_specs,
    })
}

fn deser_set_keyspace(buf: &mut &[u8]) -> StdResult<SetKeyspace, SetKeyspaceParseError> {
    let keyspace_name = types::read_string(buf)?.to_string();

    Ok(SetKeyspace { keyspace_name })
}

fn deser_prepared(
    buf: &mut &[u8],
    features: &ProtocolFeatures,
) -> StdResult<Prepared, PreparedParseError> {
    let id = types::read_short_bytes(buf)
        .map_err(PreparedParseError::IdParseError)?
        .to_owned()
        .into();
    let result_metadata_id = features
        .result_metadata_id_in_use()
        .then(|| {
            let id = types::read_short_bytes(buf)
                .map_err(PreparedParseError::ResultMetadataIdParseError)?;
            Ok(id)
        })
        .transpose()?
        .map(|x| cow_bytes::CowBytes::from(x).into_owned());

    let prepared_metadata =
        deser_prepared_metadata(buf).map_err(PreparedParseError::PreparedMetadataParseError)?;
    let (mut result_metadata, paging_state_response) = deser_result_metadata(buf, features)
        .map_err(PreparedParseError::ResultMetadataParseError)?;
    // It makes more sense to use the field from prepared, rather than from result metadata stored in prepared.
    result_metadata.id = result_metadata_id;
    if let PagingStateResponse::HasMorePages { state } = paging_state_response {
        return Err(PreparedParseError::NonZeroPagingState(
            state
                .as_bytes_slice()
                .cloned()
                .unwrap_or_else(|| Arc::from([])),
        ));
    }

    Ok(Prepared {
        id,
        prepared_metadata,
        result_metadata,
    })
}

fn read_u8_trie(buf: &mut &[u8]) -> StdResult<u8, String> {
    if buf.is_empty() {
        return Err("Unexpected EOF reading byte".to_string());
    }
    let b = buf[0];
    *buf = &buf[1..];
    Ok(b)
}

fn read_nonneg_i32_vint_trie(buf: &mut &[u8], label: &str) -> StdResult<usize, String> {
    let raw = read_unsigned_vint_u32(buf)?;
    if raw > i32::MAX as u32 {
        return Err(format!("{label} out of i32 range: {raw}"));
    }
    Ok(raw as usize)
}

fn read_bounded_count_trie(
    buf: &mut &[u8],
    min_elem_bytes: usize,
    label: &str,
) -> StdResult<usize, String> {
    let raw = read_unsigned_vint_u32(buf)?;
    if raw > i32::MAX as u32 {
        return Err(format!("{label} count out of i32 range: {raw}"));
    }
    let count = raw as usize;
    if min_elem_bytes > 0 && count > buf.len() / min_elem_bytes {
        return Err(format!(
            "{label} count {count} exceeds remaining frame bytes {}",
            buf.len()
        ));
    }
    Ok(count)
}

fn deser_trie_layout(buf: &mut &[u8]) -> StdResult<TrieLayoutDescriptor, String> {
    let partitioner_id = read_u8_trie(buf)?;
    if partitioner_id > 2 {
        return Err(format!("Unsupported partitioner id: {partitioner_id}"));
    }

    let pk_count = read_bounded_count_trie(buf, 2, "partitionKeyTypes")?;
    let mut partition_key_types = Vec::with_capacity(pk_count.min(64));
    for _ in 0..pk_count {
        partition_key_types.push(deser_type_owned(buf).map_err(|e| e.to_string())?);
    }

    let ck_count = read_bounded_count_trie(buf, 3, "clusteringComponents")?;
    let mut clustering_components = Vec::with_capacity(ck_count.min(64));
    for _ in 0..ck_count {
        let base_type = deser_type_owned(buf).map_err(|e| e.to_string())?;
        let reversed = read_u8_trie(buf)? != 0;
        clustering_components.push(ClusteringComponent {
            base_type,
            reversed,
        });
    }

    let slot_count = read_bounded_count_trie(buf, 1, "projectionSlots")?;
    let mut projection_slots = Vec::with_capacity(slot_count.min(256));
    for _ in 0..slot_count {
        let source_kind = read_u8_trie(buf)?;
        let (index, complex_kind, cell_path_type) = match source_kind {
            SOURCE_PK_COMP | SOURCE_CK_COMP => {
                let index = read_nonneg_i32_vint_trie(buf, "projectionSlot.index")?;
                let (key, component_count) = if source_kind == SOURCE_PK_COMP {
                    ("partition", partition_key_types.len())
                } else {
                    ("clustering", clustering_components.len())
                };
                if index >= component_count {
                    return Err(format!(
                        "Projection slot {key} key component {index} out of range for {component_count} components"
                    ));
                }
                (index, COMPLEX_NONE, None)
            }
            SOURCE_STATIC_COMPLEX | SOURCE_REGULAR_COMPLEX => {
                let ck = read_u8_trie(buf)?;
                if !matches!(ck, COMPLEX_MAP | COMPLEX_SET | COMPLEX_LIST | COMPLEX_UDT) {
                    return Err(format!("Invalid projection slot complex kind: {ck}"));
                }
                let pt = deser_type_owned(buf).map_err(|e| e.to_string())?;
                (0, ck, Some(pt))
            }
            k if k <= SOURCE_REGULAR_SIMPLE => (0, COMPLEX_NONE, None),
            _ => return Err(format!("Invalid projection source_kind: {source_kind}")),
        };
        projection_slots.push(ProjectionSlot {
            source_kind,
            index,
            complex_kind,
            cell_path_type,
        });
    }

    Ok(TrieLayoutDescriptor {
        partitioner_id,
        partition_key_types,
        clustering_components,
        projection_slots,
    })
}

/// Reads `count` `(trieColId, resultSlot)` pairs of a segment column remap. `mapped_slots`
/// marks the result slots already mapped in this segment, as each slot has one source.
fn deser_trie_column_map(
    buf: &mut &[u8],
    mapped_slots: &mut [bool],
    label: &str,
) -> StdResult<Vec<(usize, usize)>, String> {
    let slot_count = mapped_slots.len();
    let count = read_bounded_count_trie(buf, 2, label)?;
    if count > slot_count {
        return Err(format!(
            "{label} count {count} exceeds {slot_count} projection slots"
        ));
    }
    let mut map = Vec::with_capacity(count);
    for _ in 0..count {
        let trie_col_id = read_nonneg_i32_vint_trie(buf, "trieColId")?;
        let result_slot = read_nonneg_i32_vint_trie(buf, "resultSlot")?;
        let Some(mapped) = mapped_slots.get_mut(result_slot) else {
            return Err(format!(
                "{label} result slot {result_slot} out of range for {slot_count} projection slots"
            ));
        };
        if *mapped {
            return Err(format!("{label} maps result slot {result_slot} twice"));
        }
        *mapped = true;
        map.push((trie_col_id, result_slot));
    }
    Ok(map)
}

/// Deserializes the `TRIE_ROWS` layout (unless `cached_layout` is given, for responses without
/// metadata) and segments.
fn deser_trie_rows_body(
    payload: &Bytes,
    cached_layout: Option<Arc<TrieLayoutDescriptor>>,
) -> StdResult<TrieRowsStorage, String> {
    let mut buf: &[u8] = payload.as_ref();
    let layout = match cached_layout {
        Some(layout) => layout,
        None => Arc::new(deser_trie_layout(&mut buf)?),
    };
    let slot_count = layout.projection_slots.len();
    let segment_count = read_bounded_count_trie(&mut buf, 3, "segments")?;
    let mut segments = Vec::with_capacity(segment_count.min(256));

    for _ in 0..segment_count {
        let segment_flags = read_u8_trie(&mut buf)?;
        if (segment_flags & !SEGMENT_FLAGS_KNOWN) != 0 {
            return Err(format!(
                "Unknown TRIE_ROWS segment flags: 0x{segment_flags:02x}"
            ));
        }
        let has_row_order = (segment_flags & SEGMENT_FLAG_HAS_ROW_ORDER) != 0;
        if has_row_order && segment_count != 1 {
            return Err(format!(
                "TRIE_ROWS row order requires exactly one segment, got {segment_count}"
            ));
        }
        let segment_row_count = read_nonneg_i32_vint_trie(&mut buf, "segmentRowCount")?;
        if segment_row_count == 0 {
            return Err("TrieRows segment must contain at least one row".to_string());
        }
        let single_partition_key = if (segment_flags & SEGMENT_FLAG_SINGLE_PARTITION) != 0 {
            let pk_len = read_bounded_count_trie(&mut buf, 1, "singlePartitionKey")?;
            let pk_slice = &buf[..pk_len];
            buf = &buf[pk_len..];
            Some(payload.slice_ref(pk_slice))
        } else {
            None
        };

        let (static_column_map, regular_column_map) =
            if (segment_flags & SEGMENT_FLAG_HAS_COLUMN_REMAP) != 0 {
                let mut mapped_slots = vec![false; slot_count];
                (
                    deser_trie_column_map(&mut buf, &mut mapped_slots, "staticColumnMap")?,
                    deser_trie_column_map(&mut buf, &mut mapped_slots, "regularColumnMap")?,
                )
            } else {
                (Vec::new(), Vec::new())
            };

        let trie_len = read_bounded_count_trie(&mut buf, 1, "liveTrieBytes")?;
        let trie_slice = &buf[..trie_len];
        buf = &buf[trie_len..];
        let live_trie_bytes = payload.slice_ref(trie_slice);
        let row_order = if has_row_order {
            Some(deser_trie_row_order(&mut buf, segment_row_count)?)
        } else {
            None
        };

        segments.push(TrieSegment {
            segment_flags,
            segment_row_count,
            single_partition_key,
            static_column_map,
            regular_column_map,
            live_trie_bytes,
            row_order,
        });
    }

    TrieRowsStorage::try_new(layout, segments)
}

/// Reads `row_count` row indexes that must form a permutation of `0..row_count`.
fn deser_trie_row_order(buf: &mut &[u8], row_count: usize) -> StdResult<Vec<u32>, String> {
    if buf.len() < row_count {
        return Err(format!(
            "TRIE_ROWS row order of {row_count} entries exceeds remaining frame bytes {}",
            buf.len()
        ));
    }
    let mut order = Vec::with_capacity(row_count);
    let mut seen = vec![false; row_count];
    for _ in 0..row_count {
        let idx = read_unsigned_vint_u32(buf)?;
        let slot = seen.get_mut(idx as usize).ok_or_else(|| {
            format!("TRIE_ROWS row order index {idx} out of range 0..{row_count}")
        })?;
        if *slot {
            return Err(format!("Duplicate TRIE_ROWS row order index {idx}"));
        }
        *slot = true;
        order.push(idx);
    }
    Ok(order)
}

fn deser_schema_change(buf: &mut &[u8]) -> StdResult<SchemaChange, SchemaChangeEventParseError> {
    Ok(SchemaChange {
        event: SchemaChangeEvent::deserialize(buf)?,
    })
}

impl Result {
    /// Deserializes a CQL `RESULT` response from the provided buffer.
    ///
    /// Reuses cached metadata if provided, otherwise deserializes it.
    pub fn deserialize(
        mut buf_bytes: Bytes,
        cached_metadata: Option<&Arc<ResultMetadata<'static>>>,
        features: &ProtocolFeatures,
    ) -> StdResult<Result, CqlResultParseError> {
        use self::Result::*;
        Ok(
            match types::parse_prefix(&mut buf_bytes, types::read_int)
                .map_err(|err| CqlResultParseError::ResultIdParseError(err.into()))?
            {
                0x0001 => Void,
                0x0002 => Rows(DeserializedMetadataAndRawRows::deserialize(
                    buf_bytes,
                    cached_metadata,
                    features,
                )?),
                0x0003 => SetKeyspace(deser_set_keyspace(&mut &*buf_bytes)?),
                0x0004 => Prepared(deser_prepared(&mut &*buf_bytes, features)?),
                0x0005 => SchemaChange(deser_schema_change(&mut &*buf_bytes)?),
                0x0040 if features.is_trie_format_enabled() => {
                    Rows(DeserializedMetadataAndRawRows::deserialize_trie_rows(
                        buf_bytes,
                        cached_metadata,
                        features,
                    )?)
                }
                id => return Err(CqlResultParseError::UnknownResultId(id)),
            },
        )
    }
}

// This is not #[cfg(test)], because it is used by scylla crate.
// Unfortunately, this attribute does not apply recursively to
// child items. Therefore, every test-only `pub` item here must
// have the specifier, too.
#[doc(hidden)]
mod test_utils {
    use std::num::TryFromIntError;

    use bytes::BufMut;

    use super::*;

    pub(crate) fn serialize_table_spec(
        table_spec: &TableSpec<'_>,
        buf: &mut impl BufMut,
    ) -> StdResult<(), TryFromIntError> {
        types::write_string(table_spec.ks_name(), buf)?;
        types::write_string(table_spec.table_name(), buf)?;

        Ok(())
    }

    fn column_type_id(typ: &ColumnType<'_>) -> u16 {
        use NativeType::*;
        #[deny(clippy::wildcard_enum_match_arm)]
        match typ {
            ColumnType::Native(Ascii) => 0x0001,
            ColumnType::Native(BigInt) => 0x0002,
            ColumnType::Native(Blob) => 0x0003,
            ColumnType::Native(Boolean) => 0x0004,
            ColumnType::Native(Counter) => 0x0005,
            ColumnType::Native(Decimal) => 0x0006,
            ColumnType::Native(Double) => 0x0007,
            ColumnType::Native(Float) => 0x0008,
            ColumnType::Native(Int) => 0x0009,
            ColumnType::Native(Timestamp) => 0x000B,
            ColumnType::Native(Uuid) => 0x000C,
            ColumnType::Native(Text) => 0x000D,
            ColumnType::Native(Varint) => 0x000E,
            ColumnType::Native(Timeuuid) => 0x000F,
            ColumnType::Native(Inet) => 0x0010,
            ColumnType::Native(Date) => 0x0011,
            ColumnType::Native(Time) => 0x0012,
            ColumnType::Native(SmallInt) => 0x0013,
            ColumnType::Native(TinyInt) => 0x0014,
            ColumnType::Native(Duration) => 0x0015,
            ColumnType::Collection {
                typ: CollectionType::List(_),
                ..
            } => 0x0020,
            ColumnType::Collection {
                typ: CollectionType::Map(_, _),
                ..
            } => 0x0021,
            ColumnType::Collection {
                typ: CollectionType::Set(_),
                ..
            } => 0x0022,
            ColumnType::Vector { .. } => {
                unimplemented!();
            }
            ColumnType::UserDefinedType { .. } => 0x0030,
            ColumnType::Tuple(_) => 0x0031,
            // Catch future variants from #[non_exhaustive] enums.
            ColumnType::Native(_) | ColumnType::Collection { .. } | _ => unreachable!(),
        }
    }

    // Only for use in tests
    pub(crate) fn serialize_column_type(
        typ: &ColumnType<'_>,
        buf: &mut impl BufMut,
    ) -> StdResult<(), TryFromIntError> {
        let id = column_type_id(typ);
        types::write_short(id, buf);

        #[deny(clippy::wildcard_enum_match_arm)]
        match typ {
            // Simple types
            ColumnType::Native(_) => (),

            ColumnType::Collection {
                typ: CollectionType::List(elem_type),
                ..
            }
            | ColumnType::Collection {
                typ: CollectionType::Set(elem_type),
                ..
            } => {
                serialize_column_type(elem_type, buf)?;
            }
            ColumnType::Collection {
                typ: CollectionType::Map(key_type, value_type),
                ..
            } => {
                serialize_column_type(key_type, buf)?;
                serialize_column_type(value_type, buf)?;
            }
            ColumnType::Tuple(types) => {
                types::write_short_length(types.len(), buf)?;
                for typ in types.iter() {
                    serialize_column_type(typ, buf)?;
                }
            }
            ColumnType::Vector { .. } => {
                unimplemented!()
            }
            ColumnType::UserDefinedType {
                definition: udt, ..
            } => {
                types::write_string(&udt.keyspace, buf)?;
                types::write_string(&udt.name, buf)?;
                types::write_short_length(udt.field_types.len(), buf)?;
                for (field_name, field_type) in udt.field_types.iter() {
                    types::write_string(field_name, buf)?;
                    serialize_column_type(field_type, buf)?;
                }
            }
            // Catch future variants from #[non_exhaustive] enums.
            ColumnType::Collection { .. } | _ => unreachable!(),
        }

        Ok(())
    }

    impl<'a> ResultMetadata<'a> {
        #[inline]
        #[doc(hidden)]
        pub fn new_for_test(col_count: usize, col_specs: Vec<ColumnSpec<'a>>) -> Self {
            Self {
                id: None,
                col_count,
                col_specs: col_specs.into_boxed_slice(),
                trie_layout: None,
            }
        }

        #[inline]
        #[doc(hidden)]
        pub fn with_id_for_test(mut self, id: &'static [u8]) -> Self {
            self.id = Some(cow_bytes::CowBytes::Borrowed(id));
            self
        }

        /// Serializes the metadata in the CQL wire format.
        ///
        /// Lets test tooling, like `scylla-proxy`, forge `RESULT::Rows` responses.
        /// If `paging_state` is `Some`, the metadata announces more pages.
        pub fn serialize(
            &self,
            buf: &mut impl BufMut,
            no_metadata: bool,
            global_tables_spec: bool,
            paging_state: Option<&[u8]>,
        ) -> StdResult<(), TryFromIntError> {
            let global_table_spec = global_tables_spec
                .then(|| self.col_specs.first().map(|col_spec| col_spec.table_spec()))
                .flatten();

            let mut flags = 0;
            if global_table_spec.is_some() {
                flags |= 0x0001;
            }
            if paging_state.is_some() {
                flags |= 0x0002;
            }
            if no_metadata {
                flags |= 0x0004;
            }
            types::write_int(flags, buf);

            types::write_int_length(self.col_count, buf)?;

            if let Some(paging_state) = paging_state {
                types::write_bytes(paging_state, buf)?;
            }

            if !no_metadata {
                serialize_col_specs(self.col_specs(), global_table_spec, buf)?;
            }

            Ok(())
        }
    }

    fn serialize_col_specs(
        col_specs: &[ColumnSpec<'_>],
        global_table_spec: Option<&TableSpec<'_>>,
        buf: &mut impl BufMut,
    ) -> StdResult<(), TryFromIntError> {
        if let Some(spec) = global_table_spec {
            serialize_table_spec(spec, buf)?;
        }

        for col_spec in col_specs {
            if global_table_spec.is_none() {
                serialize_table_spec(col_spec.table_spec(), buf)?;
            }

            types::write_string(col_spec.name(), buf)?;
            serialize_column_type(col_spec.typ(), buf)?;
        }

        Ok(())
    }

    impl Prepared {
        /// Serializes the response body, without the result kind, in the CQL wire format.
        ///
        /// Lets test tooling, like `scylla-proxy`, forge `RESULT::Prepared` responses.
        /// The result metadata ID is written only if `result_metadata` has one, so it
        /// must be set exactly when the ScyllaDB metadata ID extension was negotiated.
        pub fn serialize(&self, buf: &mut impl BufMut) -> StdResult<(), TryFromIntError> {
            types::write_short_bytes(&self.id, buf)?;
            if let Some(result_metadata_id) = self.result_metadata.id() {
                types::write_short_bytes(result_metadata_id, buf)?;
            }

            let metadata = &self.prepared_metadata;
            // Table specs are always written per column, so no flag is set.
            types::write_int(0, buf);
            types::write_int_length(metadata.col_count, buf)?;
            types::write_int_length(metadata.pk_indexes.len(), buf)?;
            // `pk_indexes` are sorted by bind marker, but they go on the wire
            // in the partition key order.
            let mut pk_indexes = metadata.pk_indexes.clone();
            pk_indexes.sort_unstable_by_key(|pk_index| pk_index.sequence);
            for pk_index in pk_indexes {
                types::write_short(pk_index.index, buf);
            }
            serialize_col_specs(&metadata.col_specs, None, buf)?;

            self.result_metadata.serialize(buf, false, false, None)
        }
    }

    impl DeserializedMetadataAndRawRows {
        #[doc(hidden)]
        #[inline]
        pub fn new_for_test(
            metadata: ResultMetadata<'static>,
            rows_count: usize,
            raw_rows: Bytes,
        ) -> Self {
            Self {
                metadata: ResultMetadataHolder::SharedCached(Arc::new(metadata)),
                rows_count,
                raw_rows,
                trie_rows: None,
                raw_metadata_and_rows_bytes_size: 0,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::*;
    use crate::frame::ProtocolVersion;
    use crate::frame::trie::SOURCE_STATIC_SIMPLE;

    #[test]
    fn prepared_serialization_roundtrip() {
        let col_spec = |name: &str| {
            ColumnSpec::owned(
                name.to_owned(),
                ColumnType::Native(NativeType::Int),
                TableSpec::owned("ks".to_owned(), "t".to_owned()),
            )
        };
        let mut prepared = Prepared {
            id: Bytes::from_static(b"id"),
            prepared_metadata: PreparedMetadata {
                flags: 0,
                col_count: 3,
                // The partition key is (c, a).
                pk_indexes: vec![
                    PartitionKeyIndex {
                        index: 0,
                        sequence: 1,
                    },
                    PartitionKeyIndex {
                        index: 2,
                        sequence: 0,
                    },
                ],
                col_specs: vec![col_spec("a"), col_spec("b"), col_spec("c")],
            },
            result_metadata: ResultMetadata::new_for_test(1, vec![col_spec("d")]),
        };

        let pk_indexes = |metadata: &PreparedMetadata| {
            metadata
                .pk_indexes
                .iter()
                .map(|pk_index| (pk_index.index, pk_index.sequence))
                .collect::<Vec<_>>()
        };

        // Without and with the ScyllaDB metadata ID extension.
        let mut features = ProtocolFeatures::default();
        for result_metadata_id in [None, Some(Bytes::from_static(b"result_id"))] {
            features.scylla_metadata_id_supported = result_metadata_id.is_some();
            prepared.result_metadata.id = result_metadata_id.map(cow_bytes::CowBytes::Owned);

            let mut buf = BytesMut::new();
            prepared.serialize(&mut buf).unwrap();
            let deserialized = deser_prepared(&mut &buf[..], &features).unwrap();

            assert_eq!(deserialized.id, prepared.id);
            assert_eq!(
                deserialized.result_metadata.id(),
                prepared.result_metadata.id()
            );
            assert_eq!(
                pk_indexes(&deserialized.prepared_metadata),
                pk_indexes(&prepared.prepared_metadata)
            );
            assert_eq!(
                deserialized.prepared_metadata.col_specs,
                prepared.prepared_metadata.col_specs
            );
            assert_eq!(
                deserialized.result_metadata.col_specs(),
                prepared.result_metadata.col_specs()
            );
        }
    }

    fn trie_features() -> ProtocolFeatures {
        let mut features = ProtocolFeatures::default();
        features.protocol_version = ProtocolVersion::V5;
        features.trie_format_enabled = true;
        features
    }

    fn metadata_of(cols: &[(&str, ColumnType<'static>)]) -> ResultMetadata<'static> {
        ResultMetadata::new_for_test(
            cols.len(),
            cols.iter()
                .map(|(name, typ)| {
                    ColumnSpec::owned(
                        (*name).to_owned(),
                        typ.clone(),
                        TableSpec::owned("ks".to_owned(), "t".to_owned()),
                    )
                })
                .collect(),
        )
    }

    /// Writes the `TrieLayoutDescriptor` of a Murmur3 table with an `int` partition key and, if
    /// `with_ck`, an ascending `int` clustering key. `slots` are `(sourceKind, keyIndex)` pairs;
    /// only key slots write their index. Complex slots write it as their complex kind, with an
    /// `int` cell path type.
    fn write_int_table_layout(with_ck: bool, slots: &[(u8, u32)], frame: &mut Vec<u8>) {
        use crate::frame::trie::vint::write_unsigned_vint_u32;

        frame.push(0); // Murmur3
        write_unsigned_vint_u32(1, frame);
        types::write_short(0x0009, frame); // INT
        if with_ck {
            write_unsigned_vint_u32(1, frame);
            types::write_short(0x0009, frame); // INT
            frame.push(0); // ascending
        } else {
            write_unsigned_vint_u32(0, frame);
        }
        write_unsigned_vint_u32(slots.len() as u32, frame);
        for &(kind, idx) in slots {
            frame.push(kind);
            if kind == SOURCE_PK_COMP || kind == SOURCE_CK_COMP {
                write_unsigned_vint_u32(idx, frame);
            } else if kind == SOURCE_STATIC_COMPLEX || kind == SOURCE_REGULAR_COMPLEX {
                frame.push(idx as u8);
                types::write_short(0x0009, frame); // INT
            }
        }
    }

    /// Live trie of partition `pk = 42` of `(pk int, ck int, s text static, v int,
    /// PRIMARY KEY (pk, ck))`: `s = 'static_val'` and rows `ck = 1, 2` with `v = ck * 100`.
    fn static_regular_trie() -> Vec<u8> {
        use crate::frame::trie::byte_comparable::{
            ClusteringComponent, EXCLUDED, encode_clustering, encode_unsigned_varint,
        };
        use crate::frame::trie::on_disk_trie::{TrieWriteEntry, write_deletion_aware_trie};

        let entry = |key: Vec<u8>, payload: Vec<u8>| TrieWriteEntry {
            key,
            descent_payload: Some(payload),
            ascent_payload: None,
        };
        // Cell payload: tag 9, flags 0, timestamp delta 0, value.
        let cell = |value: &[u8]| [&[9u8, 0, 0][..], value].concat();
        let ck_comps = vec![ClusteringComponent {
            base_type: ColumnType::Native(NativeType::Int),
            reversed: false,
        }];
        let mut st_col = vec![EXCLUDED];
        encode_unsigned_varint(0, &mut st_col);
        let mut entries = vec![
            entry(Vec::new(), vec![6]),
            entry(vec![EXCLUDED], vec![8]),
            entry(st_col, cell(b"static_val")),
        ];
        for ck in [1i32, 2i32] {
            let ck_key = encode_clustering(&ck_comps, &[Some(&ck.to_be_bytes())]).unwrap();
            entries.push(entry(ck_key.clone(), vec![8]));
            let mut v_key = ck_key;
            encode_unsigned_varint(0, &mut v_key);
            entries.push(entry(v_key, cell(&(ck * 100).to_be_bytes())));
        }
        write_deletion_aware_trie(&entries, &[])
    }

    type ColumnRemap<'a> = (&'a [(u32, u32)], &'a [(u32, u32)]);

    /// RESULT::TRIE_ROWS of one reversed single-partition segment of `static_regular_trie`.
    /// With `no_metadata` the frame carries neither result metadata nor the layout.
    fn static_regular_trie_rows_frame(
        metadata: &ResultMetadata<'_>,
        no_metadata: bool,
        slots: &[(u8, u32)],
        remap: Option<ColumnRemap<'_>>,
    ) -> Bytes {
        use crate::frame::trie::vint::write_unsigned_vint_u32;
        use crate::frame::trie::{
            SEGMENT_FLAG_HAS_COLUMN_REMAP, SEGMENT_FLAG_HAS_STATIC_ROW, SEGMENT_FLAG_REVERSED,
            SEGMENT_FLAG_SINGLE_PARTITION,
        };

        let trie_bytes = static_regular_trie();
        let mut frame = Vec::new();
        types::write_int(0x0040, &mut frame);
        metadata
            .serialize(&mut frame, no_metadata, true, None)
            .unwrap();
        if !no_metadata {
            write_int_table_layout(true, slots, &mut frame);
        }
        write_unsigned_vint_u32(1, &mut frame); // segments
        let mut flags =
            SEGMENT_FLAG_SINGLE_PARTITION | SEGMENT_FLAG_REVERSED | SEGMENT_FLAG_HAS_STATIC_ROW;
        if remap.is_some() {
            flags |= SEGMENT_FLAG_HAS_COLUMN_REMAP;
        }
        frame.push(flags);
        write_unsigned_vint_u32(2, &mut frame); // segmentRowCount
        write_unsigned_vint_u32(4, &mut frame);
        frame.extend_from_slice(&42i32.to_be_bytes());
        if let Some((static_map, regular_map)) = remap {
            for map in [static_map, regular_map] {
                write_unsigned_vint_u32(map.len() as u32, &mut frame);
                for &(trie_col, slot) in map {
                    write_unsigned_vint_u32(trie_col, &mut frame);
                    write_unsigned_vint_u32(slot, &mut frame);
                }
            }
        }
        write_unsigned_vint_u32(trie_bytes.len() as u32, &mut frame);
        frame.extend_from_slice(&trie_bytes);
        Bytes::from(frame)
    }

    fn pk_ck_s_v_metadata() -> ResultMetadata<'static> {
        metadata_of(&[
            ("pk", ColumnType::Native(NativeType::Int)),
            ("ck", ColumnType::Native(NativeType::Int)),
            ("s", ColumnType::Native(NativeType::Text)),
            ("v", ColumnType::Native(NativeType::Int)),
        ])
    }

    const PK_CK_S_V_SLOTS: [(u8, u32); 4] = [
        (SOURCE_PK_COMP, 0),
        (SOURCE_CK_COMP, 0),
        (SOURCE_STATIC_SIMPLE, 0),
        (SOURCE_REGULAR_SIMPLE, 0),
    ];

    fn trie_rows_of(res: Result) -> DeserializedMetadataAndRawRows {
        let Result::Rows((rows, _paging)) = res else {
            panic!("Expected Result::Rows for TRIE_ROWS");
        };
        assert!(rows.trie_rows().is_some());
        rows
    }

    fn trie_rows_error(res: StdResult<Result, CqlResultParseError>) -> String {
        match res {
            Err(CqlResultParseError::ResultMetadataParseError(
                ResultMetadataAndRowsCountParseError::TrieRowsParseError(msg),
            )) => msg,
            other => panic!("unexpected result {other:?}"),
        }
    }

    #[test]
    fn trie_rows_wire_deserialization_and_lending_iterator() {
        use crate::deserialize::result::RawRowLendingIterator;

        let frame =
            static_regular_trie_rows_frame(&pk_ck_s_v_metadata(), false, &PK_CK_S_V_SLOTS, None);
        let rows = trie_rows_of(Result::deserialize(frame, None, &trie_features()).unwrap());
        assert_eq!(rows.rows_count(), 2);

        // TypedRowIterator path
        let typed: Vec<(i32, i32, &str, i32)> = rows
            .rows_iter::<(i32, i32, &str, i32)>()
            .unwrap()
            .collect::<StdResult<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            typed,
            vec![(42, 2, "static_val", 200), (42, 1, "static_val", 100)]
        );

        // RawRowLendingIterator (QueryPager) path
        let mut lending = RawRowLendingIterator::new(rows);
        for (ck, v) in [(2i32, 200i32), (1, 100)] {
            let mut row = lending.next().unwrap().unwrap();
            let mut next = || {
                row.next()
                    .unwrap()
                    .unwrap()
                    .slice
                    .unwrap()
                    .as_slice()
                    .to_vec()
            };
            assert_eq!(next(), 42i32.to_be_bytes());
            assert_eq!(next(), ck.to_be_bytes());
            assert_eq!(next(), b"static_val");
            assert_eq!(next(), v.to_be_bytes());
            assert!(row.next().is_none());
        }
        assert!(lending.next().is_none());
    }

    #[test]
    fn trie_rows_column_remap_maps_duplicate_projections() {
        // SELECT v, pk, v, s
        let metadata = metadata_of(&[
            ("v", ColumnType::Native(NativeType::Int)),
            ("pk", ColumnType::Native(NativeType::Int)),
            ("v", ColumnType::Native(NativeType::Int)),
            ("s", ColumnType::Native(NativeType::Text)),
        ]);
        let slots = [
            (SOURCE_REGULAR_SIMPLE, 0),
            (SOURCE_PK_COMP, 0),
            (SOURCE_REGULAR_SIMPLE, 0),
            (SOURCE_STATIC_SIMPLE, 0),
        ];
        let remap: ColumnRemap<'_> = (&[(0, 3)], &[(0, 0), (0, 2)]);
        let frame = static_regular_trie_rows_frame(&metadata, false, &slots, Some(remap));
        let rows = trie_rows_of(Result::deserialize(frame, None, &trie_features()).unwrap());
        let typed: Vec<(i32, i32, i32, &str)> = rows
            .rows_iter::<(i32, i32, i32, &str)>()
            .unwrap()
            .collect::<StdResult<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            typed,
            vec![(200, 42, 200, "static_val"), (100, 42, 100, "static_val")]
        );
    }

    #[test]
    fn trie_rows_rejects_column_remap_slot_out_of_range() {
        let remap: ColumnRemap<'_> = (&[], &[(0, 4)]);
        let frame = static_regular_trie_rows_frame(
            &pk_ck_s_v_metadata(),
            false,
            &PK_CK_S_V_SLOTS,
            Some(remap),
        );
        let msg = trie_rows_error(Result::deserialize(frame, None, &trie_features()));
        assert!(
            msg.contains("regularColumnMap result slot 4 out of range for 4 projection slots"),
            "{msg}"
        );
    }

    #[test]
    fn trie_rows_rejects_conflicting_or_excess_column_remap() {
        for (remap, expected) in [
            (
                (&[(0, 2)][..], &[(0, 3), (1, 3)][..]),
                "regularColumnMap maps result slot 3 twice",
            ),
            (
                (&[(0, 2)][..], &[(0, 2)][..]),
                "regularColumnMap maps result slot 2 twice",
            ),
            (
                (&[][..], &[(0, 3); 5][..]),
                "regularColumnMap count 5 exceeds 4 projection slots",
            ),
        ] {
            let frame = static_regular_trie_rows_frame(
                &pk_ck_s_v_metadata(),
                false,
                &PK_CK_S_V_SLOTS,
                Some(remap),
            );
            let msg = trie_rows_error(Result::deserialize(frame, None, &trie_features()));
            assert!(msg.contains(expected), "{msg}");
        }
    }

    #[test]
    fn trie_rows_rejects_invalid_projection_slots() {
        for (slots, expected) in [
            (
                [
                    (SOURCE_PK_COMP, 1),
                    (SOURCE_CK_COMP, 0),
                    (SOURCE_STATIC_SIMPLE, 0),
                    (SOURCE_REGULAR_SIMPLE, 0),
                ],
                "partition key component 1 out of range for 1 components",
            ),
            (
                [
                    (SOURCE_PK_COMP, 0),
                    (SOURCE_CK_COMP, 1),
                    (SOURCE_STATIC_SIMPLE, 0),
                    (SOURCE_REGULAR_SIMPLE, 0),
                ],
                "clustering key component 1 out of range for 1 components",
            ),
            (
                [
                    (SOURCE_PK_COMP, 0),
                    (SOURCE_CK_COMP, 0),
                    (SOURCE_STATIC_SIMPLE, 0),
                    (SOURCE_REGULAR_COMPLEX, 4),
                ],
                "Invalid projection slot complex kind: 4",
            ),
        ] {
            let frame = static_regular_trie_rows_frame(&pk_ck_s_v_metadata(), false, &slots, None);
            let msg = trie_rows_error(Result::deserialize(frame, None, &trie_features()));
            assert!(msg.contains(expected), "{msg}");
        }
    }

    #[test]
    fn trie_rows_without_metadata_uses_layout_cached_with_metadata() {
        let metadata = pk_ck_s_v_metadata();
        let full = static_regular_trie_rows_frame(&metadata, false, &PK_CK_S_V_SLOTS, None);
        let rows = trie_rows_of(Result::deserialize(full, None, &trie_features()).unwrap());
        let layout = Arc::clone(&rows.trie_rows().unwrap().layout);
        let cached = Arc::new(metadata.clone().with_trie_layout(Some(layout)));

        let skipped = static_regular_trie_rows_frame(&metadata, true, &PK_CK_S_V_SLOTS, None);
        let rows = trie_rows_of(
            Result::deserialize(skipped.clone(), Some(&cached), &trie_features()).unwrap(),
        );
        assert!(rows.metadata_is_cached());
        let typed: Vec<(i32, i32, &str, i32)> = rows
            .rows_iter::<(i32, i32, &str, i32)>()
            .unwrap()
            .collect::<StdResult<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            typed,
            vec![(42, 2, "static_val", 200), (42, 1, "static_val", 100)]
        );

        let without_layout = Arc::new(metadata);
        let msg = trie_rows_error(Result::deserialize(
            skipped.clone(),
            Some(&without_layout),
            &trie_features(),
        ));
        assert!(msg.contains("no TRIE_ROWS layout is cached"), "{msg}");
        let msg = trie_rows_error(Result::deserialize(skipped, None, &trie_features()));
        assert!(msg.contains("no metadata is cached"), "{msg}");
    }

    #[test]
    fn trie_rows_is_result_kind_0x40_only_with_trie_format() {
        let frame =
            static_regular_trie_rows_frame(&pk_ck_s_v_metadata(), false, &PK_CK_S_V_SLOTS, None);
        let mut v5 = trie_features();
        v5.trie_format_enabled = false;
        assert!(matches!(
            Result::deserialize(frame.clone(), None, &v5),
            Err(CqlResultParseError::UnknownResultId(0x40))
        ));

        let mut kind_6 = frame.to_vec();
        kind_6[..4].copy_from_slice(&6i32.to_be_bytes());
        assert!(matches!(
            Result::deserialize(Bytes::from(kind_6), None, &trie_features()),
            Err(CqlResultParseError::UnknownResultId(6))
        ));
    }

    const TOP_K_DIMS: u16 = 1536;

    fn top_k_vector(id: i32) -> Vec<f32> {
        (0..TOP_K_DIMS)
            .map(|i| id as f32 + f32::from(i) / 2048.0)
            .collect()
    }

    fn top_k_metadata() -> ResultMetadata<'static> {
        metadata_of(&[
            ("id", ColumnType::Native(NativeType::Int)),
            (
                "vec",
                ColumnType::Vector {
                    typ: Box::new(ColumnType::Native(NativeType::Float)),
                    dimensions: TOP_K_DIMS,
                },
            ),
        ])
    }

    /// `ids` sorted into trie order, which for a multi-partition segment is token order.
    fn top_k_trie_order(ids: &[i32]) -> Vec<i32> {
        use crate::frame::trie::byte_comparable::encode_murmur3_decorated_key;
        let mut sorted = ids.to_vec();
        sorted.sort_by_key(|id| encode_murmur3_decorated_key(&id.to_be_bytes()));
        sorted
    }

    fn top_k_row_order(ids_in_score_order: &[i32]) -> Vec<u8> {
        use crate::frame::trie::vint::write_unsigned_vint_u32;
        let trie_order = top_k_trie_order(ids_in_score_order);
        let mut out = Vec::new();
        for id in ids_in_score_order {
            let idx = trie_order.iter().position(|x| x == id).unwrap();
            write_unsigned_vint_u32(idx as u32, &mut out);
        }
        out
    }

    /// `top_k_metadata` cached with the layout of `top_k_trie_rows_frame`.
    fn top_k_cached_metadata() -> Arc<ResultMetadata<'static>> {
        let slot = |source_kind| ProjectionSlot {
            source_kind,
            index: 0,
            complex_kind: COMPLEX_NONE,
            cell_path_type: None,
        };
        let layout = TrieLayoutDescriptor {
            partitioner_id: 0,
            partition_key_types: vec![ColumnType::Native(NativeType::Int)],
            clustering_components: Vec::new(),
            projection_slots: vec![slot(SOURCE_PK_COMP), slot(SOURCE_REGULAR_SIMPLE)],
        };
        Arc::new(top_k_metadata().with_trie_layout(Some(Arc::new(layout))))
    }

    /// RESULT::TRIE_ROWS without metadata for `SELECT id, vec FROM ks.t ORDER BY vec ANN OF ...
    /// LIMIT K` on `(id int PRIMARY KEY, vec vector<float, 1536>)`: one multi-partition segment
    /// holding `ids`, followed by `row_order` as the bytes after the live trie.
    fn top_k_trie_rows_frame(
        ids: &[i32],
        segment_flags: u8,
        segment_count: u32,
        segment_row_count: u32,
        row_order: &[u8],
    ) -> Bytes {
        use crate::frame::trie::byte_comparable::{
            encode_clustering, encode_murmur3_decorated_key, encode_unsigned_varint,
        };
        use crate::frame::trie::on_disk_trie::{TrieWriteEntry, write_deletion_aware_trie};
        use crate::frame::trie::vint::write_unsigned_vint_u32;

        let mut entries = Vec::new();
        for &id in ids {
            let dk = encode_murmur3_decorated_key(&id.to_be_bytes());
            let mut row_key = dk.clone();
            row_key.extend(encode_clustering(&[], &[]).unwrap());
            let mut cell_key = row_key.clone();
            encode_unsigned_varint(0, &mut cell_key);
            let mut cell = vec![9, 0, 0];
            cell.extend(top_k_vector(id).iter().flat_map(|f| f.to_be_bytes()));
            for (key, payload) in [(dk, vec![6]), (row_key, vec![8]), (cell_key, cell)] {
                entries.push(TrieWriteEntry {
                    key,
                    descent_payload: Some(payload),
                    ascent_payload: None,
                });
            }
        }
        let trie_bytes = write_deletion_aware_trie(&entries, &[]);

        let mut frame = Vec::new();
        types::write_int(0x0040, &mut frame);
        top_k_metadata()
            .serialize(&mut frame, true, false, None)
            .unwrap();
        write_unsigned_vint_u32(segment_count, &mut frame);
        frame.push(segment_flags);
        write_unsigned_vint_u32(segment_row_count, &mut frame);
        write_unsigned_vint_u32(trie_bytes.len() as u32, &mut frame);
        frame.extend_from_slice(&trie_bytes);
        frame.extend_from_slice(row_order);
        Bytes::from(frame)
    }

    #[test]
    fn trie_rows_with_row_order_returns_top_k_in_score_order() {
        use crate::deserialize::result::RawRowLendingIterator;
        use crate::frame::trie::SEGMENT_FLAG_HAS_ROW_ORDER;

        let score_order = [4, 1, 5, 3, 2];
        assert_ne!(top_k_trie_order(&score_order), score_order);
        let frame = top_k_trie_rows_frame(
            &score_order,
            SEGMENT_FLAG_HAS_ROW_ORDER,
            1,
            score_order.len() as u32,
            &top_k_row_order(&score_order),
        );

        let metadata = top_k_cached_metadata();
        let rows =
            trie_rows_of(Result::deserialize(frame, Some(&metadata), &trie_features()).unwrap());
        assert_eq!(rows.rows_count(), score_order.len());
        let typed: Vec<(i32, Vec<f32>)> = rows
            .rows_iter::<(i32, Vec<f32>)>()
            .unwrap()
            .collect::<StdResult<Vec<_>, _>>()
            .unwrap();
        let expected: Vec<(i32, Vec<f32>)> = score_order
            .iter()
            .map(|&id| (id, top_k_vector(id)))
            .collect();
        assert_eq!(typed, expected);

        let mut lending = RawRowLendingIterator::new(rows);
        for id in score_order {
            let mut row = lending.next().unwrap().unwrap();
            row.next().unwrap().unwrap();
            let vec_bytes: Vec<u8> = top_k_vector(id)
                .iter()
                .flat_map(|f| f.to_be_bytes())
                .collect();
            assert_eq!(
                row.next().unwrap().unwrap().slice.unwrap().as_slice(),
                vec_bytes.as_slice()
            );
        }
        assert!(lending.next().is_none());
    }

    #[test]
    fn trie_rows_rejects_invalid_row_order() {
        use crate::frame::trie::SEGMENT_FLAG_HAS_ROW_ORDER;

        let ids = [4, 1, 5, 3, 2];
        let count = ids.len() as u32;
        let metadata = top_k_cached_metadata();
        let valid_order = top_k_row_order(&ids);
        let flag = SEGMENT_FLAG_HAS_ROW_ORDER;
        let cases: Vec<(&str, Bytes, &str)> = vec![
            (
                "two segments",
                top_k_trie_rows_frame(&ids, flag, 2, count, &valid_order),
                "requires exactly one segment",
            ),
            (
                "duplicate index",
                top_k_trie_rows_frame(&ids, flag, 1, count, &[0, 1, 2, 1, 4]),
                "Duplicate TRIE_ROWS row order index 1",
            ),
            (
                "index out of range",
                top_k_trie_rows_frame(&ids, flag, 1, count, &[0, 1, 2, 3, 5]),
                "index 5 out of range",
            ),
            (
                "fewer entries than rows",
                top_k_trie_rows_frame(&ids, flag, 1, count, &[0, 1, 2]),
                "exceeds remaining frame bytes",
            ),
            (
                "truncated last entry",
                top_k_trie_rows_frame(&ids, flag, 1, count, &[0, 1, 2, 3, 0x80]),
                "Truncated unsigned vint",
            ),
            (
                "row count larger than the frame",
                top_k_trie_rows_frame(&ids, flag, 1, i32::MAX as u32, &valid_order),
                "exceeds remaining frame bytes",
            ),
            (
                "unknown flag 0x20",
                top_k_trie_rows_frame(&ids, 0x20, 1, count, &[]),
                "Unknown TRIE_ROWS segment flags: 0x20",
            ),
        ];
        for (case, frame, expected) in cases {
            let msg = trie_rows_error(Result::deserialize(
                frame,
                Some(&metadata),
                &trie_features(),
            ));
            assert!(msg.contains(expected), "{case}: {msg}");
        }
    }
}
