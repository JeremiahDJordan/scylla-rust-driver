//! Implementation and negotiation of extensions to the CQL protocol.

use std::borrow::Cow;
use std::collections::HashMap;

use super::ProtocolVersion;

const RATE_LIMIT_ERROR_EXTENSION: &str = "SCYLLA_RATE_LIMIT_ERROR";
/// The extension used to add metadata for LWT optimization.
/// See [ProtocolFeatures::lwt_optimization_meta_bit_mask] and
/// [related issue](https://github.com/scylladb/scylla-rust-driver/issues/100)
/// for more details.
pub const SCYLLA_LWT_ADD_METADATA_MARK_EXTENSION: &str = "SCYLLA_LWT_ADD_METADATA_MARK";
/// The key of the single entry of the LWT optimization extension,
/// which entry is a bit mask for the frame flags used to mark LWT frames.
pub const LWT_OPTIMIZATION_META_BIT_MASK_KEY: &str = "LWT_OPTIMIZATION_META_BIT_MASK";
const TABLETS_ROUTING_V1_KEY: &str = "TABLETS_ROUTING_V1";
const TABLETS_ROUTING_V2_KEY: &str = "TABLETS_ROUTING_V2_EXPERIMENTAL_V2";
const SCYLLA_USE_METADATA_ID_KEY: &str = "SCYLLA_USE_METADATA_ID";
const TRIE_FORMAT_KEY: &str = "TRIE_FORMAT";
const TRIE_FORMAT_VERSION_1: &str = "1";
const TRIE_FORMAT_VERSION_2: &str = "2";

/// Which protocol extensions are supported by the server.
///
/// This is used to inform the server about the features that the client supports,
/// so that the server can adjust its behavior accordingly.
///
/// So to draw the picture:
/// - server responds to an `OPTIONS` frame with a `SUPPORTED` frame with the list of
///   protocol features it supports;
/// - client parses the `SUPPORTED` frame by extracting extensions it recognizes (supports)
///   and creates a `ProtocolFeatures` instance;
/// - from now on, client uses this instance to determine how to handle certain frames,
///   e.g. whether to expect a rate limit error or how to handle LWT operations;
/// - client also adds the features it supports to the `STARTUP` frame and sends it to
///   the server, which finishes the extensions negotiation process.
//
// FOR CONTRIBUTORS:
// When adding new features, remember to adjust `is_to_scylladb` method on `Connection`.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProtocolFeatures {
    /// The error code to use for rate limit errors, if negotiated.
    pub rate_limit_error: Option<i32>,

    /// The bit mask used for the LWT optimization, if negotiated.
    /// This is used to mark PREPARED response frames as related to LWT operations
    /// in order to to optimize the handling of LWT requests.
    ///
    /// The mask is ANDed with the flags of the PREPARED response frame,
    /// and if the result is equal to the mask, it means that the frame is related
    /// to an LWT operation.
    pub lwt_optimization_meta_bit_mask: Option<u32>,

    /// Whether the server supports tablets routing v1.
    pub tablets_v1_supported: bool,

    /// Whether the server supports tablets routing v2.
    pub tablets_v2_supported: bool,

    /// Does the server supports sending metadata id (introduced in CQL v5) for CQL v4.
    pub scylla_metadata_id_supported: bool,

    /// The Cassandra CEP-57 `TRIE_FORMAT` version the connection negotiated (CQL v5+):
    /// 0 when not negotiated, 1 for PK-ordered `TRIE_ROWS`, 2 when `TRIE_ROWS` may also
    /// carry a row order.
    pub trie_format_version: u8,

    /// The protocol version the connection uses.
    pub protocol_version: ProtocolVersion,
}

// TODO: Log information about options which failed to parse

impl ProtocolFeatures {
    /// Parses the supported protocol features from the `supported` map.
    pub fn parse_from_supported(supported: &HashMap<String, Vec<String>>) -> Self {
        Self {
            rate_limit_error: Self::maybe_parse_rate_limit_error(supported),
            lwt_optimization_meta_bit_mask: Self::maybe_parse_lwt_optimization_meta_bit_mask(
                supported,
            ),
            tablets_v1_supported: Self::check_tablets_routing_v1_support(supported),
            tablets_v2_supported: Self::check_tablets_routing_v2_support(supported),
            scylla_metadata_id_supported: Self::check_scylla_metadata_id_support(supported),
            trie_format_version: Self::parse_trie_format_version(supported),
            protocol_version: ProtocolVersion::V4,
        }
    }

    fn maybe_parse_rate_limit_error(supported: &HashMap<String, Vec<String>>) -> Option<i32> {
        let vals = supported.get(RATE_LIMIT_ERROR_EXTENSION)?;
        let code_str = Self::get_cql_extension_field(vals.as_slice(), "ERROR_CODE")?;
        code_str.parse::<i32>().ok()
    }

    fn maybe_parse_lwt_optimization_meta_bit_mask(
        supported: &HashMap<String, Vec<String>>,
    ) -> Option<u32> {
        let vals = supported.get(SCYLLA_LWT_ADD_METADATA_MARK_EXTENSION)?;
        let mask_str =
            Self::get_cql_extension_field(vals.as_slice(), LWT_OPTIMIZATION_META_BIT_MASK_KEY)?;
        mask_str.parse::<u32>().ok()
    }

    fn check_tablets_routing_v1_support(supported: &HashMap<String, Vec<String>>) -> bool {
        supported.contains_key(TABLETS_ROUTING_V1_KEY)
    }

    fn check_tablets_routing_v2_support(supported: &HashMap<String, Vec<String>>) -> bool {
        supported.contains_key(TABLETS_ROUTING_V2_KEY)
    }

    fn check_scylla_metadata_id_support(supported: &HashMap<String, Vec<String>>) -> bool {
        supported.contains_key(SCYLLA_USE_METADATA_ID_KEY)
    }

    fn parse_trie_format_version(supported: &HashMap<String, Vec<String>>) -> u8 {
        let Some(vals) = supported.get(TRIE_FORMAT_KEY) else {
            return 0;
        };
        if vals.iter().any(|v| v == TRIE_FORMAT_VERSION_2) {
            2
        } else if vals.iter().any(|v| v == TRIE_FORMAT_VERSION_1) {
            1
        } else {
            0
        }
    }

    /// Whether `TRIE_FORMAT` (any version) was negotiated.
    pub fn is_trie_format_enabled(&self) -> bool {
        self.protocol_version >= ProtocolVersion::V5 && self.trie_format_version >= 1
    }

    /// Whether `TRIE_ROWS` segments may carry a row order (`TRIE_FORMAT=2`).
    pub fn supports_ordered_trie_rows(&self) -> bool {
        self.protocol_version >= ProtocolVersion::V5 && self.trie_format_version >= 2
    }

    // Looks up a field which starts with `key=` and returns the rest
    fn get_cql_extension_field<'a>(vals: &'a [String], key: &str) -> Option<&'a str> {
        vals.iter()
            .find_map(|v| v.as_str().strip_prefix(key)?.strip_prefix('='))
    }

    /// Adds the protocol features as STARTUP options.
    pub fn add_startup_options(&self, options: &mut HashMap<Cow<'_, str>, Cow<'_, str>>) {
        if self.rate_limit_error.is_some() {
            options.insert(Cow::Borrowed(RATE_LIMIT_ERROR_EXTENSION), Cow::Borrowed(""));
        }
        if let Some(mask) = self.lwt_optimization_meta_bit_mask {
            options.insert(
                Cow::Borrowed(SCYLLA_LWT_ADD_METADATA_MARK_EXTENSION),
                Cow::Owned(format!("{LWT_OPTIMIZATION_META_BIT_MASK_KEY}={mask}")),
            );
        }

        // V2 subsumes V1: when the server supports both, negotiate only V2.
        if self.tablets_v2_supported {
            options.insert(Cow::Borrowed(TABLETS_ROUTING_V2_KEY), Cow::Borrowed(""));
        } else if self.tablets_v1_supported {
            options.insert(Cow::Borrowed(TABLETS_ROUTING_V1_KEY), Cow::Borrowed(""));
        }

        if self.scylla_metadata_id_supported {
            options.insert(Cow::Borrowed(SCYLLA_USE_METADATA_ID_KEY), Cow::Borrowed(""));
        }

        if self.protocol_version >= ProtocolVersion::V5 {
            let version = match self.trie_format_version {
                0 => None,
                1 => Some(TRIE_FORMAT_VERSION_1),
                _ => Some(TRIE_FORMAT_VERSION_2),
            };
            if let Some(version) = version {
                options.insert(Cow::Borrowed(TRIE_FORMAT_KEY), Cow::Borrowed(version));
            }
        }
    }

    /// Whether PREPARED responses and EXECUTE requests carry a result metadata id,
    /// and ROWS responses can report a new one: always in protocol v5, and in v4
    /// with ScyllaDB's extension.
    pub fn result_metadata_id_in_use(&self) -> bool {
        self.protocol_version >= ProtocolVersion::V5 || self.scylla_metadata_id_supported
    }

    /// Checks if the given flags of a PREPARED response contain the LWT optimization mark.
    ///
    /// If the extension was not negotiated, it conservatively returns `false`.
    pub fn prepared_flags_contain_lwt_mark(&self, flags: u32) -> bool {
        self.lwt_optimization_meta_bit_mask
            .map(|mask| (flags & mask) == mask)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn supported(keys: &[&str]) -> HashMap<String, Vec<String>> {
        keys.iter().map(|k| (k.to_string(), Vec::new())).collect()
    }

    fn startup_keys(features: &ProtocolFeatures) -> Vec<String> {
        let mut options = HashMap::new();
        features.add_startup_options(&mut options);
        let mut keys: Vec<String> = options.into_keys().map(|k| k.into_owned()).collect();
        keys.sort();
        keys
    }

    #[test]
    fn parses_tablets_v1_and_v2_support() {
        let features = ProtocolFeatures::parse_from_supported(&supported(&[
            TABLETS_ROUTING_V1_KEY,
            TABLETS_ROUTING_V2_KEY,
        ]));
        assert!(features.tablets_v1_supported);
        assert!(features.tablets_v2_supported);
    }

    #[test]
    fn negotiates_only_v2_when_both_supported() {
        // The server advertises both v1 and v2; v2 subsumes v1, so the driver must
        // echo only the v2 key in STARTUP.
        let features = ProtocolFeatures::parse_from_supported(&supported(&[
            TABLETS_ROUTING_V1_KEY,
            TABLETS_ROUTING_V2_KEY,
        ]));
        assert_eq!(startup_keys(&features), vec![TABLETS_ROUTING_V2_KEY]);
    }

    #[test]
    fn negotiates_v1_when_only_v1_supported() {
        let features =
            ProtocolFeatures::parse_from_supported(&supported(&[TABLETS_ROUTING_V1_KEY]));
        assert_eq!(startup_keys(&features), vec![TABLETS_ROUTING_V1_KEY]);
    }

    #[test]
    fn negotiates_v2_when_only_v2_supported() {
        let features =
            ProtocolFeatures::parse_from_supported(&supported(&[TABLETS_ROUTING_V2_KEY]));
        assert_eq!(startup_keys(&features), vec![TABLETS_ROUTING_V2_KEY]);
    }

    #[test]
    fn negotiates_no_tablets_routing_when_unsupported() {
        let features = ProtocolFeatures::parse_from_supported(&supported(&[]));
        assert!(startup_keys(&features).is_empty());
    }

    fn trie_format_startup_value(versions: Option<&[&str]>) -> (u8, Option<String>) {
        let mut map = HashMap::new();
        if let Some(versions) = versions {
            map.insert(
                TRIE_FORMAT_KEY.to_string(),
                versions.iter().map(|v| v.to_string()).collect(),
            );
        }
        let mut features = ProtocolFeatures::parse_from_supported(&map);
        features.protocol_version = ProtocolVersion::V5;
        let mut opts = HashMap::new();
        features.add_startup_options(&mut opts);
        (
            features.trie_format_version,
            opts.get(TRIE_FORMAT_KEY).map(|v| v.to_string()),
        )
    }

    #[test]
    fn negotiates_highest_advertised_trie_format() {
        assert_eq!(
            trie_format_startup_value(Some(&["1", "2"])),
            (2, Some("2".to_string()))
        );
        assert_eq!(
            trie_format_startup_value(Some(&["2"])),
            (2, Some("2".to_string()))
        );
        assert_eq!(
            trie_format_startup_value(Some(&["1"])),
            (1, Some("1".to_string()))
        );
        assert_eq!(trie_format_startup_value(Some(&["3"])), (0, None));
        assert_eq!(trie_format_startup_value(None), (0, None));
    }

    #[test]
    fn trie_format_not_sent_on_v4() {
        let mut map = HashMap::new();
        map.insert(
            TRIE_FORMAT_KEY.to_string(),
            vec![
                TRIE_FORMAT_VERSION_1.to_string(),
                TRIE_FORMAT_VERSION_2.to_string(),
            ],
        );
        let mut features = ProtocolFeatures::parse_from_supported(&map);
        features.protocol_version = ProtocolVersion::V4;
        assert!(startup_keys(&features).is_empty());
        assert!(!features.is_trie_format_enabled());
        assert!(!features.supports_ordered_trie_rows());
    }
}
