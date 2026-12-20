use super::tls::{TlsConfig, TlsProvider};
use crate::authentication::AuthenticatorProvider;
use crate::client::SelfIdentity;
use crate::client::driver_config::DriverConfigReporter;
use crate::client::pager::{NextRowError, QueryPager};
use crate::client::{Compression, ProtocolVersionPolicy};
use crate::cluster::NodeAddr;
use crate::cluster::metadata::{PeerEndpoint, UntranslatedEndpoint};
use crate::errors::{
    BadKeyspaceName, BrokenConnectionError, BrokenConnectionErrorKind, ConnectionError,
    ConnectionSetupRequestError, ConnectionSetupRequestErrorKind, CqlEventHandlingError, DbError,
    InternalRequestError, RequestAttemptError, ResponseParseError, TranslationError,
    UseKeyspaceError,
};
use crate::frame::ProtocolVersion;
use crate::frame::frame_errors::{CqlRequestSerializationError, CqlResponseParseError};
use crate::frame::protocol_features::ProtocolFeatures;
use crate::frame::request::CqlRequestKind;
use crate::frame::request::options::{self, Options};
use crate::frame::request::register::Register;
use crate::frame::request::trie_mutation::{TrieMutation, TrieMutationEntry};
use crate::frame::response::authenticate::Authenticate;
use crate::frame::response::result::{ResultMetadata, TableSpec};
use crate::frame::response::{self, error};
use crate::frame::response::{Error, Response};
use crate::frame::segment::{self, EnvelopeAssembler, SegmentEncoder};
use crate::frame::trie::{
    BoundParam, TRIE_MUTATION_FLAG_HAS_CLIENT_TIMESTAMP, TRIE_MUTATION_FLAG_LOGGED_BATCH,
    try_encode_partition_update,
};
use crate::frame::types::{RawValue, SerialConsistency};
use crate::frame::{
    self, FrameParams, SerializedRequest,
    request::{self, SerializableRequest, batch, execute, query},
    response::{ResponseOpcode, event::Event, result},
    server_event_type::EventType,
};
use crate::policies::address_translator::{AddressTranslator, UntranslatedPeer};
use crate::policies::timestamp_generator::TimestampGenerator;
use crate::response::query_result::QueryResult;
use crate::response::{NonErrorAuthResponse, NonErrorStartupResponse, PagingState, QueryResponse};
use crate::routing::locator::tablets::RawTablet;
use crate::routing::{Shard, ShardAwarePortRange, ShardInfo, Sharder, ShardingError};
use crate::serialize::batch::{BatchValues, BatchValuesIterator};
use crate::serialize::raw_batch::RawBatchValuesAdapter;
use crate::serialize::row::{RowSerializationContext, SerializedValues};
use crate::statement::batch::{Batch, BatchStatement};
use crate::statement::prepared::{PreparedStatement, RawPreparedStatement};
use crate::statement::unprepared::Statement;
use crate::statement::{Consistency, PageSize};
use bytes::Bytes;
use futures::FutureExt;
use futures::future::{BoxFuture, RemoteHandle};
use futures::stream::{FuturesUnordered, TryStreamExt};
use socket2::{SockRef, TcpKeepalive};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::convert::TryFrom;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering as AtomicOrdering};
use std::time::Duration;
use std::{
    cmp::Ordering,
    net::{Ipv4Addr, Ipv6Addr},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{Notify, mpsc};
use tracing::{debug, error, trace, warn};
use uuid::Uuid;

mod stream_slots;
mod transport;

pub(crate) use stream_slots::MAX_IN_FLIGHT_REQUESTS;
use stream_slots::{ResponseFuture, StreamSlots};
use transport::SplitTransport;

// FIXME: Make this constants configurable
// The term "orphan" refers to stream ids, that were allocated for a {request, response} that no
// one is waiting anymore (due to cancellation of `Connection::send_request`). Old orphan refers to
// a stream id that is orphaned for a long time. This long time is defined below
// (`OLD_AGE_ORPHAN_THRESHOLD`). Connection that has a big number (`OLD_ORPHAN_COUNT_THRESHOLD`)
// of old orphans is shut down (and created again by a connection management layer).
pub(crate) const OLD_ORPHAN_COUNT_THRESHOLD: usize = 1024;
const OLD_AGE_ORPHAN_THRESHOLD: std::time::Duration = std::time::Duration::from_secs(1);

/// Represents a write coalescing delay configuration option.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum WriteCoalescingDelay {
    /// A delay implemented by yielding a tokio task.
    /// This should be used for sub-millisecond delays.
    ///
    /// Tokio sleeps have a millisecond granularity, so there is no reliable
    /// way to implement deterministic delays shorter than one millisecond.
    SmallNondeterministic,

    /// A delay with millisecond granularity.
    ///
    /// This should be used with caution, and used only for throughput-bound applications
    /// that send a lot of requests. We suggest benchmarking the application before
    /// committing to this option.
    Milliseconds(NonZeroU64),
}

/// Consistency of the statements that a [`Connection`] sends on its own,
/// outside of the [`Session`](crate::client::session::Session) request path:
/// `USE <keyspace>` and the metadata queries of the control connection.
///
/// It applies only to a statement that does not set its own consistency.
///
/// The value only keeps the level that earlier versions of the driver used.
/// It is not a decision that this level is the correct one for these statements.
const INTERNAL_STATEMENT_CONSISTENCY: Consistency = Consistency::LocalQuorum;

/// Aborts the task when dropped.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Capacity of a connection's read buffer.
const READ_BUFFER_SIZE: usize = 64 * 1024;

/// The writer writes once this many bytes of requests are queued, or when no
/// more requests are waiting.
const WRITE_BATCH_SIZE: usize = 64 * 1024;

pub(crate) struct Connection {
    _worker_handle: RemoteHandle<()>,

    connect_address: SocketAddr,
    config: HostConnectionConfig,
    features: ConnectionFeatures,
    router_handle: Arc<RouterHandle>,
    #[cfg(test)]
    socket: Option<socket2::Socket>,
}

struct RouterHandle {
    submit_channel: mpsc::Sender<SerializedRequest>,

    // Requests allocate their stream ids here and receive their responses
    // through it.
    streams: StreamSlots,

    /// Notified in order to make this connection's keepaliver issue a keepalive
    /// request immediately, without waiting for the next `keepalive_interval` tick.
    ///
    /// `RouterHandle` is the natural place for this: it is the `Arc`-shared handle
    /// that both the `Connection` and the router task (which owns the keepaliver)
    /// already hold, so the hint needs no extra plumbing through
    /// `HostConnectionConfig` or `router()`.
    keepalive_hint: Notify,

    /// The protocol version of this connection.
    protocol_version: ProtocolVersion,

    /// Whether v5 segments are compressed with LZ4, set before STARTUP is sent.
    segments_lz4: AtomicBool,

    /// Set when the connection is set up (handshake, authentication and
    /// registration done). Keepalives wait for it: OPTIONS sent during the
    /// handshake could cross the switch to v5 framing, and Cassandra refuses
    /// them while authenticating.
    setup_done: AtomicBool,
    /// Notified when `setup_done` is set.
    setup_finished: Notify,

    /// How messages are framed on the wire; see [`Framing`]. The reader
    /// switches it when it receives the server's response to STARTUP, before
    /// handing the response on, so every later request is framed.
    framing: AtomicU8,
}

/// The values of [`RouterHandle::framing`].
struct Framing;

impl Framing {
    /// Bare envelopes: protocol v4, and the v5 handshake.
    const ENVELOPES: u8 = 0;
    /// Protocol v5 segments.
    const SEGMENTS: u8 = 1;
    /// Protocol v5 segments compressed with LZ4.
    const SEGMENTS_LZ4: u8 = 2;
}

impl RouterHandle {
    async fn send_request(
        &self,
        request: SerializedRequest,
    ) -> Result<TaskResponse, InternalRequestError> {
        let channel_error =
            || -> BrokenConnectionError { BrokenConnectionErrorKind::ChannelError.into() };
        // Room in the channel is reserved before the stream id, so that requests
        // waiting for the writer don't hold stream ids.
        //
        // The channel is rarely full, so waiting for it is boxed, together with
        // the request, to keep both out of every request's future.
        let response = match self.submit_channel.try_reserve() {
            Ok(permit) => self.submit(permit, request)?,
            Err(mpsc::error::TrySendError::Full(())) => {
                Box::pin(async move {
                    let permit = self
                        .submit_channel
                        .reserve()
                        .await
                        .map_err(|_| channel_error())?;
                    self.submit(permit, request)
                })
                .await?
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                return Err(channel_error().into());
            }
        };

        Ok(response.await?)
    }

    /// Allocates a stream id for `request` and submits it for writing.
    fn submit<'a>(
        &'a self,
        permit: mpsc::Permit<'_, SerializedRequest>,
        request: SerializedRequest,
    ) -> Result<ResponseFuture<'a>, InternalRequestError> {
        self.streams.submit(permit, request).ok_or_else(|| {
            error!("Could not allocate stream id");
            InternalRequestError::UnableToAllocStreamId
        })
    }
}

#[derive(Default)]
pub(crate) struct ConnectionFeatures {
    shard_info: Option<ShardInfo>,
    shard_aware_port: Option<u16>,
    protocol_features: ProtocolFeatures,
    host_id: Option<Uuid>,
}

impl ConnectionFeatures {
    pub(crate) fn is_to_scylladb(&self) -> bool {
        let proto_features = &self.protocol_features;
        proto_features.lwt_optimization_meta_bit_mask.is_some()
            || self.shard_info.is_some()
            || self.shard_aware_port.is_some()
            || proto_features.rate_limit_error.is_some()
            || proto_features.tablets_v1_supported
            || proto_features.tablets_v2_supported
            || proto_features.scylla_metadata_id_supported
    }
}

struct TaskResponse {
    params: FrameParams,
    opcode: ResponseOpcode,
    body: Bytes,
}

const DEFAULT_DRIVER_NAME: &str = "ScyllaDB Rust Driver";
// `env!` must be expanded in this crate: `scylla-cql` has its own version number.
const DEFAULT_DRIVER_VERSION: &str = env!("CARGO_PKG_VERSION");

impl<'id: 'map, 'map> SelfIdentity<'id> {
    fn add_startup_options(&'id self, options: &'map mut HashMap<Cow<'id, str>, Cow<'id, str>>) {
        /* Driver identity. */
        let driver_name = self.get_custom_driver_name().unwrap_or(DEFAULT_DRIVER_NAME);
        options.insert(
            Cow::Borrowed(options::DRIVER_NAME),
            Cow::Borrowed(driver_name),
        );

        let driver_version = self
            .get_custom_driver_version()
            .unwrap_or(DEFAULT_DRIVER_VERSION);
        options.insert(
            Cow::Borrowed(options::DRIVER_VERSION),
            Cow::Borrowed(driver_version),
        );

        /* Application identity. */
        if let Some(application_name) = self.get_application_name() {
            options.insert(
                Cow::Borrowed(options::APPLICATION_NAME),
                Cow::Borrowed(application_name),
            );
        }

        if let Some(application_version) = self.get_application_version() {
            options.insert(
                Cow::Borrowed(options::APPLICATION_VERSION),
                Cow::Borrowed(application_version),
            );
        }

        /* Client identity. */
        if let Some(client_id) = self.get_client_id() {
            options.insert(Cow::Borrowed(options::CLIENT_ID), Cow::Borrowed(client_id));
        }
    }
}

/// Options for configuring the TCP socket used for a connection.
///
/// These options are applied to the socket before binding and connecting.
#[derive(Clone, Debug)]
pub(crate) struct TcpSocketOptions {
    /// Whether to set the `TCP_NODELAY` flag on the socket.
    pub(crate) nodelay: bool,

    /// TCP keepalive interval — time after which the OS begins sending
    /// keepalive probes on an idle connection. `None` disables TCP keepalive.
    pub(crate) keepalive_interval: Option<Duration>,

    /// Size of the TCP receive buffer (`SO_RCVBUF`). `None` keeps the OS default.
    pub(crate) recv_buffer_size: Option<usize>,

    /// Size of the TCP send buffer (`SO_SNDBUF`). `None` keeps the OS default.
    pub(crate) send_buffer_size: Option<usize>,

    /// Whether to set the `SO_REUSEADDR` socket option.
    /// `None` keeps the OS default (typically `false`).
    pub(crate) reuse_address: Option<bool>,

    /// Linger duration (`SO_LINGER`). `None` keeps the OS default (disabled).
    pub(crate) linger: Option<Duration>,
}

impl Default for TcpSocketOptions {
    fn default() -> Self {
        Self {
            nodelay: true,
            keepalive_interval: None,
            recv_buffer_size: None,
            send_buffer_size: None,
            reuse_address: None,
            linger: None,
        }
    }
}

/// Sends the tablet info that responses carry to the tablet updater.
pub(crate) type TabletSender = mpsc::Sender<(Arc<TableSpec<'static>>, RawTablet)>;

/// Configuration used for new connections.
///
/// Before being used for a particular connection, should be customized
/// for a specific endpoint and kind of connection, by converting to
/// [HostConnectionConfig] using [ConnectionConfig::for_regular_connection_host]
/// or [ConnectionConfig::for_control_connection_host].
#[derive(Clone)]
pub(crate) struct ConnectionConfig {
    pub(crate) local_ip_address: Option<IpAddr>,
    pub(crate) shard_aware_local_port_range: ShardAwarePortRange,
    pub(crate) compression: Option<Compression>,
    pub(crate) protocol_version: ProtocolVersionPolicy,
    pub(crate) trie_format_enabled: bool,
    pub(crate) tcp_socket_options: TcpSocketOptions,
    pub(crate) timestamp_generator: Option<Arc<dyn TimestampGenerator>>,
    pub(crate) tls_provider: Option<TlsProvider>,
    pub(crate) connect_timeout: std::time::Duration,
    pub(crate) authenticator: Option<Arc<dyn AuthenticatorProvider>>,
    pub(crate) address_translator: Option<Arc<dyn AddressTranslator>>,
    pub(crate) write_coalescing_delay: Option<WriteCoalescingDelay>,

    pub(crate) keepalive_interval: Option<Duration>,
    pub(crate) keepalive_timeout: Option<Duration>,

    pub(crate) identity: SelfIdentity<'static>,

    /// Identifier of the [`Session`](crate::client::session::Session) that owns
    /// the connections created with this config.
    ///
    /// Reported to the cluster in `STARTUP`, so that the `system.clients` rows
    /// of all connections belonging to one session can be correlated.
    pub(crate) session_id: Uuid,
}

impl ConnectionConfig {
    /// Customizes the config for a pool connection to a specific endpoint.
    ///
    /// A pool connection feeds the tablet updater. It does not receive server
    /// events, and it does not report the driver configuration.
    pub(crate) fn for_regular_connection_host(
        &self,
        endpoint: &UntranslatedEndpoint,
        tablet_sender: TabletSender,
    ) -> HostConnectionConfig {
        self.to_host_connection_config(endpoint, Some(tablet_sender), None, None)
    }

    /// Customizes the config for a control connection to a specific endpoint.
    ///
    /// A control connection passes the server events of `event_types` on
    /// through `event_sender`, and it reports the driver configuration if
    /// `driver_config_reporter` is set. It does not feed the tablet updater.
    pub(crate) fn for_control_connection_host(
        &self,
        endpoint: &UntranslatedEndpoint,
        event_sender: mpsc::Sender<Event>,
        event_types: Vec<EventType>,
        driver_config_reporter: Option<Arc<DriverConfigReporter>>,
    ) -> HostConnectionConfig {
        self.to_host_connection_config(
            endpoint,
            None,
            Some((event_sender, event_types)),
            driver_config_reporter,
        )
    }

    /// Customizes the config for a specific endpoint.
    ///
    /// The arguments are the values that depend on the kind of the connection.
    /// Only the constructors above call it, so that each kind gets its own
    /// combination of them.
    fn to_host_connection_config(
        &self,
        endpoint: &UntranslatedEndpoint,
        tablet_sender: Option<TabletSender>,
        event_sender: Option<(mpsc::Sender<Event>, Vec<EventType>)>,
        driver_config_reporter: Option<Arc<DriverConfigReporter>>,
    ) -> HostConnectionConfig {
        let tls_config = self
            .tls_provider
            .as_ref()
            .and_then(|provider| provider.make_tls_config(endpoint));

        HostConnectionConfig {
            local_ip_address: self.local_ip_address,
            shard_aware_local_port_range: self.shard_aware_local_port_range.clone(),
            compression: self.compression,
            protocol_version: self.protocol_version,
            trie_format_enabled: self.trie_format_enabled,
            negotiated_version: Default::default(),
            tcp_socket_options: self.tcp_socket_options.clone(),
            timestamp_generator: self.timestamp_generator.clone(),
            tls_config,
            connect_timeout: self.connect_timeout,
            event_sender,
            authenticator: self.authenticator.clone(),
            address_translator: self.address_translator.clone(),
            write_coalescing_delay: self.write_coalescing_delay.clone(),
            keepalive_interval: self.keepalive_interval,
            keepalive_timeout: self.keepalive_timeout,
            tablet_sender,
            identity: self.identity.clone(),
            session_id: self.session_id,
            driver_config_reporter,
            #[cfg(test)]
            transport_factory: None,
        }
    }
}

/// Configuration used for new connections, customized for a specific endpoint.
///
/// Created from [ConnectionConfig] using [ConnectionConfig::to_host_connection_config].
#[derive(Clone)]
pub(crate) struct HostConnectionConfig {
    pub(crate) local_ip_address: Option<IpAddr>,
    pub(crate) shard_aware_local_port_range: ShardAwarePortRange,
    pub(crate) compression: Option<Compression>,
    pub(crate) protocol_version: ProtocolVersionPolicy,
    pub(crate) trie_format_enabled: bool,
    /// With [`ProtocolVersionPolicy::Highest`], the number of the version the
    /// host last negotiated (0 if none yet), shared by the connections of the
    /// host's pool.
    pub(crate) negotiated_version: Arc<AtomicU8>,
    pub(crate) tcp_socket_options: TcpSocketOptions,
    pub(crate) timestamp_generator: Option<Arc<dyn TimestampGenerator>>,
    pub(crate) tls_config: Option<TlsConfig>,
    pub(crate) connect_timeout: std::time::Duration,
    // should be Some only in control connections,
    pub(crate) event_sender: Option<(mpsc::Sender<Event>, Vec<EventType>)>,
    pub(crate) authenticator: Option<Arc<dyn AuthenticatorProvider>>,
    pub(crate) address_translator: Option<Arc<dyn AddressTranslator>>,
    pub(crate) write_coalescing_delay: Option<WriteCoalescingDelay>,

    pub(crate) keepalive_interval: Option<Duration>,
    pub(crate) keepalive_timeout: Option<Duration>,
    pub(crate) tablet_sender: Option<mpsc::Sender<(Arc<TableSpec<'static>>, RawTablet)>>,

    pub(crate) identity: SelfIdentity<'static>,
    pub(crate) session_id: Uuid,
    // should be Some only in control connections
    pub(crate) driver_config_reporter: Option<Arc<DriverConfigReporter>>,

    #[cfg(test)]
    pub(crate) transport_factory: Option<Arc<scylla_proxy::TransportFactory>>,
}

#[cfg(test)]
impl Default for HostConnectionConfig {
    fn default() -> Self {
        Self {
            local_ip_address: None,
            shard_aware_local_port_range: ShardAwarePortRange::EPHEMERAL_PORT_RANGE,
            compression: None,
            protocol_version: ProtocolVersionPolicy::V4,
            trie_format_enabled: false,
            negotiated_version: Default::default(),
            tcp_socket_options: TcpSocketOptions::default(),
            timestamp_generator: None,
            event_sender: None,
            tls_config: None,
            connect_timeout: std::time::Duration::from_secs(5),
            authenticator: None,
            address_translator: None,
            write_coalescing_delay: Some(WriteCoalescingDelay::SmallNondeterministic),

            // Note: this is different than SessionConfig default values.
            keepalive_interval: None,
            keepalive_timeout: None,

            tablet_sender: None,

            identity: SelfIdentity::default(),

            // Test connections do not correlate anything in `system.clients`.
            session_id: Uuid::nil(),

            // Test connections do not report their configuration.
            driver_config_reporter: None,

            #[cfg(test)]
            transport_factory: None,
        }
    }
}

#[cfg(test)]
impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            local_ip_address: None,
            shard_aware_local_port_range: ShardAwarePortRange::EPHEMERAL_PORT_RANGE,
            compression: None,
            protocol_version: ProtocolVersionPolicy::V4,
            trie_format_enabled: false,
            tcp_socket_options: TcpSocketOptions::default(),
            timestamp_generator: None,
            tls_provider: None,
            connect_timeout: std::time::Duration::from_secs(5),
            authenticator: None,
            address_translator: None,
            write_coalescing_delay: Some(WriteCoalescingDelay::SmallNondeterministic),

            // Note: this is different than SessionConfig default values.
            keepalive_interval: None,
            keepalive_timeout: None,

            identity: SelfIdentity::default(),

            // Test connections do not correlate anything in `system.clients`.
            session_id: Uuid::nil(),
        }
    }
}

impl HostConnectionConfig {
    fn is_tls(&self) -> bool {
        self.tls_config.is_some()
    }
}

// Used to listen for fatal error in connection
pub(crate) type ErrorReceiver = tokio::sync::oneshot::Receiver<ConnectionError>;

/// Arguments of [`Connection::execute_raw_with_consistency`]. Bundled, so that
/// they are passed by a single reference: an async fn keeps arguments taken by
/// value twice in its state, and the caller's future keeps them too.
pub(crate) struct ExecuteArgs<'a> {
    pub(crate) prepared_statement: &'a PreparedStatement,
    pub(crate) values: &'a SerializedValues,
    pub(crate) consistency: Consistency,
    pub(crate) serial_consistency: Option<SerialConsistency>,
    pub(crate) page_size: Option<PageSize>,
    pub(crate) paging_state: &'a PagingState,
    pub(crate) tablet_block_hint: u8,
}

struct CachedMetadataParameters<'statement> {
    cached_metadata: Option<&'statement Arc<ResultMetadata<'static>>>,
    skip_metadata: bool,
    result_metadata_id: Option<&'statement [u8]>,
}

impl Connection {
    // Returns new connection and ErrorReceiver which can be used to wait for a fatal error
    /// Opens a connection and makes it ready to send/receive CQL frames on it,
    /// but does not yet send any frames (no OPTIONS/STARTUP handshake nor REGISTER requests).
    async fn new(
        connect_address: SocketAddr,
        source_port: Option<u16>,
        config: HostConnectionConfig,
        protocol_version: ProtocolVersion,
    ) -> Result<(Self, ErrorReceiver), ConnectionError> {
        #[cfg(test)]
        if let Some(transport_factory) = &config.transport_factory {
            let duplex =
                transport_factory.connect(connect_address, config.local_ip_address, source_port)?;

            return Self::new_with_transport(
                duplex,
                connect_address,
                config,
                protocol_version,
                #[cfg(test)]
                None,
            )
            .await;
        }

        let stream_connector = tokio::time::timeout(
            config.connect_timeout,
            connect_with_source_ip_and_port(
                connect_address,
                config.local_ip_address,
                source_port,
                &config.tcp_socket_options,
            ),
        )
        .await;
        let stream = match stream_connector {
            Ok(stream) => stream?,
            Err(_) => {
                return Err(ConnectionError::ConnectTimeout);
            }
        };

        #[cfg(test)]
        let socket = {
            use std::os::unix::io::AsFd;
            Some(socket2::Socket::from(stream.as_fd().try_clone_to_owned()?))
        };

        Self::new_with_transport(
            stream,
            connect_address,
            config,
            protocol_version,
            #[cfg(test)]
            socket,
        )
        .await
    }

    async fn new_with_transport(
        stream: impl SplitTransport,
        connect_address: SocketAddr,
        config: HostConnectionConfig,
        protocol_version: ProtocolVersion,
        #[cfg(test)] socket: Option<socket2::Socket>,
    ) -> Result<(Self, ErrorReceiver), ConnectionError> {
        // TODO: What should be the size of the channel?
        let (sender, receiver) = mpsc::channel(1024);
        let (error_sender, error_receiver) = tokio::sync::oneshot::channel();

        let router_handle = Arc::new(RouterHandle {
            submit_channel: sender,
            streams: StreamSlots::new(),
            keepalive_hint: Notify::new(),
            protocol_version,
            segments_lz4: AtomicBool::new(false),
            setup_done: AtomicBool::new(false),
            setup_finished: Notify::new(),
            framing: AtomicU8::new(Framing::ENVELOPES),
        });

        let _worker_handle = Self::run_router(
            config.clone(),
            stream,
            receiver,
            error_sender,
            router_handle.clone(),
            connect_address,
        )
        .await?;

        let mut protocol_features = ProtocolFeatures::default();
        protocol_features.protocol_version = protocol_version;
        let connection = Connection {
            _worker_handle,
            config,
            features: ConnectionFeatures {
                protocol_features,
                ..Default::default()
            },
            connect_address,
            router_handle,
            #[cfg(test)]
            socket,
        };

        Ok((connection, error_receiver))
    }

    async fn startup(
        &self,
        options: HashMap<Cow<'_, str>, Cow<'_, str>>,
    ) -> Result<NonErrorStartupResponse, ConnectionSetupRequestError> {
        let err = |kind: ConnectionSetupRequestErrorKind| {
            ConnectionSetupRequestError::new(CqlRequestKind::Startup, kind)
        };

        let req_result = self
            .send_request(&request::Startup { options }, false, false, None)
            .await;

        // Extract the response to STARTUP request and tidy up the errors.
        let response = match req_result {
            Ok(r) => match r.response {
                Response::Ready => NonErrorStartupResponse::Ready,
                Response::Authenticate(auth) => NonErrorStartupResponse::Authenticate(auth),
                Response::Error(Error { error, reason }) => {
                    return Err(err(ConnectionSetupRequestErrorKind::DbError(error, reason)));
                }
                _ => {
                    return Err(err(ConnectionSetupRequestErrorKind::UnexpectedResponse(
                        r.response.to_response_kind(),
                    )));
                }
            },
            Err(e) => match e {
                InternalRequestError::CqlRequestSerialization(e) => return Err(err(e.into())),
                InternalRequestError::BodyExtensionsParseError(e) => return Err(err(e.into())),
                InternalRequestError::CqlResponseParseError(e) => match e {
                    // Parsing of READY response cannot fail, since its body is empty.
                    // Remaining valid responses are AUTHENTICATE and ERROR.
                    CqlResponseParseError::CqlAuthenticateParseError(e) => {
                        return Err(err(e.into()));
                    }
                    CqlResponseParseError::CqlErrorParseError(e) => return Err(err(e.into())),
                    _ => {
                        return Err(err(ConnectionSetupRequestErrorKind::UnexpectedResponse(
                            e.to_response_kind(),
                        )));
                    }
                },
                InternalRequestError::BrokenConnection(e) => return Err(err(e.into())),
                InternalRequestError::UnableToAllocStreamId => {
                    return Err(err(ConnectionSetupRequestErrorKind::UnableToAllocStreamId));
                }
            },
        };

        Ok(response)
    }

    async fn get_options(&self) -> Result<response::Supported, ConnectionSetupRequestError> {
        let err = |kind: ConnectionSetupRequestErrorKind| {
            ConnectionSetupRequestError::new(CqlRequestKind::Options, kind)
        };

        let req_result = self
            .send_request(&request::Options {}, false, false, None)
            .await;

        // Extract the supported options and tidy up the errors.
        let supported = match req_result {
            Ok(r) => match r.response {
                Response::Supported(supported) => supported,
                Response::Error(Error { error, reason }) => {
                    return Err(err(ConnectionSetupRequestErrorKind::DbError(error, reason)));
                }
                _ => {
                    return Err(err(ConnectionSetupRequestErrorKind::UnexpectedResponse(
                        r.response.to_response_kind(),
                    )));
                }
            },
            Err(e) => match e {
                InternalRequestError::CqlRequestSerialization(e) => return Err(err(e.into())),
                InternalRequestError::BodyExtensionsParseError(e) => return Err(err(e.into())),
                InternalRequestError::CqlResponseParseError(e) => match e {
                    CqlResponseParseError::CqlSupportedParseError(e) => return Err(err(e.into())),
                    CqlResponseParseError::CqlErrorParseError(e) => return Err(err(e.into())),
                    _ => {
                        return Err(err(ConnectionSetupRequestErrorKind::UnexpectedResponse(
                            e.to_response_kind(),
                        )));
                    }
                },
                InternalRequestError::BrokenConnection(e) => return Err(err(e.into())),
                InternalRequestError::UnableToAllocStreamId => {
                    return Err(err(ConnectionSetupRequestErrorKind::UnableToAllocStreamId));
                }
            },
        };

        Ok(supported)
    }

    /// Prepares the given statement and returns raw parts that can be used to construct
    /// a prepared statement.
    ///
    /// Extracted in order to avoid needless allocations upon [PreparedStatement] construction
    /// in cases when the [PreparedStatement] is not used anyway.
    pub(crate) async fn prepare_raw<'statement>(
        &self,
        statement: &'statement Statement,
    ) -> Result<RawPreparedStatement<'statement>, RequestAttemptError> {
        let query_response = self
            .send_request(
                &request::Prepare {
                    query: &statement.contents,
                },
                true,
                statement.config.tracing,
                None,
            )
            .await?;

        match query_response.response {
            Response::Error(error::Error { error, reason }) => {
                Err(RequestAttemptError::DbError(error, reason))
            }
            Response::Result(result::Result::Prepared(p)) => {
                let is_lwt = self
                    .features
                    .protocol_features
                    .prepared_flags_contain_lwt_mark(p.prepared_metadata.flags as u32);
                Ok(RawPreparedStatement::new(
                    statement,
                    p,
                    is_lwt,
                    query_response.tracing_id,
                ))
            }
            _ => Err(RequestAttemptError::UnexpectedResponse(
                query_response.response.to_response_kind(),
            )),
        }
    }

    /// Prepares the given statement and returns [PreparedStatement].
    pub(crate) async fn prepare(
        &self,
        statement: &Statement,
    ) -> Result<PreparedStatement, RequestAttemptError> {
        let raw_prepared_statement = self.prepare_raw(statement).await?;
        let prepared_statement = raw_prepared_statement.into_prepared_statement();

        Ok(prepared_statement)
    }

    async fn reprepare(
        &self,
        query: impl Into<Statement>,
        previous_prepared: &PreparedStatement,
    ) -> Result<(), RequestAttemptError> {
        let reprepare_query: Statement = query.into();
        let raw_prepared = self.prepare_raw(&reprepare_query).await?;

        // Reprepared statement should keep its id - it's the md5 sum
        // of statement contents
        if raw_prepared.get_id() != previous_prepared.get_id() {
            return Err(RequestAttemptError::RepreparedIdChanged {
                reprepared_id: raw_prepared.get_id().clone().into(),
                statement: reprepare_query.contents,
                expected_id: previous_prepared.get_id().clone().into(),
            });
        }

        let response = raw_prepared.into_response();
        previous_prepared.update_trie_write_template(response.trie_write_template);

        if response.result_metadata.id().is_none() {
            return Ok(());
        }

        let current_metadata = previous_prepared.get_current_result_metadata();

        let non_destructive_update =
            current_metadata.col_count() == 0 || response.result_metadata.col_count() != 0;
        if !non_destructive_update {
            // For some statements, real result metadata is only provided in response to EXECUTE.
            // In PREPARED we just get NO_METADATA.
            // The following is possible
            //  - We PREPARE a statement, get id X and NO_METADATA
            //  - We EXECUTE it with id X
            //  - Server responds with id Y and real metadata
            //  - Statement is cleared from the cache
            //  - We reprepare, get id X again
            //  - We replace metadata, throwing the useful one out.
            // This condition is supposed to prevent that. I don't think there
            // is any scenario where we want to replace non-empty metadata with empty metadata.
            return Ok(());
        }

        if current_metadata.id() != response.result_metadata.id() {
            previous_prepared.update_current_result_metadata(Arc::new(response.result_metadata));
        }

        Ok(())
    }

    async fn perform_authenticate(
        &mut self,
        authenticate: &Authenticate,
    ) -> Result<(), ConnectionSetupRequestError> {
        let err = |kind: ConnectionSetupRequestErrorKind| {
            ConnectionSetupRequestError::new(CqlRequestKind::AuthResponse, kind)
        };

        let authenticator = &authenticate.authenticator_name as &str;

        match self.config.authenticator {
            Some(ref authenticator_provider) => {
                let (mut response, mut auth_session) = authenticator_provider
                    .start_authentication_session(authenticator)
                    .await
                    .map_err(|e| err(ConnectionSetupRequestErrorKind::StartAuthSessionError(e)))?;

                loop {
                    match self.authenticate_response(response).await? {
                        NonErrorAuthResponse::AuthChallenge(challenge) => {
                            response = auth_session
                                .evaluate_challenge(challenge.authenticate_message.as_deref())
                                .await
                                .map_err(|e| {
                                    err(
                                        ConnectionSetupRequestErrorKind::AuthChallengeEvaluationError(
                                            e,
                                        ),
                                    )
                                })?;
                        }
                        NonErrorAuthResponse::AuthSuccess(success) => {
                            auth_session
                                .success(success.success_message.as_deref())
                                .await
                                .map_err(|e| {
                                    err(ConnectionSetupRequestErrorKind::AuthFinishError(e))
                                })?;
                            break;
                        }
                    }
                }
            }
            None => return Err(err(ConnectionSetupRequestErrorKind::MissingAuthentication)),
        }

        Ok(())
    }

    async fn authenticate_response(
        &self,
        response: Option<Vec<u8>>,
    ) -> Result<NonErrorAuthResponse, ConnectionSetupRequestError> {
        let err = |kind: ConnectionSetupRequestErrorKind| {
            ConnectionSetupRequestError::new(CqlRequestKind::AuthResponse, kind)
        };

        let req_result = self
            .send_request(&request::AuthResponse { response }, false, false, None)
            .await;

        // Extract non-error response to AUTH_RESPONSE request and tidy up errors.
        let response = match req_result {
            Ok(r) => match r.response {
                Response::AuthSuccess(auth_success) => {
                    NonErrorAuthResponse::AuthSuccess(auth_success)
                }
                Response::AuthChallenge(auth_challenge) => {
                    NonErrorAuthResponse::AuthChallenge(auth_challenge)
                }
                Response::Error(Error { error, reason }) => {
                    return Err(err(ConnectionSetupRequestErrorKind::DbError(error, reason)));
                }
                _ => {
                    return Err(err(ConnectionSetupRequestErrorKind::UnexpectedResponse(
                        r.response.to_response_kind(),
                    )));
                }
            },
            Err(e) => match e {
                InternalRequestError::CqlRequestSerialization(e) => return Err(err(e.into())),
                InternalRequestError::BodyExtensionsParseError(e) => return Err(err(e.into())),
                InternalRequestError::CqlResponseParseError(e) => match e {
                    CqlResponseParseError::CqlAuthSuccessParseError(e) => {
                        return Err(err(e.into()));
                    }
                    CqlResponseParseError::CqlAuthChallengeParseError(e) => {
                        return Err(err(e.into()));
                    }
                    CqlResponseParseError::CqlErrorParseError(e) => return Err(err(e.into())),
                    _ => {
                        return Err(err(ConnectionSetupRequestErrorKind::UnexpectedResponse(
                            e.to_response_kind(),
                        )));
                    }
                },
                InternalRequestError::BrokenConnection(e) => return Err(err(e.into())),
                InternalRequestError::UnableToAllocStreamId => {
                    return Err(err(ConnectionSetupRequestErrorKind::UnableToAllocStreamId));
                }
            },
        };

        Ok(response)
    }

    pub(crate) async fn query_unpaged(
        &self,
        statement: &Statement,
    ) -> Result<QueryResult, RequestAttemptError> {
        // This method is used only for driver internal queries, so no need to consult execution profile here.
        self.query_raw_unpaged(statement)
            .await
            .and_then(|response| {
                response
                    .into_non_error_query_response()?
                    .into_query_result_with_unknown_coordinator()
            })
    }

    async fn query_raw_unpaged(
        &self,
        statement: &Statement,
    ) -> Result<QueryResponse, RequestAttemptError> {
        // This method is used only for driver internal queries, so no need to consult execution profile here.
        self.query_raw_with_consistency(
            statement,
            statement
                .config
                .determine_consistency(INTERNAL_STATEMENT_CONSISTENCY),
            statement.config.serial_consistency.flatten(),
            None,
            PagingState::start(),
        )
        .await
    }

    pub(crate) async fn query_raw_with_consistency(
        &self,
        statement: &Statement,
        consistency: Consistency,
        serial_consistency: Option<SerialConsistency>,
        page_size: Option<PageSize>,
        paging_state: PagingState,
    ) -> Result<QueryResponse, RequestAttemptError> {
        let get_timestamp_from_gen = || {
            self.config
                .timestamp_generator
                .as_ref()
                .map(|generator| generator.next_timestamp())
        };
        let timestamp = statement.get_timestamp().or_else(get_timestamp_from_gen);

        let query_frame = query::Query {
            contents: Cow::Borrowed(&statement.contents),
            parameters: query::QueryParameters {
                consistency,
                serial_consistency,
                values: Cow::Borrowed(SerializedValues::EMPTY),
                page_size: page_size.map(Into::into),
                paging_state,
                skip_metadata: false,
                timestamp,
            },
        };

        let response = self
            .send_request(&query_frame, true, statement.config.tracing, None)
            .await?;

        Ok(response)
    }

    fn handle_result_metadata_new_id(
        prepared_statement: &PreparedStatement,
        query_response: &QueryResponse,
    ) {
        if let Response::Result(result::Result::Rows(rows_result)) = &query_response.response {
            prepared_statement.update_result_metadata_from_rows(&rows_result.0);
        }
    }

    fn calculate_cached_metadata_params<'statement>(
        &self,
        statement: &'statement PreparedStatement,
        // We could extract it from the statement in this function, but result_metadata_id references
        // such extracted metadata, leading to self-referential struct problem.
        statement_metadata: &'statement Arc<ResultMetadata<'static>>,
    ) -> CachedMetadataParameters<'statement> {
        let has_metadata_extension = self.features.protocol_features.result_metadata_id_in_use();
        let skip_metadata = {
            // If the metadata id extension is supported, there is usually no point in not caching metadata.
            // There is one case where we still want to request new result metadata: if the current one has 0
            // columns.
            // It may be the case for INSERT statement which really doesn't return columns,
            // but it may also be the case for statements like `LIST ROLES of` which don't return metadata
            // in PREPARED, but return columns when executed. If we don't request metadata for those, we won't
            // be able to deserialize them.
            if statement_metadata.col_count() == 0 {
                false
            } else {
                // If the cached metadata has some columns, and we do have the extension, then
                // we can safely skip result metadata. Server will send it if our current metadata id is wrong.
                statement.get_use_cached_result_metadata() || has_metadata_extension
            }
        };

        // If we don't set `skip_metadata`, then there is no point in using cached metadata,
        // because the server is obligated to send us one anyway.
        // Using cached wouldn't impact the driver in any way, because the cached metadata is only used
        // for deserialization, and ignored if server sent a new one.
        // Ignoring it here just seems more correct and clear to me.
        let cached_metadata = skip_metadata.then_some(statement_metadata);

        let result_metadata_id =
            // We want to send result metadata id if, and only if, metadata extension is enabled.
            match (cached_metadata.as_ref(), has_metadata_extension) {
                // In the first branch we know that metadata extension is enabled, and we are using cached metadata.
                // Can we `unwrap()` the id? I think not, because I see one scenario where it can be None.
                // Statement may have been prepared on connection that does not have the extension (think:
                // cluster during upgrade, with mixed versions), and then used on this connection.
                // What to do in this case? We have to send some id, because it is not optional in the protocol,
                // so let's send empty id.
                (Some(metadata), true) => Some(metadata.id().unwrap_or(&[])),
                // Extension is not enabled. We must never send an id in this case.
                (_, false) => None,
                // Extension is enabled, but we are not using cached metadata!
                // See definition of `skip_metadata`: this can happen if cached result metadata
                // has 0 columns.
                // We must send an id, and we have basically 2 options:
                //  1. Id from current result metadata (or empty if not present)
                //  2. Empty id
                // I don't think it matters a lot which choice we make here.
                //  - Not sending ID should be a small bit cheaper for INSERTs, because we send less data.
                //  - Scylla currently has slightly weird implementation of ID for some statements,
                //    notable `LIST ROLES of`. In PREPARED, it sends NO_METADATA, and some result metadata id
                //    (which is a result of hashing empty string). In response to EXECUTE made with such ID,
                //    it will not send a new id, and will not send metadata (unless skip_metadata=false).
                //    Cassandra has a more reasonable approach to this. More details in:
                //     - https://github.com/scylladb/scylla-rust-driver/issues/1575#issuecomment-3990545877
                //     - https://github.com/scylladb/scylla-rust-driver/issues/1575#issuecomment-3990812038
                //    Sending empty id will force Scylla to resend id alongside metadata, giving us a chance to update
                //    it, and use it for subsequent executions.
                //    This isn't very important, `LIST ROLES of` performance doesn't matter, so its not a strong argument.
                (None, true) => Some(&[] as &[u8]),
            };

        CachedMetadataParameters {
            cached_metadata,
            skip_metadata,
            result_metadata_id,
        }
    }

    pub(crate) async fn execute_raw_with_consistency(
        &self,
        args: &ExecuteArgs<'_>,
    ) -> Result<QueryResponse, RequestAttemptError> {
        let prepared_statement = args.prepared_statement;
        let get_timestamp_from_gen = || {
            self.config
                .timestamp_generator
                .as_ref()
                .map(|generator| generator.next_timestamp())
        };
        let timestamp = prepared_statement
            .get_timestamp()
            .or_else(get_timestamp_from_gen);

        // On a connection that negotiated TABLETS_ROUTING_V2 the server reads exactly one
        // tablet-version block byte after the query parameters for every EXECUTE. Enforce
        // that invariant here, at the single chokepoint through which all EXECUTE frames
        // pass: append the caller's byte on a V2 connection, never append one otherwise.
        //
        // Note the split of responsibilities: the byte's *value* is entirely the caller's, while
        // whether one is sent at all is decided only here, because only this connection knows
        // what it negotiated.
        let tablet_version_block = self
            .features
            .protocol_features
            .tablets_v2_supported
            .then_some(args.tablet_block_hint);

        // If the server doesn't know the statement id (e.g. it evicted the
        // statement from its cache), it responds with `Unprepared`. The
        // statement is then reprepared, and the request is sent again. This is
        // done only once, so that a server that keeps responding with
        // `Unprepared` doesn't keep this loop going. The error of the second
        // attempt is returned, like any other error.
        let mut reprepared = false;
        let mut disable_trie_for_attempt = false;
        loop {
            // Scoped, so that the response is not kept in this future's state
            // while repreparing.
            {
                // Metadata may have changed in reprepare, or in some concurrent execution.
                let current_result_metadata = prepared_statement.get_current_result_metadata();
                let CachedMetadataParameters {
                    cached_metadata,
                    skip_metadata,
                    result_metadata_id,
                } = self
                    .calculate_cached_metadata_params(prepared_statement, &current_result_metadata);

                // Serialized before sending, so that the frame is not kept in this
                // future's state. ExecutionProfile sets a default serial_consistency
                // for LWTs on every call, whereas the server only attaches a
                // TrieWriteTemplate to non-conditional statements; gating on the
                // template and !is_confirmed_lwt preserves LWT semantics while
                // allowing TRIE_MUTATION on ordinary writes.
                let trie_request = if !disable_trie_for_attempt
                    && self.features.protocol_features.is_trie_format_enabled()
                    && !prepared_statement.is_confirmed_lwt()
                    && let Some(tpl) = prepared_statement.get_trie_write_template()
                {
                    let params: Vec<BoundParam<'_>> = args
                        .values
                        .iter()
                        .map(|rv| match rv {
                            RawValue::Value(b) => BoundParam::Value(b),
                            RawValue::Null => BoundParam::Null,
                            RawValue::Unset => BoundParam::Unset,
                        })
                        .collect();
                    match try_encode_partition_update(&tpl, &params, timestamp, None) {
                        Ok(Some((_raw_pk, payload, uses_client_ts, effective_ts))) => {
                            let flags = if uses_client_ts {
                                TRIE_MUTATION_FLAG_HAS_CLIENT_TIMESTAMP
                            } else {
                                0
                            };
                            let entry = TrieMutationEntry {
                                statement_id: prepared_statement.get_id().as_ref(),
                                template_schema_fingerprint: tpl.template_schema_fingerprint,
                                table_id: tpl.table_id,
                                trie_partition_update_bytes: &payload,
                            };
                            let msg = TrieMutation {
                                consistency: args.consistency,
                                flags,
                                default_timestamp: if uses_client_ts { effective_ts } else { None },
                                now_in_sec: None,
                                serial_consistency: None,
                                entries: std::slice::from_ref(&entry),
                            };
                            Some(self.serialize_request(
                                &msg,
                                true,
                                prepared_statement.config.tracing,
                            )?)
                        }
                        Ok(None) | Err(_) => None,
                    }
                } else {
                    None
                };
                let sent_trie_mutation = trie_request.is_some();

                let request = match trie_request {
                    Some(req) => req,
                    None => self.serialize_request(
                        &execute::Execute {
                            id: prepared_statement.get_id().as_ref().into(),
                            result_metadata_id: result_metadata_id.map(Into::into),
                            parameters: query::QueryParameters {
                                consistency: args.consistency,
                                serial_consistency: args.serial_consistency,
                                values: Cow::Borrowed(args.values),
                                page_size: args.page_size.map(Into::into),
                                timestamp,
                                skip_metadata,
                                paging_state: args.paging_state.clone(),
                            },
                            tablet_version_block,
                        },
                        true,
                        prepared_statement.config.tracing,
                    )?,
                };

                let task_response = self.router_handle.send_request(request).await?;
                let mut query_response =
                    self.parse_task_response(task_response, cached_metadata)?;
                // Only responses with a custom payload can carry tablet info. They are
                // rare, so updating tablets from them is boxed, together with the
                // response.
                //
                // `matches!` reads the payload without taking a reference. Once a local
                // is borrowed, even briefly (as by `is_some()`), the compiler keeps it in
                // this future's state until the end of its scope, also across the await
                // below, while it is moved out. That would put the whole response into
                // every prepared request's future. See
                // https://github.com/rust-lang/rust/issues/59087.
                #[expect(
                    clippy::redundant_pattern_matching,
                    reason = "is_some() would borrow query_response, keeping it in this future's state across the await (rust-lang/rust#59087)"
                )]
                if matches!(query_response.custom_payload, Some(_))
                    && let Some(spec) = prepared_statement.get_shared_table_spec()
                {
                    query_response =
                        Box::pin(self.update_tablets_from_response(spec, query_response)).await;
                }

                Self::handle_result_metadata_new_id(prepared_statement, &query_response);

                // If TRIE_MUTATION is rejected by the server (e.g. protocol/validation rejection
                // or repeated Unprepared after reprepare), fall back once to standard EXECUTE.
                if sent_trie_mutation
                    && let Response::Error(frame::response::Error { error, .. }) =
                        &query_response.response
                    && (matches!(error, DbError::Invalid | DbError::ProtocolError)
                        || (reprepared && matches!(error, DbError::Unprepared { .. })))
                {
                    disable_trie_for_attempt = true;
                    continue;
                }

                // Any response other than `Unprepared` is the result.
                let Response::Error(frame::response::Error {
                    error: DbError::Unprepared { statement_id },
                    ..
                }) = &query_response.response
                else {
                    return Ok(query_response);
                };
                // Still `Unprepared` after repreparing: give up, and return it.
                if reprepared {
                    return Ok(query_response);
                }
                debug!(
                    "Connection::execute: Got DbError::Unprepared - repreparing statement with id {:?}",
                    statement_id
                );
            }

            // Repreparing is rare, so it is boxed to keep its state out of every
            // request's future.
            Box::pin(self.reprepare(prepared_statement.get_statement(), prepared_statement))
                .await?;
            reprepared = true;
        }
    }

    /// Executes a prepared statements and fetches its results over multiple pages, using
    /// the asynchronous iterator interface.
    ///
    /// NOTE: This function only supports executing SELECT statements.
    /// More specifically, it expects that each response is of Rows kind.
    /// Other kinds of responses will result in an error.
    pub(crate) async fn execute_iter(
        self: Arc<Self>,
        prepared_statement: PreparedStatement,
        values: SerializedValues,
    ) -> Result<QueryPager, NextRowError> {
        let consistency = prepared_statement
            .config
            .determine_consistency(INTERNAL_STATEMENT_CONSISTENCY);
        let serial_consistency = prepared_statement.config.serial_consistency.flatten();

        QueryPager::new_for_connection_execute_iter(
            prepared_statement,
            values,
            self,
            consistency,
            serial_consistency,
        )
        .await
        .map_err(NextRowError::NextPageError)
    }

    pub(crate) async fn batch_with_consistency(
        &self,
        init_batch: &Batch,
        values: impl BatchValues,
        consistency: Consistency,
        serial_consistency: Option<SerialConsistency>,
        routing_hint: batch::BatchRoutingHint,
    ) -> Result<QueryResponse, RequestAttemptError> {
        // Set only if some statements had to be prepared. Boxed, as a `Cow` would
        // take a whole `Batch` in this future's state even when borrowing.
        let prepared_batch: Box<Batch>;
        // Scoped, as checking the statements to prepare borrows them, which would
        // keep them in this future's state.
        let batch = {
            let to_prepare = Self::batch_statements_to_prepare(init_batch, &values);
            if to_prepare.is_empty() {
                init_batch
            } else {
                // Rare, as values for unprepared statements are discouraged, so it
                // is boxed to keep its state out of every request's future.
                prepared_batch =
                    Box::new(Box::pin(self.prepare_batch(init_batch, to_prepare)).await?);
                &prepared_batch
            }
        };

        let get_timestamp_from_gen = || {
            self.config
                .timestamp_generator
                .as_ref()
                .map(|generator| generator.next_timestamp())
        };
        let timestamp = batch.get_timestamp().or_else(get_timestamp_from_gen);

        // Try CEP-57 TRIE_MUTATION batch path when TRIE_FORMAT is negotiated on this connection,
        // batch is non-counter, every statement is prepared as a non-LWT write with a valid
        // TrieWriteTemplate, and no two entries target the same (table_id, raw_pk).
        // ExecutionProfile carries a default serial_consistency for LWTs, so eligibility is gated
        // on !is_confirmed_lwt() and template presence rather than serial_consistency.is_none().
        let can_try_trie_batch = self.features.protocol_features.is_trie_format_enabled()
            && !batch.statements.is_empty()
            && batch.get_type() != batch::BatchType::Counter
            && batch.statements.iter().all(|s| match s {
                BatchStatement::PreparedStatement(ps) => {
                    !ps.is_confirmed_lwt() && ps.get_trie_write_template().is_some()
                }
                BatchStatement::Query(_) => false,
            });

        // Pre-serialize batch values if we may try TRIE_MUTATION so we can retry cleanly on Unprepared.
        let trie_batch_serialized_values: Option<Vec<SerializedValues>> = if can_try_trie_batch {
            let mut v_iter = values.batch_values_iter();
            let mut svs = Vec::with_capacity(batch.statements.len());
            let mut ok = true;
            for stmt in &batch.statements {
                if let BatchStatement::PreparedStatement(ps) = stmt {
                    let ctx = RowSerializationContext::from_prepared(ps.get_prepared_metadata());
                    let mut had_next = true;
                    match SerializedValues::from_closure(|w| match v_iter.serialize_next(&ctx, w) {
                        Some(res) => res,
                        None => {
                            had_next = false;
                            Ok(())
                        }
                    }) {
                        Ok((sv, ())) if had_next => svs.push(sv),
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
            }
            if ok && v_iter.skip_next().is_none() {
                Some(svs)
            } else {
                None
            }
        } else {
            None
        };

        let contexts = batch.statements.iter().map(|bs| match bs {
            BatchStatement::Query(_) => RowSerializationContext::empty(),
            BatchStatement::PreparedStatement(ps) => {
                RowSerializationContext::from_prepared(ps.get_prepared_metadata())
            }
        });

        let values = RawBatchValuesAdapter::new(values, contexts);

        // On a connection that negotiated TABLETS_ROUTING_V2, the server
        // requires a routing hint on every BATCH.
        let routing_hint = self
            .features
            .protocol_features
            .tablets_v2_supported
            .then_some(routing_hint);

        let batch_frame = batch::Batch {
            statements: Cow::Borrowed(&batch.statements),
            values,
            batch_type: batch.get_type(),
            consistency,
            serial_consistency,
            timestamp,
            routing_hint,
        };

        // Routing information returned for a batch describes the tablet of
        // the routing statement, so it's filed under that statement's table.
        let routing_table_spec = routing_hint
            .and_then(|hint| hint.get_routing_statement_index())
            .and_then(|index| batch.statements.get(usize::from(index)))
            .and_then(|statement| match statement {
                BatchStatement::PreparedStatement(ps) => ps.get_shared_table_spec(),
                BatchStatement::Query(_) => None,
            });

        let mut disable_trie_batch = false;
        let mut reprepared_ids: HashSet<Bytes> = HashSet::new();
        loop {
            // Scoped, so that the response is not kept in this future's state
            // while repreparing.
            let statement_id = {
                let maybe_trie_req = if !disable_trie_batch
                    && let Some(ref svs) = trie_batch_serialized_values
                {
                    Self::try_build_trie_batch_request(self, batch, svs, consistency, timestamp)?
                } else {
                    None
                };
                let sent_trie_batch = maybe_trie_req.is_some();

                let mut query_response = match maybe_trie_req {
                    Some(req) => {
                        let task_resp = self.router_handle.send_request(req).await?;
                        self.parse_task_response(task_resp, None)?
                    }
                    None => self
                        .send_request(&batch_frame, true, batch.config.tracing, None)
                        .await
                        .map_err(RequestAttemptError::from)?,
                };

                match query_response.response {
                    Response::Error(err) => match err.error {
                        DbError::Unprepared { statement_id } => {
                            if !reprepared_ids.insert(statement_id.clone()) {
                                if sent_trie_batch {
                                    disable_trie_batch = true;
                                    continue;
                                }
                                return Err(frame::response::Error {
                                    error: DbError::Unprepared { statement_id },
                                    reason: err.reason,
                                }
                                .into());
                            }
                            statement_id
                        }
                        DbError::Invalid | DbError::ProtocolError if sent_trie_batch => {
                            disable_trie_batch = true;
                            continue;
                        }
                        _ => return Err(err.into()),
                    },
                    Response::Result(_) => {
                        // Only responses with a custom payload can carry tablet info. They are
                        // rare, so updating tablets from them is boxed, together with the
                        // response.
                        //
                        // `matches!` reads the payload without taking a reference. Once a local
                        // is borrowed, even briefly (as by `is_some()`), the compiler keeps it in
                        // this future's state until the end of its scope, also across the await
                        // below, while it is moved out. That would put the whole response into
                        // every prepared request's future. See
                        // https://github.com/rust-lang/rust/issues/59087.
                        #[expect(
                            clippy::redundant_pattern_matching,
                            reason = "is_some() would borrow query_response, keeping it in this future's state across the await (rust-lang/rust#59087)"
                        )]
                        if matches!(query_response.custom_payload, Some(_))
                            && let Some(spec) = routing_table_spec
                        {
                            query_response =
                                Box::pin(self.update_tablets_from_response(spec, query_response))
                                    .await;
                        }
                        return Ok(query_response);
                    }
                    _ => {
                        return Err(RequestAttemptError::UnexpectedResponse(
                            query_response.response.to_response_kind(),
                        ));
                    }
                }
            };
            debug!(
                "Connection::batch: got DbError::Unprepared - repreparing statement with id {:?}",
                statement_id
            );
            let matching_stmts: Vec<&PreparedStatement> = batch
                .statements
                .iter()
                .filter_map(|s| match s {
                    BatchStatement::PreparedStatement(s) if *s.get_id() == statement_id => Some(s),
                    _ => None,
                })
                .collect();
            if matching_stmts.is_empty() {
                return Err(RequestAttemptError::RepreparedIdMissingInBatch);
            }
            // Repreparing is rare, so it is boxed to keep its state out of every
            // request's future.
            Box::pin(self.reprepare(matching_stmts[0].get_statement(), matching_stmts[0])).await?;
            let refreshed = matching_stmts[0].get_trie_write_template();
            for other in &matching_stmts[1..] {
                other.update_trie_write_template(refreshed.clone());
            }
        }
    }

    /// Returns the unprepared statements of the batch that have values, which
    /// have to be prepared before sending the batch.
    fn try_build_trie_batch_request(
        &self,
        batch: &Batch,
        svs: &[SerializedValues],
        consistency: Consistency,
        timestamp: Option<i64>,
    ) -> Result<Option<SerializedRequest>, RequestAttemptError> {
        let mut seen_table_pks: HashSet<(Uuid, Vec<u8>)> =
            HashSet::with_capacity(batch.statements.len());
        let mut encoded: Vec<(&[u8], i64, Uuid, Vec<u8>)> =
            Vec::with_capacity(batch.statements.len());
        let mut batch_uses_client_ts: Option<bool> = None;
        let mut batch_effective_ts: Option<i64> = None;

        for (stmt, sv) in batch.statements.iter().zip(svs.iter()) {
            let BatchStatement::PreparedStatement(ps) = stmt else {
                return Ok(None);
            };
            let Some(tpl) = ps.get_trie_write_template() else {
                return Ok(None);
            };
            let params: Vec<BoundParam<'_>> = sv
                .iter()
                .map(|rv| match rv {
                    RawValue::Value(b) => BoundParam::Value(b),
                    RawValue::Null => BoundParam::Null,
                    RawValue::Unset => BoundParam::Unset,
                })
                .collect();
            let Ok(Some((raw_pk, payload, uses_client_ts, effective_ts))) =
                try_encode_partition_update(&tpl, &params, timestamp, None)
            else {
                return Ok(None);
            };
            if !seen_table_pks.insert((tpl.table_id, raw_pk)) {
                return Ok(None);
            }
            match batch_uses_client_ts {
                None => {
                    batch_uses_client_ts = Some(uses_client_ts);
                    batch_effective_ts = effective_ts;
                }
                Some(prev) => {
                    if prev != uses_client_ts
                        || (uses_client_ts && batch_effective_ts != effective_ts)
                    {
                        return Ok(None);
                    }
                }
            }
            encoded.push((
                ps.get_id().as_ref(),
                tpl.template_schema_fingerprint,
                tpl.table_id,
                payload,
            ));
        }

        if encoded.is_empty() {
            return Ok(None);
        }

        let uses_client_ts = batch_uses_client_ts.unwrap_or(false);
        let mut flags = 0;
        if uses_client_ts {
            flags |= TRIE_MUTATION_FLAG_HAS_CLIENT_TIMESTAMP;
        }
        if batch.get_type() == batch::BatchType::Logged {
            flags |= TRIE_MUTATION_FLAG_LOGGED_BATCH;
        }
        let entries: Vec<TrieMutationEntry<'_>> = encoded
            .iter()
            .map(|(id, fp, tid, payload)| TrieMutationEntry {
                statement_id: id,
                template_schema_fingerprint: *fp,
                table_id: *tid,
                trie_partition_update_bytes: payload.as_slice(),
            })
            .collect();
        let msg = TrieMutation {
            consistency,
            flags,
            default_timestamp: if uses_client_ts {
                batch_effective_ts
            } else {
                None
            },
            now_in_sec: None,
            serial_consistency: None,
            entries: &entries,
        };
        Ok(Some(self.serialize_request(
            &msg,
            true,
            batch.config.tracing,
        )?))
    }

    fn batch_statements_to_prepare(batch: &Batch, values: impl BatchValues) -> HashSet<&str> {
        let mut to_prepare = HashSet::<&str>::new();
        let mut values_iter = values.batch_values_iter();
        for stmt in &batch.statements {
            if let BatchStatement::Query(query) = stmt {
                if let Some(false) = values_iter.is_empty_next() {
                    to_prepare.insert(&query.contents);
                }
            } else {
                values_iter.skip_next();
            }
        }
        to_prepare
    }

    async fn prepare_batch(
        &self,
        init_batch: &Batch,
        to_prepare: HashSet<&str>,
    ) -> Result<Batch, RequestAttemptError> {
        let mut prepared_queries = HashMap::<&str, PreparedStatement>::new();

        for query in &to_prepare {
            let prepared = self.prepare(&Statement::new(query.to_string())).await?;
            prepared_queries.insert(query, prepared);
        }

        let mut batch = Batch::new_from(init_batch);
        for stmt in &init_batch.statements {
            match stmt {
                BatchStatement::Query(query) => match prepared_queries.get(query.contents.as_str())
                {
                    Some(prepared) => batch.append_statement(prepared.clone()),
                    None => batch.append_statement(query.clone()),
                },
                BatchStatement::PreparedStatement(prepared) => {
                    batch.append_statement(prepared.clone());
                }
            }
        }

        Ok(batch)
    }

    pub(super) async fn use_keyspace(
        &self,
        keyspace_name: &VerifiedKeyspaceName,
    ) -> Result<(), UseKeyspaceError> {
        // Trying to pass keyspace_name as bound value doesn't work
        // We have to send "USE " + keyspace_name
        let query: Statement = match keyspace_name.is_case_sensitive {
            true => format!("USE \"{}\"", keyspace_name.as_str()).into(),
            false => format!("USE {}", keyspace_name.as_str()).into(),
        };

        let query_response = self.query_raw_unpaged(&query).await?;
        Self::verify_use_keyspace_result(keyspace_name, query_response)
    }

    fn verify_use_keyspace_result(
        keyspace_name: &VerifiedKeyspaceName,
        query_response: QueryResponse,
    ) -> Result<(), UseKeyspaceError> {
        match query_response.response {
            Response::Result(result::Result::SetKeyspace(set_keyspace)) => {
                if !set_keyspace
                    .keyspace_name
                    .eq_ignore_ascii_case(keyspace_name.as_str())
                {
                    let expected_keyspace_name_lowercase = keyspace_name.as_str().to_lowercase();
                    let result_keyspace_name_lowercase = set_keyspace.keyspace_name.to_lowercase();

                    return Err(UseKeyspaceError::KeyspaceNameMismatch {
                        expected_keyspace_name_lowercase,
                        result_keyspace_name_lowercase,
                    });
                }

                Ok(())
            }
            Response::Error(err) => Err(UseKeyspaceError::RequestError(
                RequestAttemptError::DbError(err.error, err.reason),
            )),
            _ => Err(UseKeyspaceError::RequestError(
                RequestAttemptError::UnexpectedResponse(query_response.response.to_response_kind()),
            )),
        }
    }

    async fn register(
        &self,
        event_types_to_register_for: Vec<EventType>,
    ) -> Result<(), ConnectionSetupRequestError> {
        let err = |kind: ConnectionSetupRequestErrorKind| {
            ConnectionSetupRequestError::new(CqlRequestKind::Register, kind)
        };

        let register_frame = Register {
            event_types_to_register_for,
        };

        // Extract the response and tidy up the errors.
        match self.send_request(&register_frame, true, false, None).await {
            Ok(r) => match r.response {
                Response::Ready => Ok(()),
                Response::Error(Error { error, reason }) => {
                    Err(err(ConnectionSetupRequestErrorKind::DbError(error, reason)))
                }
                _ => Err(err(ConnectionSetupRequestErrorKind::UnexpectedResponse(
                    r.response.to_response_kind(),
                ))),
            },
            Err(e) => match e {
                InternalRequestError::CqlRequestSerialization(e) => Err(err(e.into())),
                InternalRequestError::BodyExtensionsParseError(e) => Err(err(e.into())),
                InternalRequestError::CqlResponseParseError(e) => match e {
                    // Parsing the READY response cannot fail. Only remaining valid response is ERROR.
                    CqlResponseParseError::CqlErrorParseError(e) => Err(err(e.into())),
                    _ => Err(err(ConnectionSetupRequestErrorKind::UnexpectedResponse(
                        e.to_response_kind(),
                    ))),
                },
                InternalRequestError::BrokenConnection(e) => Err(err(e.into())),
                InternalRequestError::UnableToAllocStreamId => {
                    Err(err(ConnectionSetupRequestErrorKind::UnableToAllocStreamId))
                }
            },
        }
    }

    async fn send_request(
        &self,
        request: &impl SerializableRequest,
        compress: bool,
        tracing: bool,
        cached_metadata: Option<&Arc<ResultMetadata<'static>>>,
    ) -> Result<QueryResponse, InternalRequestError> {
        let request = self.serialize_request(request, compress, tracing)?;
        let task_response = self.router_handle.send_request(request).await?;
        self.parse_task_response(task_response, cached_metadata)
    }

    fn serialize_request(
        &self,
        request: &impl SerializableRequest,
        compress: bool,
        tracing: bool,
    ) -> Result<SerializedRequest, CqlRequestSerializationError> {
        let compression = if compress {
            self.config.compression
        } else {
            None
        };
        SerializedRequest::make_for_version(
            request,
            self.features.protocol_features.protocol_version,
            compression,
            tracing,
        )
    }

    fn parse_task_response(
        &self,
        task_response: TaskResponse,
        cached_metadata: Option<&Arc<ResultMetadata<'static>>>,
    ) -> Result<QueryResponse, InternalRequestError> {
        let response = Self::parse_response(
            task_response,
            self.config.compression,
            &self.features.protocol_features,
            cached_metadata,
        )?;

        Ok(response)
    }

    fn parse_response(
        task_response: TaskResponse,
        compression: Option<Compression>,
        features: &ProtocolFeatures,
        cached_metadata: Option<&Arc<ResultMetadata<'static>>>,
    ) -> Result<QueryResponse, ResponseParseError> {
        let body_with_ext = frame::parse_response_body_extensions(
            task_response.params.flags,
            compression,
            task_response.body,
        )?;

        for warn_description in &body_with_ext.warnings {
            warn!(
                warning = warn_description.as_str(),
                "Response from the database contains a warning",
            );
        }

        let response = Response::deserialize(
            features,
            task_response.opcode,
            body_with_ext.body,
            cached_metadata,
        )?;

        Ok(QueryResponse {
            response,
            // Built with exact capacity, so this doesn't reallocate.
            warnings: body_with_ext.warnings.into_boxed_slice(),
            tracing_id: body_with_ext.trace_id,
            custom_payload: body_with_ext.custom_payload.map(Box::new),
        })
    }

    async fn run_router(
        config: HostConnectionConfig,
        stream: impl SplitTransport,
        receiver: mpsc::Receiver<SerializedRequest>,
        error_sender: tokio::sync::oneshot::Sender<ConnectionError>,
        router_handle: Arc<RouterHandle>,
        node_address: SocketAddr,
    ) -> Result<RemoteHandle<()>, std::io::Error> {
        async fn spawn_router_and_get_handle(
            config: HostConnectionConfig,
            stream: impl SplitTransport,
            receiver: mpsc::Receiver<SerializedRequest>,
            error_sender: tokio::sync::oneshot::Sender<ConnectionError>,
            router_handle: Arc<RouterHandle>,
            node_address: SocketAddr,
        ) -> RemoteHandle<()> {
            let (task, handle) = Connection::router(
                config,
                stream,
                receiver,
                error_sender,
                router_handle,
                node_address,
            )
            .remote_handle();
            tokio::task::spawn(task);
            handle
        }

        if let Some(tls_config) = &config.tls_config {
            match tls_config.new_tls(node_address)? {
                #[cfg(feature = "openssl-010")]
                crate::network::tls::Tls::OpenSsl010(ssl) => {
                    let mut stream = tokio_openssl::SslStream::new(ssl, stream)
                        .map_err(crate::network::tls::TlsError::OpenSsl010)?;
                    std::pin::Pin::new(&mut stream)
                        .connect()
                        .await
                        .map_err(std::io::Error::other)?;
                    return Ok(spawn_router_and_get_handle(
                        config,
                        stream,
                        receiver,
                        error_sender,
                        router_handle,
                        node_address,
                    )
                    .await);
                }
                #[cfg(feature = "rustls-023")]
                crate::network::tls::Tls::Rustls023 { connector } => {
                    use rustls::pki_types::ServerName;
                    let server_name = ServerName::IpAddress(node_address.ip().into());
                    let stream = connector.connect(server_name, stream).await?;
                    return Ok(spawn_router_and_get_handle(
                        config,
                        stream,
                        receiver,
                        error_sender,
                        router_handle,
                        node_address,
                    )
                    .await);
                }
            }
        }

        Ok(spawn_router_and_get_handle(
            config,
            stream,
            receiver,
            error_sender,
            router_handle,
            node_address,
        )
        .await)
    }

    async fn router(
        config: HostConnectionConfig,
        stream: impl SplitTransport,
        mut receiver: mpsc::Receiver<SerializedRequest>,
        error_sender: tokio::sync::oneshot::Sender<ConnectionError>,
        router_handle: Arc<RouterHandle>,
        node_address: SocketAddr,
    ) {
        let (read_half, write_half) = stream.split_transport();
        let streams = &router_handle.streams;

        let write_coalescing_delay = config.write_coalescing_delay;

        let k = Self::keepaliver(
            Arc::clone(&router_handle),
            config.keepalive_interval,
            config.keepalive_timeout,
            node_address,
        );

        // The reader runs in its own task, so that reading responses and
        // writing requests of one connection can run on different threads.
        let mut reader = AbortOnDrop(tokio::task::spawn({
            let router_handle = Arc::clone(&router_handle);
            let event_sender = config.event_sender.map(|(sender, _)| sender);
            let compression = config.compression;
            async move {
                Self::reader(
                    BufReader::with_capacity(READ_BUFFER_SIZE, read_half),
                    &router_handle,
                    event_sender,
                    compression,
                )
                .await
            }
        }));

        let (result, reader_finished) = {
            // Only v5 connections switch to segments.
            let framing = (router_handle.protocol_version >= ProtocolVersion::V5)
                .then_some(&router_handle.framing);
            let w = Self::writer(write_half, &mut receiver, write_coalescing_delay, framing);
            let o = Self::orphaner(streams);
            // Unlike `try_join!`, this gives each future its own waker, so a wakeup
            // polls only the futures that were woken. Writes then don't poll the
            // idle timers of the orphaner and keepaliver.
            let tasks: FuturesUnordered<BoxFuture<'_, Result<(), BrokenConnectionError>>> =
                [w.boxed(), o.boxed(), k.boxed()].into_iter().collect();
            tokio::select! {
                result = &mut reader.0 => match result {
                    Ok(result) => (result, true),
                    Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
                    // Cancelled when the runtime shuts down.
                    Err(_) => (Ok(()), true),
                },
                result = tasks.try_collect::<()>() => (result, false),
            }
        };

        let error: BrokenConnectionError = match result {
            Ok(_) => return, // Connection was dropped, we can return
            Err(err) => err,
        };

        // No more requests are accepted. The reader is stopped before failing the
        // pending requests, so that it no longer completes them.
        receiver.close();
        if !reader_finished {
            reader.0.abort();
            let _ = (&mut reader.0).await;
        }

        // Draining the closed channel waits for requests that reserved room in it.
        // After it, each request either failed to reserve room (and got an error),
        // or waits in its stream slot, and no more stream ids can be allocated.
        while receiver.recv().await.is_some() {}

        // Respond to all pending requests with the error
        streams.fail_all(&error);

        // If someone is listening for connection errors notify them
        let _ = error_sender.send(error.into());
    }

    async fn reader(
        mut read_half: impl AsyncRead + Unpin,
        router_handle: &RouterHandle,
        event_sender: Option<mpsc::Sender<Event>>,
        compression: Option<Compression>,
    ) -> Result<(), BrokenConnectionError> {
        let streams = &router_handle.streams;
        // Set once protocol v5 framing starts: whether segments use LZ4, and the
        // envelopes taken out of the segments.
        let mut segments: Option<(bool, EnvelopeAssembler)> = None;
        loop {
            let (mut params, opcode, body) = match &mut segments {
                None => {
                    let envelope = frame::read_response_frame(&mut read_half)
                        .await
                        .map_err(BrokenConnectionErrorKind::FrameHeaderParseError)?;
                    let (params, opcode, _) = &envelope;
                    // The server frames everything after its response to a v5 STARTUP.
                    if params.version & 0x7F >= ProtocolVersion::V5.as_u8()
                        && matches!(opcode, ResponseOpcode::Ready | ResponseOpcode::Authenticate)
                    {
                        let lz4 = router_handle.segments_lz4.load(AtomicOrdering::Acquire);
                        let framing = if lz4 {
                            Framing::SEGMENTS_LZ4
                        } else {
                            Framing::SEGMENTS
                        };
                        router_handle
                            .framing
                            .store(framing, AtomicOrdering::Release);
                        segments = Some((lz4, EnvelopeAssembler::default()));
                    }
                    envelope
                }
                Some((lz4, assembler)) => match assembler
                    .next_envelope()
                    .map_err(BrokenConnectionErrorKind::FrameHeaderParseError)?
                {
                    Some(envelope) => envelope,
                    None => {
                        let segment = segment::read_segment(&mut read_half, *lz4)
                            .await
                            .map_err(BrokenConnectionErrorKind::FrameHeaderParseError)?;
                        assembler
                            .push(segment)
                            .map_err(BrokenConnectionErrorKind::FrameHeaderParseError)?;
                        continue;
                    }
                },
            };

            // v5 compresses segments; the envelope's compression flag is ignored.
            if params.version & 0x7F >= ProtocolVersion::V5.as_u8() {
                params.flags &= !frame::flag::COMPRESSION;
            }
            let response = TaskResponse {
                params,
                opcode,
                body,
            };

            match params.stream.cmp(&-1) {
                Ordering::Less => {
                    // The spec reserves negative-numbered streams for server-generated
                    // events. As of writing this driver, there are no other negative
                    // streams used apart from -1, so ignore it.
                    continue;
                }
                Ordering::Equal => {
                    if let Some(event_sender) = event_sender.as_ref() {
                        Self::handle_event(response, compression, event_sender)
                            .await
                            .map_err(BrokenConnectionErrorKind::CqlEventHandlingError)?
                    }
                    continue;
                }
                _ => {}
            }

            if !streams.complete(params.stream, response) {
                // Unsolicited frame. This should not happen and indicates
                // a bug either in the driver, or in the database
                warn!(
                    "Received response with unexpected StreamId {}",
                    params.stream
                );
                return Err(BrokenConnectionErrorKind::UnexpectedStreamId(params.stream).into());
            }
        }
    }

    async fn writer(
        mut write_half: impl AsyncWrite + Unpin,
        request_receiver: &mut mpsc::Receiver<SerializedRequest>,
        write_coalescing_delay: Option<WriteCoalescingDelay>,
        framing: Option<&AtomicU8>,
    ) -> Result<(), BrokenConnectionError> {
        let mut buf: Vec<u8> = Vec::with_capacity(WRITE_BATCH_SIZE);
        // Created when protocol v5 framing starts.
        let mut segments: Option<SegmentEncoder> = None;
        // When the Connection object is dropped, the sender half
        // of the channel will be dropped, this task will return an error
        // and the whole worker will be stopped
        while let Some(mut req) = request_receiver.recv().await {
            let mut num_requests = 0;
            let mut total_sent = 0;
            // Bytes of requests in `buf`, which LZ4 segments hold compressed.
            let mut batch_size = 0;
            loop {
                // Checked for every request: the switch can come during a batch,
                // e.g. while waiting for more requests to coalesce.
                if let Some(framing) = framing.filter(|_| segments.is_none()) {
                    match framing.load(AtomicOrdering::Acquire) {
                        Framing::SEGMENTS => segments = Some(SegmentEncoder::new(false)),
                        Framing::SEGMENTS_LZ4 => segments = Some(SegmentEncoder::new(true)),
                        _ => {}
                    }
                }
                let req_data: &[u8] = req.get_data();
                total_sent += req_data.len();
                num_requests += 1;
                if batch_size + req_data.len() > WRITE_BATCH_SIZE {
                    Self::write_batch(&mut write_half, &mut buf, segments.as_mut()).await?;
                    batch_size = 0;
                }
                match &mut segments {
                    Some(encoder) => encoder.push_envelope(req_data, &mut buf),
                    // Large requests skip the buffer.
                    None if req_data.len() >= WRITE_BATCH_SIZE => {
                        Self::write_all(&mut write_half, req_data).await?
                    }
                    None => buf.extend_from_slice(req_data),
                }
                batch_size += req_data.len();
                if batch_size >= WRITE_BATCH_SIZE {
                    Self::write_batch(&mut write_half, &mut buf, segments.as_mut()).await?;
                    batch_size = 0;
                }
                drop(req);
                req = match request_receiver.try_recv() {
                    Ok(r) => r,
                    Err(_) => match write_coalescing_delay {
                        Some(WriteCoalescingDelay::SmallNondeterministic) => {
                            // Yielding was empirically tested to inject a 1-300µs delay,
                            // much better than tokio::time::sleep's 1ms granularity.
                            // Also, yielding in a busy system let's the queue catch up with new items.
                            tokio::task::yield_now().await;
                            match request_receiver.try_recv() {
                                Ok(r) => r,
                                Err(_) => break,
                            }
                        }
                        Some(WriteCoalescingDelay::Milliseconds(ms)) => {
                            tokio::time::sleep(Duration::from_millis(ms.get())).await;
                            match request_receiver.try_recv() {
                                Ok(r) => r,
                                Err(_) => break,
                            }
                        }
                        None => break,
                    },
                }
            }
            trace!("Sending {} requests; {} bytes", num_requests, total_sent);
            Self::write_batch(&mut write_half, &mut buf, segments.as_mut()).await?;
        }

        Ok(())
    }

    /// Writes and clears `buf`, which holds whole envelopes, or the segments of
    /// `segments` once its open segment is finished.
    async fn write_batch(
        write_half: &mut (impl AsyncWrite + Unpin),
        buf: &mut Vec<u8>,
        segments: Option<&mut SegmentEncoder>,
    ) -> Result<(), BrokenConnectionError> {
        if let Some(encoder) = segments {
            encoder.finish(buf);
        }
        if !buf.is_empty() {
            Self::write_all(write_half, buf).await?;
            buf.clear();
            // A large v5 request is copied into segments here; don't keep its memory.
            if buf.capacity() > 2 * WRITE_BATCH_SIZE {
                buf.shrink_to(WRITE_BATCH_SIZE);
            }
        }
        Ok(())
    }

    async fn write_all(
        write_half: &mut (impl AsyncWrite + Unpin),
        data: &[u8],
    ) -> Result<(), BrokenConnectionError> {
        write_half
            .write_all(data)
            .await
            .map_err(BrokenConnectionErrorKind::WriteError)?;
        // TLS streams buffer internally; for TCP this is a no-op.
        write_half
            .flush()
            .await
            .map_err(BrokenConnectionErrorKind::WriteError)?;
        Ok(())
    }

    // Checks the count of old orphans periodically. After an old orphan
    // threshold is reached, `orphaner` returns an error causing the connection
    // to break.
    async fn orphaner(streams: &StreamSlots) -> Result<(), BrokenConnectionError> {
        let mut interval = tokio::time::interval(OLD_AGE_ORPHAN_THRESHOLD);
        loop {
            interval.tick().await;
            let old_orphan_count = streams.old_orphans_count();
            if old_orphan_count > OLD_ORPHAN_COUNT_THRESHOLD {
                warn!("Too many old orphaned stream ids: {}", old_orphan_count);
                return Err(BrokenConnectionErrorKind::TooManyOrphanedStreamIds(
                    old_orphan_count as u16,
                )
                .into());
            }
        }
    }

    async fn keepaliver(
        router_handle: Arc<RouterHandle>,
        keepalive_interval: Option<Duration>,
        keepalive_timeout: Option<Duration>,
        node_address: SocketAddr, // This address is only used to enrich the log messages
    ) -> Result<(), BrokenConnectionError> {
        async fn issue_keepalive_query(
            router_handle: &RouterHandle,
        ) -> Result<(), BrokenConnectionError> {
            let keepalive_error = |req_err: InternalRequestError| -> BrokenConnectionError {
                BrokenConnectionErrorKind::KeepaliveRequestError(Arc::new(req_err)).into()
            };
            let request = SerializedRequest::make_for_version(
                &Options,
                router_handle.protocol_version,
                None,
                false,
            )
            .map_err(|e| keepalive_error(e.into()))?;
            router_handle
                .send_request(request)
                .await
                .map(|_| ())
                .map_err(keepalive_error)
        }

        if let Some(keepalive_interval) = keepalive_interval {
            let mut interval = tokio::time::interval(keepalive_interval);
            interval.tick().await; // Use up the first, instant tick.

            // Default behaviour (Burst) is not suitable for sending keepalives.
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                // A lost wakeup is impossible here: `Notify::notify_one` stores a permit
                // when no task is awaiting `notified()`, so a hint that arrives while this
                // loop is busy sending a keepalive is consumed by the next iteration.
                tokio::select! {
                    _ = interval.tick() => {}
                    () = router_handle.keepalive_hint.notified() => {
                        debug!(
                            "Received a keepalive hint for the connection to node {} - issuing a keepalive request immediately",
                            node_address
                        );
                        // The keepalive that is about to be sent restarts the idle period,
                        // so the next periodic keepalive should be a full interval away.
                        interval.reset();
                    }
                }

                if !router_handle.setup_done.load(AtomicOrdering::Acquire) {
                    // A handshake that stalls fails like an unanswered keepalive.
                    if let Some(timeout) = keepalive_timeout {
                        let finished = router_handle.setup_finished.notified();
                        if tokio::time::timeout(timeout, finished).await.is_err()
                            && !router_handle.setup_done.load(AtomicOrdering::Acquire)
                        {
                            warn!(
                                "Timed out while setting up the connection to node {}",
                                node_address
                            );
                            return Err(BrokenConnectionErrorKind::KeepaliveTimeout(
                                node_address.ip(),
                            )
                            .into());
                        }
                    }
                    continue;
                }
                let keepalive_query = issue_keepalive_query(&router_handle);
                let query_result = if let Some(timeout) = keepalive_timeout {
                    match tokio::time::timeout(timeout, keepalive_query).await {
                        Ok(res) => res,
                        Err(_) => {
                            warn!(
                                "Timed out while waiting for response to keepalive request on connection to node {}",
                                node_address
                            );
                            return Err(BrokenConnectionErrorKind::KeepaliveTimeout(
                                node_address.ip(),
                            )
                            .into());
                        }
                    }
                } else {
                    keepalive_query.await
                };
                if let Err(err) = query_result {
                    warn!(
                        "Failed to execute keepalive request on connection to node {} - {}",
                        node_address, err
                    );
                    return Err(err);
                }

                trace!(
                    "Keepalive request successful on connection to node {}",
                    node_address
                );
            }
        } else {
            // No keepalives are to be sent.
            Ok(())
        }
    }

    async fn handle_event(
        task_response: TaskResponse,
        compression: Option<Compression>,
        event_sender: &mpsc::Sender<Event>,
    ) -> Result<(), CqlEventHandlingError> {
        // Protocol features are negotiated during connection handshake.
        // However, the router is already created and sent to a different tokio
        // task before the handshake begins, therefore it's hard to cleanly
        // update the protocol features in the router at this point.
        // Making it possible would require restructuring the handshake process,
        // or passing the negotiated features via a channel/mutex/etc.
        // Fortunately, events do not need information about protocol features
        // to be serialized (yet), therefore I'm leaving this problem for
        // future implementers.
        let features = ProtocolFeatures::default(); // TODO: Use the right features

        let event = match Self::parse_response(task_response, compression, &features, None) {
            Ok(r) => match r.response {
                Response::Event(event) => event,
                _ => {
                    error!("Expected to receive Event response, got {:?}", r.response);
                    return Err(CqlEventHandlingError::UnexpectedResponse(
                        r.response.to_response_kind(),
                    ));
                }
            },
            Err(e) => match e {
                ResponseParseError::BodyExtensionsParseError(e) => return Err(e.into()),
                ResponseParseError::CqlResponseParseError(e) => match e {
                    CqlResponseParseError::CqlEventParseError(e) => return Err(e.into()),
                    // Received a response other than EVENT, but failed to deserialize it.
                    _ => {
                        return Err(CqlEventHandlingError::UnexpectedResponse(
                            e.to_response_kind(),
                        ));
                    }
                },
            },
        };

        event_sender
            .send(event)
            .await
            .map_err(|_| CqlEventHandlingError::SendError)
    }

    pub(crate) fn get_shard_info(&self) -> &Option<ShardInfo> {
        &self.features.shard_info
    }

    pub(crate) fn get_shard_aware_port(&self) -> Option<u16> {
        self.features.shard_aware_port
    }

    /// The host ID that the node reported in its `SUPPORTED` response.
    ///
    /// `None` if the node did not report one (Cassandra, ScyllaDB without host ID
    /// discovery) or reported a malformed value.
    pub(crate) fn get_host_id(&self) -> Option<Uuid> {
        self.features.host_id
    }

    fn set_features(&mut self, features: ConnectionFeatures) {
        self.features = features;
    }

    pub(crate) fn is_to_scylladb(&self) -> bool {
        self.features.is_to_scylladb()
    }

    pub(crate) fn tablets_v2_supported(&self) -> bool {
        self.features.protocol_features.tablets_v2_supported
    }

    pub(crate) fn get_connect_address(&self) -> SocketAddr {
        self.connect_address
    }

    /// Makes this connection's keepaliver issue a keepalive (`OPTIONS`) request
    /// immediately, instead of waiting for the next `keepalive_interval` tick.
    ///
    /// Called upon a `STATUS_CHANGE DOWN` hint for this connection's node: the node is
    /// supposedly down, so the connection is likely defunct and it is better to probe it
    /// now than at the next interval tick. If the probe fails, the connection is closed;
    /// if it succeeds, the node is likely still alive and the connection keeps serving
    /// requests.
    ///
    /// The hint cannot be lost if the keepaliver happens to be busy sending or awaiting
    /// a keepalive at this moment, because `Notify::notify_one` *stores* a permit that
    /// the keepaliver consumes on its next iteration.
    ///
    /// This is a no-op if keepalives are disabled for this connection
    /// (`keepalive_interval == None`), because then there is no keepaliver task to
    /// consume the notification.
    pub(crate) fn trigger_keepalive(&self) {
        self.router_handle.keepalive_hint.notify_one();
    }

    /// Passes the tablet info carried by the response, if any, to the tablet
    /// updater, waiting for room if its channel is full.
    ///
    /// Takes the response and gives it back, so that the caller can box this
    /// future together with the response.
    async fn update_tablets_from_response(
        &self,
        table: &Arc<TableSpec<'static>>,
        response: QueryResponse,
    ) -> QueryResponse {
        if let (Some(sender), Some(tablet_data)) = (
            self.config.tablet_sender.as_ref(),
            response.custom_payload.as_deref(),
        ) {
            match RawTablet::from_custom_payload(tablet_data) {
                Some(Ok(tablet)) => {
                    tracing::trace!(
                        "Received tablet info for table {}.{} in custom payload: {:?}",
                        table.ks_name(),
                        table.table_name(),
                        tablet
                    );
                    let _ = sender.send((Arc::clone(table), tablet)).await;
                }
                Some(Err(e)) => {
                    tracing::warn!("Error while parsing tablet info from custom payload: {}", e);
                }
                None => {}
            }
        }
        response
    }

    #[cfg(test)]
    pub(crate) fn get_sock_ref(&self) -> Option<socket2::SockRef<'_>> {
        self.socket.as_ref().map(socket2::SockRef::from)
    }
}

async fn maybe_translated_addr(
    endpoint: &UntranslatedEndpoint,
    address_translator: Option<&dyn AddressTranslator>,
) -> Result<SocketAddr, TranslationError> {
    match (endpoint, address_translator) {
        (UntranslatedEndpoint::ContactPoint(addr), _) => {
            // Contact points' addresses are not intended to be translated.
            Ok(addr.address)
        }

        (
            UntranslatedEndpoint::Peer(PeerEndpoint { address, .. }),
            None, // no translator
        ) => {
            // No translator -> no translation.
            Ok(address.into_inner())
        }

        (
            UntranslatedEndpoint::Peer(PeerEndpoint {
                address: NodeAddr::Untranslatable(addr),
                ..
            }),
            _,
        ) => {
            // Untranslatable address -> no translation.
            Ok(*addr)
        }

        (
            UntranslatedEndpoint::Peer(PeerEndpoint {
                host_id,
                address: NodeAddr::Translatable(addr),
                datacenter,
                rack,
            }),
            Some(translator),
        ) => {
            // In this case, addr is subject to AddressTranslator.
            translator
                .translate_address(&UntranslatedPeer {
                    host_id: *host_id,
                    untranslated_address: *addr,
                    datacenter: datacenter.as_deref(),
                    rack: rack.as_deref(),
                })
                .await
                .inspect_err(|err| {
                    error!("Address translation failed for addr {}: {}", addr, err);
                })
        }
    }
}

/// Opens a connection and performs its setup on CQL level:
/// - performs OPTIONS/STARTUP handshake (chooses desired connections options);
/// - registers for all event types using REGISTER request (if this is control connection).
///
/// At the beginning, translates node's address, if it is subject to address translation.
pub(crate) async fn open_connection(
    endpoint: &UntranslatedEndpoint,
    source_port: Option<u16>,
    config: &HostConnectionConfig,
) -> Result<(Connection, ErrorReceiver), ConnectionError> {
    let snappy = config.compression == Some(Compression::Snappy);
    match config.protocol_version {
        ProtocolVersionPolicy::V4 => {
            open_connection_with_version(endpoint, source_port, config, ProtocolVersion::V4).await
        }
        ProtocolVersionPolicy::V5 => {
            open_connection_with_version(endpoint, source_port, config, ProtocolVersion::V5).await
        }
        // v5 has no Snappy compression.
        ProtocolVersionPolicy::Highest if snappy => {
            open_connection_with_version(endpoint, source_port, config, ProtocolVersion::V4).await
        }
        ProtocolVersionPolicy::Highest => {
            let negotiated = &config.negotiated_version;
            // A node that refused v5 keeps v4 until the session is restarted.
            if ProtocolVersion::from_u8(negotiated.load(AtomicOrdering::Relaxed))
                == Some(ProtocolVersion::V4)
            {
                return open_connection_with_version(
                    endpoint,
                    source_port,
                    config,
                    ProtocolVersion::V4,
                )
                .await;
            }
            match open_connection_with_version(endpoint, source_port, config, ProtocolVersion::V5)
                .await
            {
                Err(err) if err.is_protocol_version_refused() => {
                    debug!(
                        "[{}] Node refused protocol v5 ({}), using v4",
                        endpoint.address(),
                        err
                    );
                    negotiated.store(ProtocolVersion::V4.as_u8(), AtomicOrdering::Relaxed);
                    open_connection_with_version(endpoint, source_port, config, ProtocolVersion::V4)
                        .await
                }
                result => result,
            }
        }
    }
}

async fn open_connection_with_version(
    endpoint: &UntranslatedEndpoint,
    source_port: Option<u16>,
    config: &HostConnectionConfig,
    protocol_version: ProtocolVersion,
) -> Result<(Connection, ErrorReceiver), ConnectionError> {
    /* Translate the address, if applicable. */
    let addr = maybe_translated_addr(endpoint, config.address_translator.as_deref()).await?;

    /* Setup connection on TCP level and prepare for sending/receiving CQL frames. */
    let (mut connection, error_receiver) =
        Connection::new(addr, source_port, config.clone(), protocol_version).await?;

    /* Perform OPTIONS/SUPPORTED/STARTUP handshake. */

    // Get OPTIONS SUPPORTED by the cluster.
    let mut supported = connection.get_options().await?;

    let shard_aware_port_key = match config.is_tls() {
        true => options::SCYLLA_SHARD_AWARE_PORT_SSL,
        false => options::SCYLLA_SHARD_AWARE_PORT,
    };

    // If this is ScyllaDB that we connected to, we received sharding information.
    let shard_info = match ShardInfo::try_from(&supported.options) {
        Ok(info) => Some(info),
        Err(ShardingError::NoShardInfo) => {
            tracing::info!(
                "[{}] No sharding information received. Proceeding with no sharding info.",
                addr
            );
            None
        }
        Err(e) => {
            tracing::error!(
                "[{}] Error while parsing sharding information: {}. Proceeding with no sharding info.",
                addr,
                e
            );
            None
        }
    };
    let supported_compression = supported
        .options
        .remove(options::COMPRESSION)
        .unwrap_or_default();
    let shard_aware_port = supported
        .options
        .remove(shard_aware_port_key)
        .unwrap_or_default()
        .first()
        .and_then(|p| p.parse::<u16>().ok());

    // ScyllaDB reports the host ID of the node that accepted the connection, which lets the
    // driver verify it reached the node it intended to. Cassandra and older ScyllaDB do not
    // report it, hence the `Option`.
    let host_id = supported
        .options
        .remove(options::SCYLLA_HOST_ID)
        .unwrap_or_default()
        .first()
        .and_then(|id| match Uuid::parse_str(id) {
            Ok(uuid) => Some(uuid),
            Err(err) => {
                tracing::warn!(
                    "[{}] Node reported a malformed host ID {:?}: {}. Proceeding with no host ID.",
                    addr,
                    id,
                    err
                );
                None
            }
        });

    // Parse nonstandard protocol extensions.
    let mut protocol_features = ProtocolFeatures::parse_from_supported(&supported.options);
    protocol_features.protocol_version = protocol_version;
    if !config.trie_format_enabled || protocol_version < ProtocolVersion::V5 {
        protocol_features.trie_format_version = 0;
    }

    // At the beginning, Connection assumes no sharding and no protocol extensions;
    // now that we know them, let's turn them on in the driver.
    let features = ConnectionFeatures {
        shard_info,
        shard_aware_port,
        protocol_features,
        host_id,
    };
    connection.set_features(features);

    /* Prepare options that the driver opts-in in STARTUP frame. */
    // Formatted into a stack buffer: this runs for every connection, and a
    // heap allocation per connection is avoidable here.
    let mut session_id_buf = Uuid::encode_buffer();
    let session_id = config
        .session_id
        .hyphenated()
        .encode_lower(&mut session_id_buf);

    let mut options = HashMap::new();
    protocol_features.add_startup_options(&mut options);

    // The only CQL protocol version supported by the driver.
    options.insert(
        Cow::Borrowed(options::CQL_VERSION),
        Cow::Borrowed(options::DEFAULT_CQL_PROTOCOL_VERSION),
    );

    // Application & driver's identity.
    config.identity.add_startup_options(&mut options);

    // Session identity, reported on every connection so that `system.clients`
    // rows of one session can be correlated.
    options.insert(
        Cow::Borrowed(options::SESSION_ID),
        Cow::Borrowed(&*session_id),
    );

    // The configuration report, sent only by the control connection: its value is
    // the same for every connection of a session, so sending it on all of them
    // would only bloat their STARTUP frames. Only the control connection's config
    // carries a reporter - see `ConnectionConfig::for_control_connection_host`.
    if let Some(reporter) = config.driver_config_reporter.as_deref()
        && let Some(report) = reporter.report(connection.is_to_scylladb())
    {
        options.insert(Cow::Borrowed(options::DRIVER_CONFIG), Cow::Owned(report));
    }

    // Optional compression.
    if let Some(compression) = &config.compression {
        let compression_str = compression.as_str();
        if protocol_version >= ProtocolVersion::V5 && *compression != Compression::Lz4 {
            tracing::warn!(
                "Compression <{}> is not available in protocol {}. Falling back to no compression",
                compression_str,
                protocol_version
            );
            connection.config.compression = None;
        } else if supported_compression.iter().any(|c| c == compression_str) {
            // Compression is reported to be supported by the server,
            // request it from the server
            options.insert(
                Cow::Borrowed(options::COMPRESSION),
                Cow::Borrowed(compression_str),
            );
        } else {
            // Fall back to no compression
            tracing::warn!(
                "Requested compression <{}> is not supported by the cluster. Falling back to no compression",
                compression_str
            );
            connection.config.compression = None;
        }
    }

    // v5 compresses segments instead of messages; the reader and writer switch
    // to segments after the response to STARTUP.
    if protocol_version >= ProtocolVersion::V5 {
        connection.router_handle.segments_lz4.store(
            connection.config.compression == Some(Compression::Lz4),
            AtomicOrdering::Release,
        );
    }

    /* Send the STARTUP frame with all the requested options. */
    let startup_result = connection.startup(options).await?;
    match startup_result {
        NonErrorStartupResponse::Ready => {}
        NonErrorStartupResponse::Authenticate(authenticate) => {
            connection.perform_authenticate(&authenticate).await?;
        }
    }

    /* If this is a control connection, REGISTER to receive all event types. */
    if let Some((_, ref event_types)) = connection.config.event_sender {
        connection.register(event_types.clone()).await?;
    }

    connection
        .router_handle
        .setup_done
        .store(true, AtomicOrdering::Release);
    connection.router_handle.setup_finished.notify_waiters();
    Ok((connection, error_receiver))
}

pub(super) async fn open_connection_to_shard_aware_port(
    endpoint: &UntranslatedEndpoint,
    shard: Shard,
    sharder: Sharder,
    config: &HostConnectionConfig,
) -> Result<(Connection, ErrorReceiver), ConnectionError> {
    // Create iterator over all possible source ports for this shard
    let source_port_iter =
        sharder.iter_source_ports_for_shard_from_range(shard, &config.shard_aware_local_port_range);

    for port in source_port_iter {
        let connect_result = open_connection(endpoint, Some(port), config).await;

        match connect_result {
            Err(err) if err.is_address_unavailable_for_use() => continue, // If we can't use this port, try the next one
            result => return result,
        }
    }

    // Tried all source ports for that shard, give up
    Err(ConnectionError::NoSourcePortForShard(shard))
}

async fn connect_with_source_ip_and_port(
    connect_address: SocketAddr,
    source_ip: Option<IpAddr>,
    source_port: Option<u16>,
    socket_options: &TcpSocketOptions,
) -> Result<TcpStream, std::io::Error> {
    // Binding to port 0 is equivalent to choosing random ephemeral port.
    let source_port = source_port.unwrap_or(0);

    match connect_address {
        SocketAddr::V4(_) => {
            // If source_ip not provided, bind to INADDR_ANY.
            let source_ipv4 = source_ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into());
            let socket = TcpSocket::new_v4()?;
            apply_socket_options(&socket, socket_options)?;
            socket.bind(SocketAddr::new(source_ipv4, source_port))?;
            Ok(socket.connect(connect_address).await?)
        }
        SocketAddr::V6(_) => {
            // If source_ip not provided, bind to in6addr_any.
            let source_ipv6 = source_ip.unwrap_or(Ipv6Addr::UNSPECIFIED.into());
            let socket = TcpSocket::new_v6()?;
            apply_socket_options(&socket, socket_options)?;
            socket.bind(SocketAddr::new(source_ipv6, source_port))?;
            Ok(socket.connect(connect_address).await?)
        }
    }
}

/// Applies all TCP socket options to the socket before bind/connect.
///
/// Uses Tokio's built-in `TcpSocket` methods where possible. TCP keepalive
/// and `SO_LINGER` are configured via `socket2` since Tokio does not expose a
/// keepalive API on `TcpSocket`, and `TcpSocket::set_linger` is deprecated.
fn apply_socket_options(
    socket: &TcpSocket,
    options: &TcpSocketOptions,
) -> Result<(), std::io::Error> {
    if let Some(reuse) = options.reuse_address {
        socket.set_reuseaddr(reuse)?;
    }
    socket.set_nodelay(options.nodelay)?;
    if let Some(recv_buf) = options.recv_buffer_size {
        socket.set_recv_buffer_size(recv_buf as u32)?;
    }
    if let Some(send_buf) = options.send_buffer_size {
        socket.set_send_buffer_size(send_buf as u32)?;
    }

    let sf = SockRef::from(&socket);
    if let Some(linger) = options.linger {
        // Not an `expect`, because Tokio deprecated `set_linger` in 1.49, and
        // we support older versions.
        #[expect(clippy::allow_attributes)]
        #[allow(deprecated)]
        socket.set_linger(Some(linger))?;
    }
    if let Some(keepalive_interval) = options.keepalive_interval {
        setup_tcp_keepalive(&sf, keepalive_interval)?;
    }
    Ok(())
}

fn setup_tcp_keepalive(sf: &SockRef<'_>, tcp_keepalive_interval: Duration) -> std::io::Result<()> {
    // It may be surprising why we call `with_time()` with `tcp_keepalive_interval`
    // and `with_interval() with some other value. This is due to inconsistent naming:
    // our interval means time after connection becomes idle until keepalives
    // begin to be sent (they call it "time"), and their interval is time between
    // sending keepalives.
    // We insist on our naming due to other drivers following the same convention.
    let mut tcp_keepalive = TcpKeepalive::new().with_time(tcp_keepalive_interval);

    // These cfg values are taken from socket2 library, which uses the same constraints.
    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
    ))]
    {
        tcp_keepalive = tcp_keepalive.with_interval(Duration::from_secs(1));
    }

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
    ))]
    {
        tcp_keepalive = tcp_keepalive.with_retries(10);
    }

    sf.set_tcp_keepalive(&tcp_keepalive)
}

/// This type can only hold a valid keyspace name
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct VerifiedKeyspaceName {
    name: Arc<String>,
    pub(crate) is_case_sensitive: bool,
}

impl VerifiedKeyspaceName {
    pub(crate) fn new(
        keyspace_name: String,
        case_sensitive: bool,
    ) -> Result<Self, BadKeyspaceName> {
        Self::verify_keyspace_name_is_valid(&keyspace_name)?;

        Ok(VerifiedKeyspaceName {
            name: Arc::new(keyspace_name),
            is_case_sensitive: case_sensitive,
        })
    }

    pub(crate) fn as_str(&self) -> &str {
        self.name.as_str()
    }

    // "Keyspace names can have up to 48 alphanumeric characters and contain underscores;
    // only letters and numbers are supported as the first character."
    // https://docs.datastax.com/en/cql-oss/3.3/cql/cql_reference/cqlCreateKeyspace.html
    // Despite that cassandra accepts underscore as first character so we do too
    // https://github.com/scylladb/scylla/blob/62551b3bd382c7c47371eb3fc38173bd0cfed44d/test/cql-pytest/test_keyspace.py#L58
    // https://github.com/scylladb/scylla/blob/718976e794790253c4b24e2c78208e11f24e7502/cql3/statements/create_keyspace_statement.cc#L75
    fn verify_keyspace_name_is_valid(keyspace_name: &str) -> Result<(), BadKeyspaceName> {
        if keyspace_name.is_empty() {
            return Err(BadKeyspaceName::Empty);
        }

        // Verify that length <= 48
        let keyspace_name_len: usize = keyspace_name.chars().count(); // Only ascii allowed so it's equal to .len()
        if keyspace_name_len > 48 {
            return Err(BadKeyspaceName::TooLong(
                keyspace_name.to_string(),
                keyspace_name_len,
            ));
        }

        // Verify all chars are alphanumeric or underscore
        for character in keyspace_name.chars() {
            match character {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '_' => {}
                _ => {
                    return Err(BadKeyspaceName::IllegalCharacter(
                        keyspace_name.to_string(),
                        character,
                    ));
                }
            };
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::frame::protocol_features::{
        LWT_OPTIMIZATION_META_BIT_MASK_KEY, SCYLLA_LWT_ADD_METADATA_MARK_EXTENSION,
    };
    use crate::frame::types;
    use crate::serialize::row::SerializedValues;
    use scylla_proxy::{
        Condition, Node, Proxy, ProxyError, Reaction, RequestFrame, RequestOpcode, RequestReaction,
        RequestRule, ResponseFrame, ResponseOpcode, RunningProxy, WorkerError,
    };
    use std::assert_matches;

    use bytes::Bytes;
    use tokio::select;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use tokio::time::Instant;

    use super::{
        Connection, Framing, HostConnectionConfig, WRITE_BATCH_SIZE, WriteCoalescingDelay,
        open_connection, options,
    };
    use crate::cluster::metadata::UntranslatedEndpoint;
    use crate::cluster::node::ResolvedContactPoint;
    use crate::errors::{
        ConnectionError, CqlResponseKind, DbError, NextPageError, NextRowError,
        RequestAttemptError, RequestError,
    };
    use crate::frame::SerializedRequest;
    use crate::frame::frame_errors::CqlRequestSerializationError;
    use crate::frame::request::{self, SerializableRequest};
    use crate::frame::response::result::{ColumnSpec, ColumnType, NativeType, TableSpec};
    use crate::statement::prepared::PreparedStatement;
    use crate::statement::unprepared::Statement;
    use crate::test_utils::{dry_mode_handshake_rules, setup_tracing};
    use futures::{StreamExt, TryStreamExt};
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::num::NonZeroU64;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};
    use std::time::Duration;
    use tokio::io::AsyncWrite;
    use uuid::Uuid;

    /// A fixture for tests of the fixed-connection paging path, i.e.
    /// [`Connection::execute_iter`] -> `SingleConnectionPagingExecutor`.
    ///
    /// The connection under test goes to a dry-mode proxy, so every page is
    /// forged (or spoiled) by request rules.
    struct FixedConnectionPagingFixture {
        proxy: scylla_proxy::RunningProxy,
        connection: Arc<super::Connection>,
    }

    impl FixedConnectionPagingFixture {
        async fn setup(execute_rules: Vec<RequestRule>) -> Self {
            let proxy_addr = SocketAddr::new(scylla_proxy::get_exclusive_local_address(), 9042);

            let proxy = Proxy::builder()
                .with_node(
                    Node::builder()
                        .proxy_address(proxy_addr)
                        .request_rules(Self::rules(execute_rules))
                        .build_dry_mode(),
                )
                .build()
                .run()
                .await
                .unwrap();

            let (connection, _) = open_connection(
                &UntranslatedEndpoint::ContactPoint(ResolvedContactPoint {
                    address: proxy_addr,
                }),
                None,
                &HostConnectionConfig::default(),
            )
            .await
            .unwrap();

            Self {
                proxy,
                connection: Arc::new(connection),
            }
        }

        /// Completes `execute_rules` with the rules that let the connection
        /// be opened and the paged SELECT be prepared.
        fn rules(execute_rules: Vec<RequestRule>) -> Vec<RequestRule> {
            let mut rules = dry_mode_handshake_rules();
            rules.push(RequestRule(
                Condition::RequestOpcode(RequestOpcode::Prepare),
                RequestReaction::forge_response(Arc::new(|frame: RequestFrame| {
                    ResponseFrame::forged_prepared(
                        frame.params,
                        b"paged_select",
                        &[],
                        &paged_select_col_specs(),
                    )
                    .unwrap()
                })),
            ));
            rules.extend(execute_rules);
            rules
        }

        async fn prepare_paged_select(&self) -> PreparedStatement {
            let select = Statement::new("SELECT v FROM ks.t");
            self.connection.prepare(&select).await.unwrap()
        }

        fn change_execute_rules(&mut self, rules: Vec<RequestRule>) {
            self.proxy.running_nodes[0].change_request_rules(Some(Self::rules(rules)));
        }

        async fn finish(self) {
            let _ = self.proxy.finish().await;
        }
    }

    fn paged_select_col_specs() -> [ColumnSpec<'static>; 1] {
        [ColumnSpec::borrowed(
            "v",
            ColumnType::Native(NativeType::Int),
            TableSpec::borrowed("ks", "t"),
        )]
    }

    /// Forges a page of the paged SELECT that consists of the given rows.
    /// If `paging_state` is `Some`, the page announces that more pages follow.
    fn forge_page(rows: &'static [i32], paging_state: Option<&'static [u8]>) -> RequestReaction {
        RequestReaction::forge_response(Arc::new(move |frame: RequestFrame| {
            ResponseFrame::forged_rows(
                frame.params,
                &paged_select_col_specs(),
                rows.iter().map(|v| (*v,)),
                paging_state,
            )
            .unwrap()
        }))
    }

    /// A rule matching EXECUTE frames only. PREPARE requests must not be
    /// affected, or the statement under test could not even be prepared.
    fn execute_opcode_condition() -> Condition {
        Condition::RequestOpcode(RequestOpcode::Execute)
    }

    /// Matches requests for the page that follows the one which returned `paging_state`.
    fn page_after(paging_state: &[u8]) -> Condition {
        execute_opcode_condition().and(Condition::BodyContainsCaseSensitive(
            paging_state.to_vec().into_boxed_slice(),
        ))
    }

    /// Tests that [`Connection::execute_iter`] fetches all pages, each with
    /// the paging state returned along with the previous one.
    ///
    /// For the failure modes of this path (timeouts, server errors, non-Rows
    /// responses), see the `connection_execute_iter_*` tests below.
    #[tokio::test]
    async fn connection_execute_iter_test() {
        setup_tracing();

        // Case 1: the result is a single empty page.
        let mut fixture = FixedConnectionPagingFixture::setup(vec![RequestRule(
            execute_opcode_condition(),
            forge_page(&[], None),
        )])
        .await;

        let prepared = fixture.prepare_paged_select().await;
        let connection = Arc::clone(&fixture.connection);
        let fetch_all = async |prepared: PreparedStatement| {
            Arc::clone(&connection)
                .execute_iter(prepared, SerializedValues::new())
                .await
                .unwrap()
                .rows_stream::<(i32,)>()
                .unwrap()
                .map_ok(|(v,)| v)
                .try_collect::<Vec<_>>()
                .await
                .unwrap()
        };

        assert!(fetch_all(prepared.clone()).await.is_empty());

        // Case 2: the result spans multiple pages.
        fixture.change_execute_rules(vec![
            RequestRule(
                page_after(b"after_page_1"),
                forge_page(&[2, 3], Some(b"after_page_2")),
            ),
            RequestRule(page_after(b"after_page_2"), forge_page(&[4], None)),
            RequestRule(
                execute_opcode_condition(),
                forge_page(&[0, 1], Some(b"after_page_1")),
            ),
        ]);

        assert_eq!(fetch_all(prepared).await, [0, 1, 2, 3, 4]);

        fixture.finish().await;
    }

    /// The timeout configured by the tests below. Its value is arbitrary: those
    /// tests never wait for it to elapse in real time. It is only chosen far
    /// longer than any realistic round trip, so that a timeout firing in the test
    /// can only be the result of the clock being advanced deliberately.
    const PAGING_TEST_TIMEOUT: Duration = Duration::from_secs(60);

    /// Stops the clock, so that the request timeout no longer elapses on its own.
    ///
    /// From this point on, time only moves when the runtime runs out of work to
    /// do, in which case tokio advances it to the nearest deadline - here, the
    /// request timeout. Since the request under test is never answered by the
    /// proxy, this makes the timeout fire deterministically and at no cost in
    /// wall-clock time. This is why the tests need no timing margins whatsoever.
    ///
    /// Must only be called once all the setup that involves real I/O is done,
    /// as a paused clock would make such I/O race against the advancing time.
    fn stop_the_clock() {
        tokio::time::pause();
    }

    /// Regression test: the client-side request timeout must be applied to the
    /// fetch of the *first* page, which `QueryPager::new_for_connection_execute_iter`
    /// performs eagerly, on the caller's task. Hence the error must be returned
    /// from `execute_iter()` itself.
    #[tokio::test]
    async fn connection_execute_iter_first_page_timeout() {
        setup_tracing();

        let fixture = FixedConnectionPagingFixture::setup(vec![RequestRule(
            execute_opcode_condition(),
            RequestReaction::drop_frame(),
        )])
        .await;

        let mut prepared = fixture.prepare_paged_select().await;
        prepared.set_request_timeout(Some(PAGING_TEST_TIMEOUT));

        stop_the_clock();

        let err = Arc::clone(&fixture.connection)
            .execute_iter(prepared, SerializedValues::new())
            .await
            .unwrap_err();

        assert_matches!(
            &err,
            NextRowError::NextPageError(NextPageError::RequestFailure(
                RequestError::RequestTimeout(got_timeout),
            )) if *got_timeout == PAGING_TEST_TIMEOUT,
            "Expected RequestTimeout({PAGING_TEST_TIMEOUT:?}), got: {err:?}"
        );

        fixture.finish().await;
    }

    /// Regression test: the client-side request timeout must be applied to each
    /// page separately, including pages fetched by the worker task spawned by
    /// `QueryPager::new_for_connection_execute_iter`. Such an error reaches the
    /// user through the page channel, i.e. from the rows stream rather than from
    /// `execute_iter()` itself.
    #[tokio::test]
    async fn connection_execute_iter_later_page_timeout() {
        setup_tracing();

        let fixture = FixedConnectionPagingFixture::setup(vec![
            // Serve the first page, then leave all subsequent requests unanswered.
            RequestRule(
                execute_opcode_condition().and(Condition::TrueForLimitedTimes(1)),
                forge_page(&[0], Some(b"after_page_1")),
            ),
            RequestRule(execute_opcode_condition(), RequestReaction::drop_frame()),
        ])
        .await;

        let mut prepared = fixture.prepare_paged_select().await;
        prepared.set_request_timeout(Some(PAGING_TEST_TIMEOUT));

        // The first page is fetched while the clock still runs. The timeout is
        // armed for it as well, but it is far too long to elapse - and, being
        // the last thing done in real time, it cannot be advanced past by
        // accident, either.
        let mut rows_stream = Arc::clone(&fixture.connection)
            .execute_iter(prepared, SerializedValues::new())
            .await
            .unwrap()
            .rows_stream::<(i32,)>()
            .unwrap();

        assert_eq!(rows_stream.next().await.unwrap().unwrap(), (0,));

        stop_the_clock();

        // The fetch of the second page, performed by the spawned worker task,
        // must time out.
        let err = rows_stream.next().await.unwrap().unwrap_err();
        assert_matches!(
            &err,
            NextRowError::NextPageError(NextPageError::RequestFailure(
                RequestError::RequestTimeout(got_timeout),
            )) if *got_timeout == PAGING_TEST_TIMEOUT,
            "Expected RequestTimeout({PAGING_TEST_TIMEOUT:?}), got: {err:?}"
        );

        fixture.finish().await;
    }

    /// Regression test for mapping of server errors on this path. As it employs
    /// `FallthroughRetryPolicy`, the very first attempt is terminal - both for the
    /// first page and for subsequent ones - and the DB error is surfaced verbatim.
    #[tokio::test]
    async fn connection_execute_iter_server_error() {
        setup_tracing();

        let (feedback_tx, mut feedback_rx) = mpsc::unbounded_channel();

        let count_executes = |rx: &mut mpsc::UnboundedReceiver<(RequestFrame, Option<u16>)>| {
            let mut count = 0;
            while rx.try_recv().is_ok() {
                count += 1;
            }
            count
        };

        // Case 1: the first page fetch fails with a server error.
        let mut fixture = FixedConnectionPagingFixture::setup(vec![RequestRule(
            execute_opcode_condition(),
            RequestReaction::forge()
                .server_error()
                .with_feedback_when_performed(feedback_tx.clone()),
        )])
        .await;

        let prepared = fixture.prepare_paged_select().await;

        let err = Arc::clone(&fixture.connection)
            .execute_iter(prepared.clone(), SerializedValues::new())
            .await
            .unwrap_err();
        assert_matches!(
            &err,
            NextRowError::NextPageError(NextPageError::RequestFailure(
                RequestError::LastAttemptError(RequestAttemptError::DbError(
                    DbError::ServerError,
                    _
                )),
            )),
            "Expected a terminal ServerError, got: {err:?}"
        );
        assert_eq!(
            count_executes(&mut feedback_rx),
            1,
            "FallthroughRetryPolicy must make the first attempt terminal - no retries expected"
        );

        // Case 2: a subsequent page fetch fails with a server error. The error
        // must reach the user through the page channel, with the same mapping.
        fixture.change_execute_rules(vec![
            // Serve the first page, then fail all subsequent ones.
            RequestRule(
                execute_opcode_condition().and(Condition::TrueForLimitedTimes(1)),
                forge_page(&[0], Some(b"after_page_1")),
            ),
            RequestRule(
                execute_opcode_condition(),
                RequestReaction::forge()
                    .server_error()
                    .with_feedback_when_performed(feedback_tx.clone()),
            ),
        ]);

        let mut rows_stream = Arc::clone(&fixture.connection)
            .execute_iter(prepared, SerializedValues::new())
            .await
            .unwrap()
            .rows_stream::<(i32,)>()
            .unwrap();

        assert_eq!(rows_stream.next().await.unwrap().unwrap(), (0,));

        let err = rows_stream.next().await.unwrap().unwrap_err();
        assert_matches!(
            &err,
            NextRowError::NextPageError(NextPageError::RequestFailure(
                RequestError::LastAttemptError(RequestAttemptError::DbError(
                    DbError::ServerError,
                    _
                )),
            )),
            "Expected a terminal ServerError, got: {err:?}"
        );
        assert_eq!(
            count_executes(&mut feedback_rx),
            1,
            "FallthroughRetryPolicy must make the attempt terminal on later pages, too"
        );

        fixture.finish().await;
    }

    /// Forges a RESULT response of Void kind, i.e. the kind of response that a
    /// non-SELECT statement would yield.
    fn forge_void_result() -> RequestReaction {
        RequestReaction::forge_response(Arc::new(|frame: RequestFrame| {
            ResponseFrame::new(
                frame.params.for_response(),
                scylla_proxy::ResponseOpcode::Result,
                // The body of a RESULT response begins with its kind; 0x0001 is Void.
                Bytes::from_static(&[0, 0, 0, 1]),
            )
        }))
    }

    /// Regression test: this path only supports responses of Rows kind. Any other
    /// kind - here a Void result, as returned by non-SELECT statements - must be
    /// rejected as an unexpected response instead of being silently accepted.
    /// This holds both for the first page and for subsequent ones.
    #[tokio::test]
    async fn connection_execute_iter_unexpected_response() {
        setup_tracing();

        let assert_unexpected_response = |err: NextRowError| {
            assert_matches!(
                &err,
                NextRowError::NextPageError(NextPageError::RequestFailure(
                    RequestError::LastAttemptError(RequestAttemptError::UnexpectedResponse(
                        CqlResponseKind::Result
                    )),
                )),
                "Expected UnexpectedResponse(Result), got: {err:?}"
            );
        };

        // Case 1: the first page is not of Rows kind.
        let mut fixture = FixedConnectionPagingFixture::setup(vec![RequestRule(
            execute_opcode_condition(),
            forge_void_result(),
        )])
        .await;

        let prepared = fixture.prepare_paged_select().await;

        let err = Arc::clone(&fixture.connection)
            .execute_iter(prepared.clone(), SerializedValues::new())
            .await
            .unwrap_err();
        assert_unexpected_response(err);

        // Case 2: a subsequent page is not of Rows kind. The error must reach the
        // user through the page channel, with the same mapping.
        fixture.change_execute_rules(vec![
            // Serve the first page, then spoil all subsequent ones.
            RequestRule(
                execute_opcode_condition().and(Condition::TrueForLimitedTimes(1)),
                forge_page(&[0], Some(b"after_page_1")),
            ),
            RequestRule(execute_opcode_condition(), forge_void_result()),
        ]);

        let mut rows_stream = Arc::clone(&fixture.connection)
            .execute_iter(prepared, SerializedValues::new())
            .await
            .unwrap()
            .rows_stream::<(i32,)>()
            .unwrap();

        assert_eq!(rows_stream.next().await.unwrap().unwrap(), (0,));

        let err = rows_stream.next().await.unwrap().unwrap_err();
        assert_unexpected_response(err);

        fixture.finish().await;
    }

    /// With `ProtocolVersionPolicy::Highest`, a node that refuses the v5 OPTIONS
    /// with a protocol error is connected to again, on v4.
    #[tokio::test]
    async fn highest_protocol_version_falls_back_to_v4() {
        use crate::client::ProtocolVersionPolicy;
        use crate::frame::ProtocolVersion;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        setup_tracing();

        async fn read_frame(socket: &mut TcpStream) -> [u8; 9] {
            let mut header = [0u8; 9];
            socket.read_exact(&mut header).await.unwrap();
            let len = u32::from_be_bytes(header[5..9].try_into().unwrap()) as usize;
            socket.read_exact(&mut vec![0u8; len]).await.unwrap();
            header
        }
        async fn respond(socket: &mut TcpStream, request: [u8; 9], opcode: u8, body: &[u8]) {
            let mut frame = vec![0x84, 0, request[2], request[3], opcode];
            frame.extend((body.len() as u32).to_be_bytes());
            frame.extend(body);
            socket.write_all(&frame).await.unwrap();
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut versions = Vec::new();
            let (mut socket, _) = listener.accept().await.unwrap();
            let options = read_frame(&mut socket).await;
            versions.push(options[0]);
            let mut error = 0x000A_i32.to_be_bytes().to_vec();
            let message = b"Invalid or unsupported protocol version (5)";
            error.extend((message.len() as u16).to_be_bytes());
            error.extend(message);
            respond(&mut socket, options, 0x00, &error).await;
            drop(socket);

            let mut sockets = Vec::new();
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let options = read_frame(&mut socket).await;
                versions.push(options[0]);
                // SUPPORTED with an empty multimap.
                respond(&mut socket, options, 0x06, &[0, 0]).await;
                let startup = read_frame(&mut socket).await;
                versions.push(startup[0]);
                respond(&mut socket, startup, 0x02, &[]).await;
                sockets.push(socket);
            }
            (versions, sockets)
        });

        // The host negotiated v5 before, and now refuses it.
        let config = HostConnectionConfig {
            protocol_version: ProtocolVersionPolicy::Highest,
            negotiated_version: Arc::new(AtomicU8::new(5)),
            ..Default::default()
        };
        let endpoint = UntranslatedEndpoint::ContactPoint(ResolvedContactPoint { address });
        let (connection, _) = open_connection(&endpoint, None, &config).await.unwrap();
        assert_eq!(
            connection.features.protocol_features.protocol_version,
            ProtocolVersion::V4
        );
        // The next connection to the host doesn't try v5 again.
        open_connection(&endpoint, None, &config).await.unwrap();
        let (versions, _sockets) = server.await.unwrap();
        assert_eq!(versions, [5, 4, 4, 4, 4]);
    }

    /// A handshake the server stops answering fails after the keepalive timeout.
    #[tokio::test]
    async fn stalled_handshake_fails() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        setup_tracing();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 9];
            socket.read_exact(&mut header).await.unwrap();
            // SUPPORTED with an empty multimap, then silence after STARTUP.
            let supported = [0x84, 0, header[2], header[3], 0x06, 0, 0, 0, 2, 0, 0];
            socket.write_all(&supported).await.unwrap();
            let mut rest = vec![0u8; 1024];
            let _ = socket.read(&mut rest).await;
            std::future::pending::<()>().await;
        });
        let config = HostConnectionConfig {
            keepalive_interval: Some(Duration::from_millis(20)),
            keepalive_timeout: Some(Duration::from_millis(20)),
            ..Default::default()
        };
        let endpoint = UntranslatedEndpoint::ContactPoint(ResolvedContactPoint { address });
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            open_connection(&endpoint, None, &config),
        )
        .await
        .expect("the handshake didn't fail");
        assert!(result.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn test_lwt_optimisation_mark_negotiation() {
        setup_tracing();
        const MASK: &str = "2137";

        let lwt_optimisation_entry = format!("{LWT_OPTIMIZATION_META_BIT_MASK_KEY}={MASK}");

        let proxy_addr = SocketAddr::new(scylla_proxy::get_exclusive_local_address(), 9042);

        let config = HostConnectionConfig::default();

        let (startup_tx, mut startup_rx) = mpsc::unbounded_channel();

        let options_without_lwt_optimisation_support = HashMap::<String, Vec<String>>::new();
        let options_with_lwt_optimisation_support = [(
            SCYLLA_LWT_ADD_METADATA_MARK_EXTENSION.into(),
            vec![lwt_optimisation_entry.clone()],
        )]
        .into_iter()
        .collect::<HashMap<String, Vec<String>>>();

        let make_rules = |options| {
            vec![
                RequestRule(
                    Condition::RequestOpcode(RequestOpcode::Options),
                    RequestReaction::forge_response(Arc::new(move |frame: RequestFrame| {
                        ResponseFrame::forged_supported(frame.params, &options).unwrap()
                    })),
                ),
                RequestRule(
                    Condition::RequestOpcode(RequestOpcode::Startup),
                    RequestReaction::drop_frame().with_feedback_when_performed(startup_tx.clone()),
                ),
            ]
        };

        let mut proxy = Proxy::builder()
            .with_node(
                Node::builder()
                    .proxy_address(proxy_addr)
                    .request_rules(make_rules(options_without_lwt_optimisation_support))
                    .build_dry_mode(),
            )
            .build()
            .run()
            .await
            .unwrap();

        // We must interrupt the driver's full connection opening, because our proxy does not interact further after Startup.
        let endpoint = UntranslatedEndpoint::ContactPoint(ResolvedContactPoint {
            address: proxy_addr,
        });
        let (startup_without_lwt_optimisation, _shard) = select! {
            _ = open_connection(&endpoint, None, &config) => unreachable!(),
            startup = startup_rx.recv() => startup.unwrap(),
        };

        proxy.running_nodes[0]
            .change_request_rules(Some(make_rules(options_with_lwt_optimisation_support)));

        let (startup_with_lwt_optimisation, _shard) = select! {
            _ = open_connection(&endpoint, None, &config) => unreachable!(),
            startup = startup_rx.recv() => startup.unwrap(),
        };

        let _ = proxy.finish().await;

        let chosen_options =
            types::read_string_map(&mut &*startup_without_lwt_optimisation.body).unwrap();
        assert!(!chosen_options.contains_key(SCYLLA_LWT_ADD_METADATA_MARK_EXTENSION));

        let chosen_options =
            types::read_string_map(&mut &startup_with_lwt_optimisation.body[..]).unwrap();
        assert!(chosen_options.contains_key(SCYLLA_LWT_ADD_METADATA_MARK_EXTENSION));
        assert_eq!(
            chosen_options
                .get(SCYLLA_LWT_ADD_METADATA_MARK_EXTENSION)
                .unwrap(),
            &lwt_optimisation_entry
        )
    }

    /// The driver must read the host ID that the node reports in SUPPORTED, and degrade
    /// gracefully (to `None`) when it is malformed or missing.
    #[tokio::test]
    async fn host_id_is_read_from_supported() {
        setup_tracing();

        let proxy_addr = SocketAddr::new(scylla_proxy::get_exclusive_local_address(), 9042);
        let config = HostConnectionConfig::default();
        let endpoint = UntranslatedEndpoint::ContactPoint(ResolvedContactPoint {
            address: proxy_addr,
        });

        let make_rules = |options: HashMap<String, Vec<String>>| {
            vec![
                RequestRule(
                    Condition::RequestOpcode(RequestOpcode::Options),
                    RequestReaction::forge_response(Arc::new(move |frame: RequestFrame| {
                        ResponseFrame::forged_supported(frame.params, &options).unwrap()
                    })),
                ),
                RequestRule(
                    Condition::RequestOpcode(RequestOpcode::Startup),
                    RequestReaction::forge_response(Arc::new(|frame: RequestFrame| {
                        ResponseFrame::forged_ready(frame.params)
                    })),
                ),
            ]
        };

        let host_id = Uuid::parse_str("6bd8b1b6-5b0d-4b0e-8f45-1f3d1a9e0b12").unwrap();
        let options_with_host_id = HashMap::from([(
            options::SCYLLA_HOST_ID.to_owned(),
            vec![host_id.to_string()],
        )]);

        let mut proxy = Proxy::builder()
            .with_node(
                Node::builder()
                    .proxy_address(proxy_addr)
                    .request_rules(make_rules(options_with_host_id))
                    .build_dry_mode(),
            )
            .build()
            .run()
            .await
            .unwrap();

        // A valid UUID is picked up.
        let (connection, _error_receiver) =
            open_connection(&endpoint, None, &config).await.unwrap();
        assert_eq!(connection.get_host_id(), Some(host_id));

        // A malformed value must not fail the connection - it just yields no host ID.
        proxy.running_nodes[0].change_request_rules(Some(make_rules(HashMap::from([(
            options::SCYLLA_HOST_ID.to_owned(),
            vec!["not-a-uuid".to_owned()],
        )]))));
        let (connection, _error_receiver) =
            open_connection(&endpoint, None, &config).await.unwrap();
        assert_eq!(connection.get_host_id(), None);

        // Nodes that do not report a host ID at all (Cassandra, older ScyllaDB).
        proxy.running_nodes[0].change_request_rules(Some(make_rules(HashMap::new())));
        let (connection, _error_receiver) =
            open_connection(&endpoint, None, &config).await.unwrap();
        assert_eq!(connection.get_host_id(), None);

        match proxy.finish().await {
            Ok(()) | Err(ProxyError::Worker(WorkerError::DriverDisconnected(_))) => {}
            Err(err) => panic!("{err}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn connection_is_closed_on_no_response_to_keepalives() {
        use crate::errors::BrokenConnectionErrorKind;

        setup_tracing();

        let proxy_addr = SocketAddr::new(scylla_proxy::get_exclusive_local_address(), 9042);

        let (options_tx, mut options_rx) = mpsc::unbounded_channel();
        let answer_options_rule = RequestRule(
            Condition::RequestOpcode(RequestOpcode::Options),
            RequestReaction::forge_response(Arc::new(|frame: RequestFrame| {
                ResponseFrame::forged_supported(frame.params, &HashMap::new()).unwrap()
            }))
            .with_feedback_when_performed(options_tx),
        );
        let drop_options_rule = RequestRule(
            Condition::RequestOpcode(RequestOpcode::Options),
            RequestReaction::drop_frame(),
        );
        // The first matching rule wins, so `options_rule` overrides the handshake rules.
        let rules_with = |options_rule| {
            let mut rules = vec![
                options_rule,
                RequestRule(
                    Condition::RequestOpcode(RequestOpcode::Query),
                    forge_void_result(),
                ),
            ];
            rules.extend(dry_mode_handshake_rules());
            rules
        };

        let mut proxy = Proxy::builder()
            .with_node(
                Node::builder()
                    .proxy_address(proxy_addr)
                    .request_rules(rules_with(answer_options_rule))
                    .build_dry_mode(),
            )
            .build()
            .run()
            .await
            .unwrap();

        let config = HostConnectionConfig {
            keepalive_interval: Some(Duration::from_millis(500)),
            keepalive_timeout: Some(Duration::from_secs(1)),
            // With the in-memory transport, the paused clock cannot advance
            // while a keepalive or its response is in flight.
            transport_factory: Some(proxy.transport_factory()),
            ..Default::default()
        };

        let (conn, mut error_receiver) = open_connection(
            &UntranslatedEndpoint::ContactPoint(ResolvedContactPoint {
                address: proxy_addr,
            }),
            None,
            &config,
        )
        .await
        .unwrap();

        // The first OPTIONS belongs to the handshake.
        options_rx.recv().await.unwrap();

        // As everything is normal, keepalives are answered and queries should succeed.
        for _ in 0..3 {
            options_rx.recv().await.unwrap();
            conn.query_unpaged(&"SELECT host_id FROM system.local WHERE key='local'".into())
                .await
                .unwrap();
        }
        // As everything is normal, no error should have been reported.
        assert_matches!(
            error_receiver.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        );

        proxy.running_nodes[0].change_request_rules(Some(rules_with(drop_options_rule)));

        // Wait until keepaliver gots impatient and terminates router.
        // Then, the error from keepaliver will be propagated to the error receiver.
        let err = error_receiver.await.unwrap();
        let err_inner: &BrokenConnectionErrorKind = match err {
            super::ConnectionError::BrokenConnection(ref e) => e.downcast_ref().unwrap(),
            _ => panic!("Bad error type. Expected keepalive timeout."),
        };
        assert_matches!(err_inner, BrokenConnectionErrorKind::KeepaliveTimeout(_));

        // As the router is invalidated, all further queries should immediately
        // return error.
        conn.query_unpaged(&"SELECT host_id FROM system.local WHERE key='local'".into())
            .await
            .unwrap_err();

        let _ = proxy.finish().await;
    }

    /// Verifies that setting tcp_recv_buffer_size, tcp_send_buffer_size, tcp_linger, and
    /// tcp_reuse_address on the builder are propagated correctly all the way to the
    /// underlying socket and do not prevent the driver from establishing a connection.
    #[tokio::test]
    async fn tcp_socket_options_do_not_break_connection() {
        use crate::client::session_builder::SessionBuilder;

        setup_tracing();

        const RECV_BUFFER_SIZE: usize = 131_072;
        const SEND_BUFFER_SIZE: usize = 65_536;
        const LINGER_DUR: Duration = Duration::from_secs(42);

        let proxy_addr = SocketAddr::new(scylla_proxy::get_exclusive_local_address(), 9042);

        // A dry-mode proxy that allows finishing creation of a Session.
        // It performs the whole handshake on all connections, but responds to all
        // QUERY, PREPARE and EXECUTE requests with an error.
        let proxy_rules = [
            dry_mode_handshake_rules(),
            vec![RequestRule(
                Condition::any([
                    Condition::RequestOpcode(RequestOpcode::Query),
                    Condition::RequestOpcode(RequestOpcode::Prepare),
                    Condition::RequestOpcode(RequestOpcode::Execute),
                ]),
                RequestReaction::forge().server_error(),
            )],
        ]
        .concat();

        let proxy = Proxy::builder()
            .with_node(
                Node::builder()
                    .proxy_address(proxy_addr)
                    .request_rules(proxy_rules)
                    .build_dry_mode(),
            )
            .build()
            .run()
            .await
            .unwrap();

        #[expect(deprecated)]
        let session = SessionBuilder::new()
            .known_node_addr(proxy_addr)
            .tcp_recv_buffer_size(RECV_BUFFER_SIZE)
            .tcp_send_buffer_size(SEND_BUFFER_SIZE)
            .tcp_linger(LINGER_DUR)
            .tcp_reuse_address(true)
            .build()
            .await
            .unwrap();

        let connection = session
            .get_cluster_state()
            .topology
            .all_nodes
            .first()
            .unwrap()
            .get_random_connection()
            .unwrap();

        let sock_ref = connection.get_sock_ref().unwrap();

        // Linux kernel doubles SO_RCVBUF and SO_SNDBUF values,
        // so we check that the actual buffer sizes are at least as large as the requested ones.
        assert!(
            sock_ref
                .recv_buffer_size()
                .expect("failed to read SO_RCVBUF")
                >= RECV_BUFFER_SIZE
        );
        assert!(
            sock_ref
                .send_buffer_size()
                .expect("failed to read SO_SNDBUF")
                >= SEND_BUFFER_SIZE
        );
        assert_eq!(
            sock_ref.linger().expect("failed to read SO_LINGER"),
            Some(LINGER_DUR)
        );
        assert!(
            sock_ref
                .reuse_address()
                .expect("failed to read SO_REUSEADDR")
        );

        let _ = proxy.finish().await;
    }

    const SUCCESSFUL_QUERY: &str = "SUCCESSFUL";
    const DROP_QUERY: &str = "DROP";
    const DELAY_HALF_THRESHOLD_QUERY: &str = "DELAY_HALF_THRESHOLD";
    const DELAY_DOUBLE_THRESHOLD_QUERY: &str = "DELAY_DOUBLE_THRESHOLD";

    async fn orphaning_test_setup() -> (RunningProxy, Arc<super::Connection>, super::ErrorReceiver)
    {
        let proxy_addr = SocketAddr::new(scylla_proxy::get_exclusive_local_address(), 9042);

        let mk_rule = |marker: &str, reaction: RequestReaction| {
            RequestRule(
                Condition::And(
                    Box::new(Condition::RequestOpcode(RequestOpcode::Query)),
                    Box::new(Condition::BodyContainsCaseSensitive(
                        marker.as_bytes().to_owned().into_boxed_slice(),
                    )),
                ),
                reaction,
            )
        };
        let make_delayed_response = |delay: Duration| {
            RequestReaction::forge_response_with_delay(
                delay,
                Arc::new(|RequestFrame { params, .. }| {
                    ResponseFrame::new(
                        params.for_response(),
                        ResponseOpcode::Result,
                        Bytes::from_static(&[0, 0, 0, 1]), // Void response
                    )
                }),
            )
        };

        let request_rules = [
            dry_mode_handshake_rules(),
            vec![
                mk_rule(
                    SUCCESSFUL_QUERY,
                    RequestReaction::forge_response(Arc::new(|RequestFrame { params, .. }| {
                        ResponseFrame::new(
                            params.for_response(),
                            ResponseOpcode::Result,
                            Bytes::from_static(&[0, 0, 0, 1]), // Void response
                        )
                    })),
                ),
                mk_rule(DROP_QUERY, RequestReaction::drop_frame()),
                mk_rule(
                    DELAY_HALF_THRESHOLD_QUERY,
                    make_delayed_response(super::OLD_AGE_ORPHAN_THRESHOLD / 2),
                ),
                mk_rule(
                    DELAY_DOUBLE_THRESHOLD_QUERY,
                    make_delayed_response(2 * super::OLD_AGE_ORPHAN_THRESHOLD),
                ),
            ],
        ]
        .concat();

        let proxy = Proxy::builder()
            .with_node(
                Node::builder()
                    .proxy_address(proxy_addr)
                    .request_rules(request_rules)
                    .build_dry_mode(),
            )
            .build()
            .run()
            .await
            .unwrap();

        let (conn, error_receiver) = open_connection(
            &UntranslatedEndpoint::ContactPoint(ResolvedContactPoint {
                address: proxy_addr,
            }),
            None,
            &HostConnectionConfig {
                transport_factory: Some(proxy.transport_factory()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        (proxy, Arc::new(conn), error_receiver)
    }

    fn assert_too_many_orphaned_streams_error(err: ConnectionError) {
        use crate::errors::BrokenConnectionErrorKind;

        let ConnectionError::BrokenConnection(reason) = err else {
            panic!("Expected ConnectionError::BrokenConnection, got {}", err);
        };
        let Some(err_inner) = reason.downcast_ref::<BrokenConnectionErrorKind>() else {
            panic!("Expected BrokenConnectionErrorKind inner type, got something else");
        };
        assert_matches!(
            err_inner,
            BrokenConnectionErrorKind::TooManyOrphanedStreamIds(_)
        );
    }

    /// Verifies that the orphaning mechanism detects connections with a large
    /// number of dead requests and shuts them down.
    #[tokio::test(start_paused = true)]
    async fn test_orphaning_shuts_down_stuck_connections() {
        setup_tracing();
        let (_proxy, conn, error_receiver) = orphaning_test_setup().await;
        let start_time = Instant::now();

        // Spawn enough queries to cross the orphaning threshold.
        // Because of the proxy rule, those requests will not reach the DB at all
        // and proxy will not send any response. This will simulate a case
        // when DB gets stuck and does not respond for a long time.
        // The requests time out and thus become orphaned.
        let timeout = Duration::from_millis(500);
        let mut query_tasks = Vec::new();
        for _ in 0..super::OLD_ORPHAN_COUNT_THRESHOLD + 1 {
            let conn = Arc::clone(&conn);
            query_tasks.push(tokio::spawn(async move {
                let statement = Statement::new(DROP_QUERY);
                // Timeouts are not enforced by connections, so use tokio built-ins
                tokio::time::timeout(timeout, conn.query_unpaged(&statement)).await
            }));
        }

        // All queries should fail because of a timeout
        for task in query_tasks {
            let result = task.await.unwrap();
            let _ = result.expect_err("One of the requests did not time out as expected");
        }

        // The orphaner should shut down the connection within `OLD_AGE_ORPHAN_THRESHOLD``
        let err = error_receiver.await.unwrap();
        assert_too_many_orphaned_streams_error(err);

        // Verify that at least `timeout` + `OLD_AGE_ORPHAN_THRESHOLD` has passed
        let elapsed = Instant::now() - start_time;
        println!("Time elapsed: {}s", elapsed.as_secs_f64());
        assert!(Instant::now() - start_time >= timeout + super::OLD_AGE_ORPHAN_THRESHOLD);
    }

    /// Verifies that orphaning tolerates a large number of requests getting stuck
    /// for a duration that is shorter than the orphaning threshold.
    #[tokio::test(start_paused = true)]
    async fn test_orphaning_tolerates_short_spikes_of_orphaned_requests() {
        setup_tracing();
        let (_proxy, conn, mut error_receiver) = orphaning_test_setup().await;

        // Spawn enough queries to cross the orphaning threshold.
        // Because of the proxy rule, those requests will not reach the DB at all.
        // This will simulate a case when DB gets stuck and does not respond
        // for a long time.
        let mut query_tasks = Vec::new();
        for _ in 0..super::OLD_ORPHAN_COUNT_THRESHOLD + 1 {
            let conn = Arc::clone(&conn);
            query_tasks.push(tokio::spawn(async move {
                let statement = Statement::new(DELAY_HALF_THRESHOLD_QUERY);
                // Orphan after a short timeout
                tokio::time::timeout(Duration::from_millis(10), conn.query_unpaged(&statement))
                    .await
            }));
        }

        // All queries should fail because of a timeout
        for task in query_tasks {
            let result = task.await.unwrap();
            let _ = result.expect_err("One of the requests did not time out as expected");
        }

        // Give a chance for the requests to clear their orphaned status
        // and also for the orphaner to check and see that everything's alright
        tokio::time::sleep(2 * super::OLD_AGE_ORPHAN_THRESHOLD).await;

        // The orphaner should not have been triggered and the connection
        // should still be working
        assert!(error_receiver.try_recv().is_err());

        // Send one more request to verify that it works
        let statement = Statement::new(SUCCESSFUL_QUERY);
        conn.query_unpaged(&statement)
            .await
            .expect("Request should have succeeded");

        assert!(error_receiver.try_recv().is_err());
    }

    /// Verifies that a number of persistently orphaned requests that is large
    /// but still below the threshold will not cause the connection to be closed.
    #[tokio::test(start_paused = true)]
    async fn test_orphaning_tolerates_long_running_orphaned_requests_under_count_threshold() {
        setup_tracing();
        let (_proxy, conn, mut error_receiver) = orphaning_test_setup().await;

        let mut query_tasks = Vec::new();
        for _ in 0..super::OLD_ORPHAN_COUNT_THRESHOLD {
            let conn = Arc::clone(&conn);
            query_tasks.push(tokio::spawn(async move {
                let statement = Statement::new(DROP_QUERY);
                // Orphan after a short timeout
                tokio::time::timeout(Duration::from_millis(10), conn.query_unpaged(&statement))
                    .await
            }));
        }

        // All queries should fail because of a timeout
        for task in query_tasks {
            let result = task.await.unwrap();
            let _ = result.expect_err("One of the requests did not time out as expected");
        }

        // Give a chance for the orphaner to notice that there are orphaned
        // requests and that they got stuck for a long time; however, there
        // are not enough of them to close the connection so the connection
        // should keep working afterwards.
        tokio::time::sleep(2 * super::OLD_AGE_ORPHAN_THRESHOLD).await;

        assert!(error_receiver.try_recv().is_err());

        // Send one more request to verify that it works
        let statement = Statement::new(SUCCESSFUL_QUERY);
        conn.query_unpaged(&statement)
            .await
            .expect("Request should have succeeded");

        assert!(error_receiver.try_recv().is_err());
    }

    /// Submit request in regular intervals so that, at the steady state,
    /// there will be `count_threshold_percentage` * `count threshold` orphaned
    /// requests that are also old enough to contribute to closing the connection.
    /// Below 100% the connection should not get closed, but above 100% it will be.
    async fn submit_sustained_orphaned_requests(
        conn: &Arc<super::Connection>,
        count_threshold_percentage: f64,
        submit_period_duration: Duration,
    ) -> Vec<
        JoinHandle<
            Result<Result<super::QueryResult, RequestAttemptError>, tokio::time::error::Elapsed>,
        >,
    > {
        // Delaying responses for double the threshold means that each request
        // contributes to the orphaned requests count condition for about
        // 1 * time threshold. We need to divide the age threshold by count
        // threshold multiplied by the desired percentage
        let submit_interval = super::OLD_AGE_ORPHAN_THRESHOLD
            .div_f64(super::OLD_ORPHAN_COUNT_THRESHOLD as f64 * count_threshold_percentage);
        let stop_submitting_at = Instant::now() + submit_period_duration;
        let mut next_submit_at = Instant::now();
        let mut query_tasks = Vec::new();
        while Instant::now() < stop_submitting_at {
            // Tokio's timers operate with a millisecond resolution. Considering
            // the current values of the count and time orphaning threshold,
            // this little dance with `next_submit_at` is necessary to work around
            // the precision issues and make the test useful.
            next_submit_at += submit_interval;
            tokio::time::sleep_until(next_submit_at).await;

            let conn = Arc::clone(conn);
            query_tasks.push(tokio::spawn(async move {
                let statement = Statement::new(DELAY_DOUBLE_THRESHOLD_QUERY);
                // Orphan after a short timeout
                tokio::time::timeout(Duration::from_millis(10), conn.query_unpaged(&statement))
                    .await
            }));
        }

        query_tasks
    }

    /// Simulate a situation where, constantly, we have lots of orphaned requests,
    /// but not enough of them are old enough to close the connection.
    #[tokio::test(start_paused = true)]
    async fn test_orphaning_tolerates_many_short_lived_orphaned_requests() {
        setup_tracing();
        let (_proxy, conn, mut error_receiver) = orphaning_test_setup().await;

        let query_tasks =
            submit_sustained_orphaned_requests(&conn, 0.9, 5 * super::OLD_AGE_ORPHAN_THRESHOLD)
                .await;

        // All queries should fail because of a timeout
        for task in query_tasks {
            let result = task.await.unwrap();
            let _ = result.expect_err("One of the requests did not time out as expected");
        }

        // Give a chance for the requests to clear their orphaned status
        // and also for the orphaner to check and see that everything's alright
        tokio::time::sleep(3 * super::OLD_AGE_ORPHAN_THRESHOLD).await;

        assert!(error_receiver.try_recv().is_err());

        // Send one more request to verify that it works
        let statement = Statement::new(SUCCESSFUL_QUERY);
        conn.query_unpaged(&statement)
            .await
            .expect("Request should have succeeded");

        assert!(error_receiver.try_recv().is_err());
    }

    /// Simulate a workload where the number of orphaned requests gradually
    /// increases and crosses both the age and count thresholds, which should
    /// lead to the connection becoming closed.
    #[tokio::test(start_paused = true)]
    async fn test_orphaning_closes_connection_after_gradual_increase_of_orphaned_requests() {
        setup_tracing();
        let (_proxy, conn, error_receiver) = orphaning_test_setup().await;

        let _ = submit_sustained_orphaned_requests(&conn, 1.1, 5 * super::OLD_AGE_ORPHAN_THRESHOLD)
            .await;

        // The orphaner should have had enough time to consider the connection
        // to be orphaned.
        let err = error_receiver.await.unwrap();
        assert_too_many_orphaned_streams_error(err);
    }

    /// A transport that records the size and address of each write.
    #[derive(Default)]
    struct RecordingWriter {
        writes: Vec<(usize, usize)>,
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.writes.push((data.len(), data.as_ptr() as usize));
            std::task::Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A request frame of `size` bytes (`serialize` gets the frame with its header).
    fn frame_of_size(size: usize) -> SerializedRequest {
        struct Body(usize);
        impl SerializableRequest for Body {
            const OPCODE: request::RequestOpcode = request::RequestOpcode::Query;
            fn serialize(&self, out: &mut Vec<u8>) -> Result<(), CqlRequestSerializationError> {
                out.resize(self.0, b'x');
                Ok(())
            }
        }
        SerializedRequest::make(&Body(size), None, false).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn full_write_batch_is_written_before_coalescing_delay() {
        let (tx, mut rx) = mpsc::channel(2);
        for _ in 0..2 {
            tx.try_send(frame_of_size(WRITE_BATCH_SIZE / 2)).unwrap();
        }
        let mut writer = RecordingWriter::default();
        let coalescing = Some(WriteCoalescingDelay::Milliseconds(
            NonZeroU64::new(50).unwrap(),
        ));
        let framing = AtomicU8::new(Framing::ENVELOPES);
        let writing = Connection::writer(&mut writer, &mut rx, coalescing, Some(&framing));
        assert!(
            tokio::time::timeout(Duration::from_millis(1), writing)
                .await
                .is_err()
        );
        let sizes: Vec<usize> = writer.writes.iter().map(|w| w.0).collect();
        assert_eq!(sizes, [WRITE_BATCH_SIZE]);
    }

    /// Requests written after the switch to segments are framed, also when
    /// the switch comes in the middle of a batch.
    #[tokio::test(start_paused = true)]
    async fn framing_switch_applies_within_a_batch() {
        let (tx, mut rx) = mpsc::channel(2);
        let framing = AtomicU8::new(Framing::ENVELOPES);
        let mut writer = RecordingWriter::default();
        let coalescing = Some(WriteCoalescingDelay::Milliseconds(
            NonZeroU64::new(50).unwrap(),
        ));
        tx.try_send(frame_of_size(100)).unwrap();
        let writing = Connection::writer(&mut writer, &mut rx, coalescing, Some(&framing));
        let switch = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            framing.store(Framing::SEGMENTS, AtomicOrdering::Release);
            tx.try_send(frame_of_size(200)).unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        tokio::select! {
            _ = writing => unreachable!(),
            () = switch => {}
        }
        let written: usize = writer.writes.iter().map(|w| w.0).sum();
        // The second request in a segment: 6-byte header, 4-byte trailer.
        assert_eq!(written, 100 + 6 + 200 + 4);
    }

    /// With LZ4 segments, the batch is counted in request bytes, not in the
    /// compressed bytes written so far.
    #[tokio::test(start_paused = true)]
    async fn lz4_write_batch_is_counted_in_request_bytes() {
        let (tx, mut rx) = mpsc::channel(2);
        for _ in 0..2 {
            tx.try_send(frame_of_size(WRITE_BATCH_SIZE / 2)).unwrap();
        }
        let framing = AtomicU8::new(Framing::SEGMENTS_LZ4);
        let mut writer = RecordingWriter::default();
        let coalescing = Some(WriteCoalescingDelay::Milliseconds(
            NonZeroU64::new(50).unwrap(),
        ));
        let writing = Connection::writer(&mut writer, &mut rx, coalescing, Some(&framing));
        assert!(
            tokio::time::timeout(Duration::from_millis(1), writing)
                .await
                .is_err()
        );
        assert_eq!(writer.writes.len(), 1);
    }

    #[tokio::test]
    async fn write_buffer_grown_by_a_large_request_is_released() {
        let mut buf = vec![0u8; 10 * WRITE_BATCH_SIZE];
        Connection::write_batch(&mut RecordingWriter::default(), &mut buf, None)
            .await
            .unwrap();
        assert!(buf.capacity() <= 2 * WRITE_BATCH_SIZE);
    }

    #[tokio::test]
    async fn large_requests_are_written_in_order_without_copying() {
        let sizes = [30_000, 40_000, WRITE_BATCH_SIZE, WRITE_BATCH_SIZE + 1, 500];
        let (tx, mut rx) = mpsc::channel(sizes.len());
        let mut large = Vec::new();
        for size in sizes {
            let frame = frame_of_size(size);
            if size >= WRITE_BATCH_SIZE {
                large.push(frame.get_data().as_ptr() as usize);
            }
            tx.try_send(frame).unwrap();
        }
        drop(tx);
        let mut writer = RecordingWriter::default();
        let framing = AtomicU8::new(Framing::ENVELOPES);
        Connection::writer(&mut writer, &mut rx, None, Some(&framing))
            .await
            .unwrap();
        let written: Vec<usize> = writer.writes.iter().map(|w| w.0).collect();
        assert_eq!(written, sizes);
        assert_eq!([writer.writes[2].1, writer.writes[3].1], large[..]);
    }

    use scylla_cql::frame::types as wire;

    /// What a fake server received: whether it was framed, the opcode and the body.
    type Received = Arc<std::sync::Mutex<Vec<(bool, u8, Vec<u8>)>>>;

    /// A server speaking protocol v5 to one connection: bare envelopes until
    /// it answers STARTUP with `startup_reply`, segments after that. `handle`
    /// answers every framed request with an opcode and a body. Replies to
    /// STARTUP and to framed requests wait `reply_delay`. Records what it
    /// receives in `received`.
    async fn fake_v5_server(
        listener: tokio::net::TcpListener,
        startup_reply: (u8, Vec<u8>),
        reply_delay: Duration,
        handle: impl FnMut(u8, &[u8]) -> (u8, Vec<u8>) + Send + 'static,
        received: Received,
    ) {
        fake_v5_server_with_supported(
            listener,
            vec![0, 0],
            startup_reply,
            reply_delay,
            handle,
            received,
        )
        .await;
    }

    async fn fake_v5_server_with_supported(
        listener: tokio::net::TcpListener,
        supported_body: Vec<u8>,
        startup_reply: (u8, Vec<u8>),
        reply_delay: Duration,
        mut handle: impl FnMut(u8, &[u8]) -> (u8, Vec<u8>) + Send + 'static,
        received: Received,
    ) {
        use crate::frame::segment::{SegmentEncoder, read_segment};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let envelope = |stream: [u8; 2], opcode: u8, body: &[u8]| {
            let mut e = vec![0x85, 0, stream[0], stream[1], opcode];
            e.extend((body.len() as u32).to_be_bytes());
            e.extend(body);
            e
        };
        let (socket, _) = listener.accept().await.unwrap();
        let (mut reader, mut writer) = socket.into_split();
        loop {
            let mut header = [0u8; 9];
            reader.read_exact(&mut header).await.unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(header[5..9].try_into().unwrap()) as usize];
            reader.read_exact(&mut body).await.unwrap();
            received.lock().unwrap().push((false, header[4], body));
            let stream = [header[2], header[3]];
            match header[4] {
                // OPTIONS: return configured SUPPORTED body.
                0x05 => writer
                    .write_all(&envelope(stream, 0x06, &supported_body))
                    .await
                    .unwrap(),
                // STARTUP
                0x01 => {
                    tokio::time::sleep(reply_delay).await;
                    let (opcode, body) = &startup_reply;
                    writer
                        .write_all(&envelope(stream, *opcode, body))
                        .await
                        .unwrap();
                    break;
                }
                opcode => panic!("unexpected bare opcode {opcode}"),
            }
        }
        let mut encoder = SegmentEncoder::new(false);
        let mut payload = Vec::new();
        loop {
            let Ok(segment) = read_segment(&mut reader, false).await else {
                return;
            };
            payload.extend_from_slice(&segment.payload);
            let mut out = Vec::new();
            while payload.len() >= 9 {
                let len = u32::from_be_bytes(payload[5..9].try_into().unwrap()) as usize;
                let request: Vec<u8> = payload.drain(..9 + len).collect();
                let (opcode, body) = (request[4], &request[9..]);
                received.lock().unwrap().push((true, opcode, body.to_vec()));
                let (reply, reply_body) = handle(opcode, body);
                encoder.push_envelope(
                    &envelope([request[2], request[3]], reply, &reply_body),
                    &mut out,
                );
            }
            encoder.finish(&mut out);
            tokio::time::sleep(reply_delay).await;
            writer.write_all(&out).await.unwrap();
        }
    }

    fn v5_config() -> HostConnectionConfig {
        HostConnectionConfig {
            protocol_version: crate::client::ProtocolVersionPolicy::V5,
            ..Default::default()
        }
    }

    async fn v5_listener() -> (tokio::net::TcpListener, UntranslatedEndpoint) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (
            listener,
            UntranslatedEndpoint::ContactPoint(ResolvedContactPoint { address }),
        )
    }

    /// Keepalives wait until the connection is set up, then go out framed.
    #[tokio::test]
    async fn v5_keepalives_start_after_the_handshake() {
        setup_tracing();
        let (listener, endpoint) = v5_listener().await;
        let received = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server = tokio::spawn(fake_v5_server(
            listener,
            (0x02, Vec::new()),
            Duration::from_millis(100),
            |opcode, _| match opcode {
                0x05 => (0x06, vec![0, 0]),
                opcode => panic!("unexpected opcode {opcode}"),
            },
            Arc::clone(&received),
        ));
        let config = HostConnectionConfig {
            keepalive_interval: Some(Duration::from_millis(10)),
            ..v5_config()
        };
        let (_connection, _) = open_connection(&endpoint, None, &config).await.unwrap();
        let framed_keepalive = || received.lock().unwrap().iter().any(|r| r.0 && r.1 == 0x05);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !framed_keepalive() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("no framed keepalive");
        let bare: Vec<u8> = received
            .lock()
            .unwrap()
            .iter()
            .filter(|r| !r.0)
            .map(|r| r.1)
            .collect();
        assert_eq!(bare, [0x05, 0x01], "OPTIONS and STARTUP only");
        server.abort();
    }

    /// After a v5 AUTHENTICATE, the authentication exchange is framed.
    #[tokio::test]
    async fn v5_authentication_is_framed() {
        setup_tracing();
        let (listener, endpoint) = v5_listener().await;
        let received = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut authenticator = Vec::new();
        wire::write_string(
            "org.apache.cassandra.auth.PasswordAuthenticator",
            &mut authenticator,
        )
        .unwrap();
        let server = tokio::spawn(fake_v5_server(
            listener,
            (0x03, authenticator),
            Duration::ZERO,
            // AUTH_RESPONSE: AUTH_SUCCESS with a null token.
            |opcode, _| match opcode {
                0x0F => (0x10, (-1_i32).to_be_bytes().to_vec()),
                opcode => panic!("unexpected opcode {opcode}"),
            },
            Arc::clone(&received),
        ));
        let config = HostConnectionConfig {
            authenticator: Some(Arc::new(
                crate::authentication::PlainTextAuthenticator::new(
                    "user".to_owned(),
                    "pass".to_owned(),
                ),
            )),
            ..v5_config()
        };
        open_connection(&endpoint, None, &config).await.unwrap();
        assert!(received.lock().unwrap().iter().any(|r| r.0 && r.1 == 0x0F));
        server.abort();
    }

    /// EXECUTE sends the result metadata id from PREPARED, then the one a ROWS
    /// response reports with METADATA_CHANGED.
    #[tokio::test]
    async fn v5_execute_uses_the_latest_result_metadata_id() {
        setup_tracing();
        let (listener, endpoint) = v5_listener().await;
        let received = Arc::new(std::sync::Mutex::new(Vec::new()));
        // ks.t (a int, b int); the statement first knew only `a`.
        let result_metadata = |flags: i32, new_id: Option<&[u8]>, columns: &[&str]| {
            let mut m = Vec::new();
            wire::write_int(flags | 0x0001, &mut m);
            wire::write_int(columns.len() as i32, &mut m);
            if let Some(id) = new_id {
                wire::write_short_bytes(id, &mut m).unwrap();
            }
            wire::write_string("ks", &mut m).unwrap();
            wire::write_string("t", &mut m).unwrap();
            for column in columns {
                wire::write_string(column, &mut m).unwrap();
                wire::write_short(0x0009, &mut m);
            }
            m
        };
        let rows = |metadata: Vec<u8>| {
            let mut r = 2_i32.to_be_bytes().to_vec();
            r.extend(metadata);
            wire::write_int(1, &mut r);
            for value in [1_i32, 2] {
                wire::write_int(4, &mut r);
                wire::write_int(value, &mut r);
            }
            r
        };
        let prepared = {
            let mut p = 4_i32.to_be_bytes().to_vec();
            wire::write_short_bytes(b"stmt", &mut p).unwrap();
            wire::write_short_bytes(b"A", &mut p).unwrap();
            // Bind metadata: no variables.
            for value in [0x0001, 0, 0] {
                wire::write_int(value, &mut p);
            }
            wire::write_string("ks", &mut p).unwrap();
            wire::write_string("t", &mut p).unwrap();
            p.extend(result_metadata(0, None, &["a"]));
            p
        };
        let server = tokio::spawn(fake_v5_server(
            listener,
            (0x02, Vec::new()),
            Duration::ZERO,
            {
                let mut executes = 0;
                move |opcode, body| match opcode {
                    0x09 => (0x08, prepared.clone()),
                    0x0A => {
                        executes += 1;
                        let mut body = body;
                        wire::read_short_bytes(&mut body).unwrap();
                        let id = wire::read_short_bytes(&mut body).unwrap();
                        // Consistency, then the [int] flags.
                        let skip_metadata = body[2 + 3] & 0x02 != 0;
                        assert!(skip_metadata, "EXECUTE {executes} doesn't skip metadata");
                        match (executes, id) {
                            (1, b"A") => {
                                (0x08, rows(result_metadata(0x0008, Some(b"B"), &["a", "b"])))
                            }
                            // NO_METADATA, with the column count.
                            (2, b"B") => {
                                (0x08, rows([0x0004_i32, 2].map(i32::to_be_bytes).concat()))
                            }
                            (n, id) => panic!("EXECUTE {n} sent result metadata id {id:?}"),
                        }
                    }
                    opcode => panic!("unexpected opcode {opcode}"),
                }
            },
            Arc::clone(&received),
        ));
        let (connection, _) = open_connection(&endpoint, None, &v5_config())
            .await
            .unwrap();
        let statement = connection
            .prepare(&Statement::new("SELECT * FROM ks.t"))
            .await
            .unwrap();
        for _ in 0..2 {
            let response = connection
                .execute_raw_with_consistency(&super::ExecuteArgs {
                    prepared_statement: &statement,
                    values: &SerializedValues::new(),
                    consistency: crate::statement::Consistency::One,
                    serial_consistency: None,
                    page_size: None,
                    paging_state: &crate::response::PagingState::start(),
                    tablet_block_hint: 0,
                })
                .await
                .unwrap();
            let rows = response
                .into_non_error_query_response()
                .unwrap()
                .into_query_result_with_unknown_coordinator()
                .unwrap()
                .into_rows_result()
                .unwrap();
            assert_eq!(rows.single_row::<(i32, i32)>().unwrap(), (1, 2));
        }
        let executes = received
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.1 == 0x0A)
            .count();
        assert_eq!(executes, 2);
        server.abort();
    }

    #[test]
    fn trie_format_feature_does_not_mark_connection_as_scylladb() {
        let mut features = super::ConnectionFeatures::default();
        features.protocol_features.protocol_version = super::ProtocolVersion::V5;
        for version in [1, 2] {
            features.protocol_features.trie_format_version = version;
            assert!(!features.is_to_scylladb());
        }
    }

    #[tokio::test]
    async fn v5_trie_mutation_dispatches_opcode_17_with_default_serial_consistency() {
        use crate::frame::trie::vint::{write_signed_vint, write_unsigned_vint_u32};
        use crate::statement::batch::{Batch, BatchType};
        use crate::statement::prepared::PreparedStatement;

        setup_tracing();
        let (listener, endpoint) = v5_listener().await;
        let received = Arc::new(std::sync::Mutex::new(Vec::new()));

        // SUPPORTED map: {"TRIE_FORMAT": ["1"]}
        let mut supported = Vec::new();
        wire::write_short(1, &mut supported);
        wire::write_string("TRIE_FORMAT", &mut supported).unwrap();
        wire::write_short(1, &mut supported);
        wire::write_string("1", &mut supported).unwrap();

        // PREPARED response for INSERT INTO ks.t (pk int, v text) VALUES (?, ?) with flag 0x10
        let prepared = {
            let mut p = 4_i32.to_be_bytes().to_vec(); // RESULT kind = PREPARED (4)
            wire::write_short_bytes(b"ins_stmt_id", &mut p).unwrap();
            wire::write_short_bytes(b"res_meta_id", &mut p).unwrap();
            // Prepared metadata: flags = GLOBAL_TABLES_SPEC (0x01) | HAS_TRIE_WRITE_TEMPLATE (0x10)
            wire::write_int(0x0011, &mut p);
            wire::write_int(2, &mut p); // col_count = 2
            wire::write_int(1, &mut p); // pk_count = 1
            wire::write_short(0, &mut p); // pk_index[0] = 0
            wire::write_string("ks", &mut p).unwrap();
            wire::write_string("t", &mut p).unwrap();
            wire::write_string("pk", &mut p).unwrap();
            wire::write_short(0x0009, &mut p); // INT
            wire::write_string("v", &mut p).unwrap();
            wire::write_short(0x000D, &mut p); // VARCHAR
            // TrieWriteTemplate v1
            p.push(1); // version
            p.extend_from_slice(&[0x11; 16]); // table_id
            p.extend_from_slice(&42_i64.to_be_bytes()); // fingerprint
            p.push(0); // STMT_INSERT
            write_unsigned_vint_u32(0, &mut p); // default_ttl
            p.push(0); // PARTITIONER_MURMUR3
            write_signed_vint(-1, &mut p); // timestamp_bind_index
            write_signed_vint(-1, &mut p); // ttl_bind_index
            write_unsigned_vint_u32(1, &mut p); // pk_count
            wire::write_short(0x0009, &mut p); // INT
            write_signed_vint(0, &mut p); // pk_bind_index[0]
            write_unsigned_vint_u32(0, &mut p); // ck_count
            write_unsigned_vint_u32(0, &mut p); // ck_bind_count
            write_unsigned_vint_u32(1, &mut p); // col_count
            p.push(0); // regular, non-deletion
            wire::write_string("v", &mut p).unwrap();
            write_unsigned_vint_u32(0, &mut p); // trie_col_id
            write_signed_vint(1, &mut p); // bind_index
            p.push(crate::frame::trie::COMPLEX_NONE);
            wire::write_short(0x000D, &mut p); // VARCHAR
            // Result metadata: NO_METADATA (0x04), col_count = 0
            wire::write_int(0x0004, &mut p);
            wire::write_int(0, &mut p);
            p
        };

        let server = tokio::spawn(fake_v5_server_with_supported(
            listener,
            supported,
            (0x02, Vec::new()), // READY
            Duration::ZERO,
            move |opcode, _body| match opcode {
                0x09 => (0x08, prepared.clone()), // PREPARE -> RESULT::PREPARED
                0x11 => (0x08, 1_i32.to_be_bytes().to_vec()), // TRIE_MUTATION -> RESULT::VOID
                opcode => {
                    panic!("expected PREPARE (0x09) or TRIE_MUTATION (0x11), got 0x{opcode:02x}")
                }
            },
            Arc::clone(&received),
        ));

        let mut cfg = v5_config();
        cfg.trie_format_enabled = true;
        let (connection, _) = open_connection(&endpoint, None, &cfg).await.unwrap();
        assert_eq!(connection.features.protocol_features.trie_format_version, 1);

        let stmt: PreparedStatement = connection
            .prepare(&Statement::new("INSERT INTO ks.t (pk, v) VALUES (?, ?)"))
            .await
            .unwrap();
        assert!(stmt.get_trie_write_template().is_some());

        let mut vals = SerializedValues::new();
        vals.add_value(&7_i32, &ColumnType::Native(NativeType::Int))
            .unwrap();
        vals.add_value(&"hello", &ColumnType::Native(NativeType::Text))
            .unwrap();

        // Single write with Some(LocalSerial) (matching latte/ExecutionProfile default) must send opcode 17.
        connection
            .execute_raw_with_consistency(&super::ExecuteArgs {
                prepared_statement: &stmt,
                values: &vals,
                consistency: crate::statement::Consistency::One,
                serial_consistency: Some(crate::statement::SerialConsistency::LocalSerial),
                page_size: None,
                paging_state: &crate::response::PagingState::start(),
                tablet_block_hint: 0,
            })
            .await
            .unwrap();

        // Unlogged batch write with Some(LocalSerial) must also send opcode 17.
        let mut batch = Batch::new(BatchType::Unlogged);
        batch.append_statement(stmt.clone());
        connection
            .batch_with_consistency(
                &batch,
                ((7_i32, "world"),),
                crate::statement::Consistency::One,
                Some(crate::statement::SerialConsistency::LocalSerial),
                super::batch::BatchRoutingHint::without_routing_statement(),
            )
            .await
            .unwrap();

        // Logged batch write must also serialize TRIE_MUTATION_FLAG_LOGGED_BATCH and send opcode 17.
        let mut logged_batch = Batch::new(BatchType::Logged);
        logged_batch.append_statement(stmt.clone());
        connection
            .batch_with_consistency(
                &logged_batch,
                ((8_i32, "logged"),),
                crate::statement::Consistency::One,
                Some(crate::statement::SerialConsistency::LocalSerial),
                super::batch::BatchRoutingHint::without_routing_statement(),
            )
            .await
            .unwrap();

        let trie_mut_count = received
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.0 && r.1 == 0x11)
            .count();
        assert_eq!(
            trie_mut_count, 3,
            "Single write, unlogged batch, and logged batch should dispatch TRIE_MUTATION (opcode 0x11) despite default serial_consistency"
        );
        server.abort();
    }

    fn trie_format_supported_body(versions: Option<&[&str]>) -> Vec<u8> {
        let mut supported = Vec::new();
        match versions {
            None => wire::write_short(0, &mut supported),
            Some(versions) => {
                wire::write_short(1, &mut supported);
                wire::write_string("TRIE_FORMAT", &mut supported).unwrap();
                wire::write_short(versions.len() as u16, &mut supported);
                for v in versions {
                    wire::write_string(v, &mut supported).unwrap();
                }
            }
        }
        supported
    }

    async fn open_trie_connection(
        advertised: Option<&[&str]>,
        trie_format_enabled: bool,
        handle: impl FnMut(u8, &[u8]) -> (u8, Vec<u8>) + Send + 'static,
    ) -> (Connection, Received, tokio::task::JoinHandle<()>) {
        let (listener, endpoint) = v5_listener().await;
        let received = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server = tokio::spawn(fake_v5_server_with_supported(
            listener,
            trie_format_supported_body(advertised),
            (0x02, Vec::new()),
            Duration::ZERO,
            handle,
            Arc::clone(&received),
        ));
        let mut cfg = v5_config();
        cfg.trie_format_enabled = trie_format_enabled;
        let (connection, _) = open_connection(&endpoint, None, &cfg).await.unwrap();
        (connection, received, server)
    }

    /// Opens a connection to a server advertising `advertised` and returns the negotiated
    /// `TRIE_FORMAT` version and the value sent in STARTUP.
    async fn negotiate_trie_format(
        advertised: Option<&[&str]>,
        trie_format_enabled: bool,
    ) -> (u8, Option<String>) {
        let (connection, received, server) =
            open_trie_connection(advertised, trie_format_enabled, |opcode, _| {
                panic!("unexpected opcode {opcode}")
            })
            .await;
        let startup = received
            .lock()
            .unwrap()
            .iter()
            .find(|r| !r.0 && r.1 == 0x01)
            .map(|r| r.2.clone())
            .unwrap();
        server.abort();
        let mut options = types::read_string_map(&mut startup.as_slice()).unwrap();
        (
            connection.features.protocol_features.trie_format_version,
            options.remove("TRIE_FORMAT"),
        )
    }

    #[tokio::test]
    async fn trie_format_negotiates_highest_advertised_version() {
        setup_tracing();
        let two = Some("2".to_string());
        let one = Some("1".to_string());
        assert_eq!(
            negotiate_trie_format(Some(&["1", "2"]), true).await,
            (2, two.clone())
        );
        assert_eq!(negotiate_trie_format(Some(&["2"]), true).await, (2, two));
        assert_eq!(negotiate_trie_format(Some(&["1"]), true).await, (1, one));
        assert_eq!(negotiate_trie_format(None, true).await, (0, None));
        assert_eq!(
            negotiate_trie_format(Some(&["1", "2"]), false).await,
            (0, None)
        );
    }

    /// RESULT::TRIE_ROWS for `(pk int PRIMARY KEY, v int)` holding `pks`, one multi-partition
    /// segment whose row order reverses the trie order. Returns the body and the `(pk, v)`
    /// rows in that order.
    fn reversed_trie_rows_result(pks: &[i32]) -> (Vec<u8>, Vec<(i32, i32)>) {
        use crate::frame::trie::byte_comparable::{
            encode_clustering, encode_murmur3_decorated_key, encode_unsigned_varint,
        };
        use crate::frame::trie::on_disk_trie::{TrieWriteEntry, write_deletion_aware_trie};
        use crate::frame::trie::vint::{write_unsigned_vint, write_unsigned_vint_u32};
        use crate::frame::trie::{
            LAYOUT_VERSION_1, SEGMENT_FLAG_HAS_ROW_ORDER, SOURCE_PK_COMP, SOURCE_REGULAR_SIMPLE,
        };

        let mut entries = Vec::new();
        for &pk in pks {
            let dk = encode_murmur3_decorated_key(&pk.to_be_bytes());
            let mut row_key = dk.clone();
            row_key.extend(encode_clustering(&[], &[]).unwrap());
            let mut cell_key = row_key.clone();
            encode_unsigned_varint(0, &mut cell_key);
            let mut cell = vec![9, 0, 0];
            cell.extend((pk * 10).to_be_bytes());
            for (key, payload) in [(dk, vec![6]), (row_key, vec![8]), (cell_key, cell)] {
                entries.push(TrieWriteEntry {
                    key,
                    descent_payload: Some(payload),
                    ascent_payload: None,
                });
            }
        }
        let trie_bytes = write_deletion_aware_trie(&entries, &[]);
        let mut trie_order = pks.to_vec();
        trie_order.sort_by_key(|pk| encode_murmur3_decorated_key(&pk.to_be_bytes()));

        let mut b = 6_i32.to_be_bytes().to_vec(); // RESULT kind = TRIE_ROWS
        wire::write_int(0x0001, &mut b); // GLOBAL_TABLES_SPEC
        wire::write_int(2, &mut b);
        wire::write_string("ks", &mut b).unwrap();
        wire::write_string("t", &mut b).unwrap();
        for name in ["pk", "v"] {
            wire::write_string(name, &mut b).unwrap();
            wire::write_short(0x0009, &mut b); // INT
        }
        b.push(LAYOUT_VERSION_1);
        b.push(0); // Murmur3
        write_unsigned_vint_u32(1, &mut b);
        wire::write_short(0x0009, &mut b); // INT
        write_unsigned_vint_u32(0, &mut b);
        write_unsigned_vint_u32(2, &mut b);
        for kind in [SOURCE_PK_COMP, SOURCE_REGULAR_SIMPLE] {
            b.push(kind);
            write_unsigned_vint_u32(0, &mut b);
        }
        write_unsigned_vint_u32(1, &mut b); // segments
        b.push(SEGMENT_FLAG_HAS_ROW_ORDER);
        write_unsigned_vint_u32(pks.len() as u32, &mut b);
        b.extend([0, 0, 0]); // encoding stats
        write_unsigned_vint_u32(0, &mut b); // static map
        write_unsigned_vint_u32(1, &mut b); // regular map: 0 -> 0
        write_unsigned_vint_u32(0, &mut b);
        write_unsigned_vint_u32(0, &mut b);
        write_unsigned_vint(trie_bytes.len() as u64, &mut b);
        write_unsigned_vint_u32(trie_bytes.len() as u32, &mut b);
        b.extend_from_slice(&trie_bytes);
        for idx in (0..pks.len() as u32).rev() {
            write_unsigned_vint_u32(idx, &mut b);
        }
        let rows = trie_order.iter().rev().map(|&pk| (pk, pk * 10)).collect();
        (b, rows)
    }

    #[tokio::test]
    async fn row_ordered_trie_rows_rejected_unless_trie_format_2() {
        setup_tracing();
        let (body, expected) = reversed_trie_rows_result(&[1, 2, 3, 4]);
        for advertised in [&["1", "2"][..], &["1"][..]] {
            let body = body.clone();
            let (connection, _received, server) =
                open_trie_connection(Some(advertised), true, move |opcode, _| match opcode {
                    0x07 => (0x08, body.clone()),
                    opcode => panic!("unexpected opcode {opcode}"),
                })
                .await;
            let result = connection
                .query_unpaged(&Statement::new("SELECT pk, v FROM ks.t"))
                .await;
            if connection.features.protocol_features.trie_format_version == 2 {
                let rows: Vec<(i32, i32)> = result
                    .unwrap()
                    .into_rows_result()
                    .unwrap()
                    .rows::<(i32, i32)>()
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                assert_eq!(rows, expected);
            } else {
                let err = result.unwrap_err().to_string();
                assert!(err.contains("requires TRIE_FORMAT=2"), "{err}");
            }
            server.abort();
        }
    }
}
