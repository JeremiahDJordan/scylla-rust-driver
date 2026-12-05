//! This module holds entities that represent the whole configurable
//! driver's client of the cluster.
//! The following abstractions are involved:
//! - [Session](session::Session) - the main entity of the driver. It:
//!     - contains and manages all driver configuration,
//      - launches and communicates with [ClusterWorker] (see [cluster](crate::cluster) module for more info),
//!     - enables executing CQL requests, taking all configuration into consideration.
//! - [SessionBuilder](session_builder::SessionBuilder) - just a convenient builder for a `Session`.
//! - [CachingSession](caching_session::CachingSession) - a wrapper over a [Session](session::Session)
//!   that keeps and manages a cache of prepared statements, so that a user can be free of such considerations.
//! - [SelfIdentity] - configures driver and application self-identifying information,
//!   to be sent in STARTUP message.
//! - [ExecutionProfile](execution_profile::ExecutionProfile) - a profile that groups various configuration
//!   options relevant when executing a request against the DB.
//! - [QueryPager](pager::QueryPager) and [TypedRowStream](pager::TypedRowStream) - entities that provide
//!   automated transparent paging of a query.

pub mod execution_profile;

mod execution;

mod request_deadlines;

pub(crate) mod driver_config;

pub mod pager;

pub mod client_routes;

pub mod caching_session;

mod self_identity;
pub use self_identity::SelfIdentity;

pub mod session;

pub mod session_builder;

pub use crate::frame::Compression;

/// Which version of the native protocol a session's connections use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtocolVersionPolicy {
    /// Protocol v4, supported by ScyllaDB and by Apache Cassandra since 2.2.
    #[default]
    V4,
    /// Protocol v5, supported by Apache Cassandra since 4.0. Connecting to a
    /// node that doesn't support it fails. v5 has no Snappy compression: with
    /// Snappy, connections are not compressed.
    V5,
    /// v5 where the node supports it, v4 elsewhere: connections try v5 and fall
    /// back to v4 if the node refuses it, and a node's connection pool keeps
    /// using v4 once it was refused. v5 has no Snappy compression, so with
    /// Snappy every connection uses v4.
    Highest,
}

pub use crate::network::{PoolSize, WriteCoalescingDelay};
