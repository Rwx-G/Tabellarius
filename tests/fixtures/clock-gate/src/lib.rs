#![forbid(unsafe_code)]

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, SystemTimeError, UNIX_EPOCH};

use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::{NameServerPool, PoolContext, Resolver, ResolverBuilder};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper::rt::{Read, Write};
use hyper_util::client::legacy::{Builder, Client};
use hyper_util::rt::TokioExecutor;
use rustls::crypto::CryptoProvider;
use rustls::time_provider::TimeProvider;
use rustls::{
    ClientConfig, ConfigBuilder, ServerConfig, SupportedProtocolVersion, WantsVerifier,
    WantsVersions,
};

pub fn read_the_system_clock() -> SystemTime {
    SystemTime::now()
}

pub fn read_the_monotonic_clock() -> Instant {
    Instant::now()
}

pub fn time_since_the_epoch() -> Result<Duration, SystemTimeError> {
    UNIX_EPOCH.elapsed()
}

pub fn time_since(start: Instant) -> Duration {
    start.elapsed()
}

pub fn resolve(host: &str) -> io::Result<Vec<SocketAddr>> {
    Ok((host, 25).to_socket_addrs()?.collect())
}

pub fn read_the_runtime_clock() -> tokio::time::Instant {
    tokio::time::Instant::now()
}

pub fn resolve_later(host: &str) -> impl Future<Output = io::Result<()>> {
    async move { tokio::net::lookup_host((host, 25)).await.map(drop) }
}

pub fn resolve_and_connect(host: &str) -> io::Result<std::net::TcpStream> {
    std::net::TcpStream::connect((host, 25))
}

pub fn resolve_and_connect_later(host: &str) -> impl Future<Output = io::Result<()>> {
    async move { tokio::net::TcpStream::connect((host, 25)).await.map(drop) }
}

pub fn call_a_server(stream: impl Read + Write + Unpin) -> impl Future<Output = hyper::Result<()>> {
    async move { http1::handshake::<_, Incoming>(stream).await.map(drop) }
}

pub fn prepare_to_call_a_server() -> http1::Builder {
    http1::Builder::new()
}

pub fn prepare_a_pooling_client() -> Builder {
    Client::builder(TokioExecutor::new())
}

pub fn prepare_another_pooling_client() -> Builder {
    Builder::new(TokioExecutor::new())
}

pub fn configure_a_server() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder()
}

pub fn configure_a_server_of(
    versions: &[&'static SupportedProtocolVersion],
) -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_protocol_versions(versions)
}

pub fn configure_a_server_with(
    provider: Arc<CryptoProvider>,
) -> ConfigBuilder<ServerConfig, WantsVersions> {
    ServerConfig::builder_with_provider(provider)
}

pub fn configure_a_server_at(
    provider: Arc<CryptoProvider>,
    clock: Arc<dyn TimeProvider>,
) -> ConfigBuilder<ServerConfig, WantsVersions> {
    ServerConfig::builder_with_details(provider, clock)
}

pub fn configure_a_client() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder()
}

pub fn configure_a_client_of(
    versions: &[&'static SupportedProtocolVersion],
) -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_protocol_versions(versions)
}

pub fn configure_a_client_with(
    provider: Arc<CryptoProvider>,
) -> ConfigBuilder<ClientConfig, WantsVersions> {
    ClientConfig::builder_with_provider(provider)
}

pub fn configure_a_client_at(
    provider: Arc<CryptoProvider>,
    clock: Arc<dyn TimeProvider>,
) -> ConfigBuilder<ClientConfig, WantsVersions> {
    ClientConfig::builder_with_details(provider, clock)
}

pub fn build_a_resolver_of(config: ResolverConfig) -> ResolverBuilder<TokioRuntimeProvider> {
    Resolver::builder_with_config(config, TokioRuntimeProvider::default())
}

pub fn ask_nameservers(
    nameservers: Vec<NameServerConfig>,
    context: Arc<PoolContext>,
) -> NameServerPool<TokioRuntimeProvider> {
    NameServerPool::from_config(nameservers, context, TokioRuntimeProvider::default())
}

pub fn ask_no_nameserver(context: Arc<PoolContext>) -> NameServerPool<TokioRuntimeProvider> {
    NameServerPool::from_nameservers(Vec::new(), context)
}
