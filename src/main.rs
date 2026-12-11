mod nostr_utils;
mod policy;
mod relay_lists;
mod relays;
mod spam;

use crate::relays::{Relays, RelaysAndSenders};
use anyhow as ah;
use argh::FromArgs;
use backon::ExponentialBuilder;
use const_format::concatcp;
use futures::{FutureExt, TryFutureExt, future::try_join_all};
use git_version::git_version;
use indexmap::IndexSet;
use log::LevelFilter;
use nonzero_ext::*;
use nostr::{Kind as EventKind, serde_json, types::Timestamp};
use policy::Policy;
use reqwest::{ClientBuilder, Proxy, Url};
use rustls::crypto;
use simplelog::{ColorChoice, TermLogger, TerminalMode};
use std::{
    cmp,
    net::{IpAddr, SocketAddr},
    num::{NonZeroU32, NonZeroUsize},
    str::FromStr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::net::TcpListener;
use tokio_graceful_shutdown::{SubsystemBuilder, SubsystemHandle, Toplevel};
use tungstenite::{Bytes, protocol::WebSocketConfig};

pub(crate) const UPDATE_INTERVAL: Duration = Duration::from_secs(15 * 60);

const MIN_POOL_SIZE: NonZeroUsize = NonZeroUsize::new(2).unwrap();

const MIN_SIZE: usize = 128;
const MAX_MSG_SIZE: usize = 70 * 1024;

const SHUTDOWN: &str = "shutdown";

const VERSION: &str = concatcp!(env!("CARGO_PKG_VERSION"), '-', git_version!());
const USER_AGENT: &str = concatcp!(env!("CARGO_PKG_NAME"), '/', VERSION);

static RELAY_INFO: OnceLock<Bytes> = OnceLock::new();
static REDIRECT: OnceLock<Bytes> = OnceLock::new();

#[derive(FromArgs, Clone, Debug)]
#[argh(help_triggers("-h", "--help"))]
/// Broadcast Nostr events to other relays
struct Broadcastr {
    /// the listener ws URI (e.g. "ws://localhost:8080")
    #[argh(option)]
    listen: Option<Url>,

    /// relays or relay-list URIs in a descending order of priority
    /// (comma-separated, optionally with per relay event kind allow-list,
    /// e.g. "https://codonaft.com/relays.json,file:///path/to/relays-in-array.json,wss://user.kindpag.es#k=0+3+10002,ws://1.2.3.4:5678")
    #[argh(option)]
    relays: Option<Urls>,

    /// same, but for read-only relays; overrides the --relays entries
    #[argh(option)]
    read_relays: Option<Urls>,

    /// same, but for ignored relays;
    /// put public URL to your broadcastr here to avoid loops
    #[argh(option)]
    block_relays: Option<Urls>,

    /// store automatically blocked relays for given amount (default is 2h)
    #[argh(option, default = "DurationArg(Duration::from_hours(2))")]
    block_ttl: DurationArg,

    /// allow some event kinds only
    /// (comma-separated allow-list, e.g "0,1,3,5,6,7,4550,34550")
    #[argh(option)]
    kinds: Option<nostr_utils::EventKinds>,

    /// allow authors or mentioned authors only (comma-separated hex/bech32/NIP-21 allow-list)
    #[argh(option)]
    pubkeys: Option<nostr_utils::PublicKeys>,

    /// disallow mentions of the allowed authors' events and events that the authors have mentioned
    #[argh(switch)]
    no_mentions: bool,

    /// subscribe and automatically distribute all allowed events (including mentions)
    #[argh(switch)]
    subscribe: bool,

    /// ignore NIP-70 protection tag for the automatically distributed events
    #[argh(switch)]
    no_protect: bool,

    /// don't discover additional relays from user profiles
    #[argh(switch)]
    no_gossip_discovery: bool,

    /// don't discover additional relays using NIP-66
    #[argh(switch)]
    no_nip66_discovery: bool,

    /// don't use azzamo.net for spam filtering
    #[argh(switch)]
    no_azzamo: bool,

    /// trusted humans or bots that report spammers
    #[argh(option)]
    moderators: Option<nostr_utils::PublicKeys>,

    /// connect to tor onion relays using socks5 proxy
    /// (e.g. "127.0.0.1:9050")
    #[argh(option)]
    tor_proxy: Option<SocketAddr>,

    /// make all connections using socks5 proxy
    #[argh(option)]
    proxy: Option<SocketAddr>,

    /// log level (default is info)
    #[argh(option, default = "LevelFilter::Info")]
    log_level: LevelFilter,

    /// limit the connection pool
    #[argh(option)]
    max_relays: Option<NonZeroUsize>,

    /// limit events by author (default is 5)
    #[argh(option, default = "nonzero!(5u32)")]
    max_events_by_author_per_min: NonZeroU32,

    /// limit events by IP (default is 50)
    #[argh(option, default = "nonzero!(50u32)")]
    max_events_by_ip_per_min: NonZeroU32,

    /// limit all events (default is 1000)
    #[argh(option, default = "nonzero!(1000u32)")]
    max_events_per_min: NonZeroU32,

    /// proof of work difficulty limit
    #[argh(option)]
    min_pow: Option<u8>,

    /// max tags allowed for non-kind-3 events (default is 32)
    #[argh(option, default = "32")]
    max_tags: u16,

    /// relays and spam-lists update interval (default is 15m)
    #[argh(option, default = "DurationArg(UPDATE_INTERVAL)")]
    update_interval: DurationArg,

    /// max update backoff interval (default is 5m)
    #[argh(option, default = "DurationArg(Duration::from_mins(5))")]
    max_backoff_interval: DurationArg,

    /// connection timeout (default is 15s)
    #[argh(option, default = "DurationArg(Duration::from_secs(15))")]
    connect_timeout: DurationArg,

    /// request timeout (default is 10s)
    #[argh(option, default = "DurationArg(Duration::from_secs(10))")]
    request_timeout: DurationArg,

    /// relay info NIP-11 JSON
    #[argh(option)]
    relay_info: Option<serde_json::Value>,

    /// redirect to a given URL when accessed from a browser
    #[argh(option)]
    redirect: Option<Url>,

    /// event message size
    #[argh(option, default = "MAX_MSG_SIZE")]
    max_msg_size: usize,

    /// max incoming connections per listener IP address
    #[argh(option, default = "1024")]
    tcp_backlog: i32,

    /// ws frame size
    #[argh(option, default = "4 * MAX_MSG_SIZE")]
    max_frame_size: usize,
}

#[derive(Debug, Clone, Default)]
struct Urls(IndexSet<Url>);

#[derive(Debug, Clone)]
struct DurationArg(Duration);

#[tokio::main(flavor = "current_thread")]
async fn main() -> ah::Result<()> {
    let args: Broadcastr = argh::from_env();
    TermLogger::init(
        args.log_level,
        simplelog::Config::default(),
        TerminalMode::Stderr,
        ColorChoice::Auto,
    )?;

    if args.relays.is_none() && args.read_relays.is_none() {
        ah::bail!("either --relays or --read-relays required");
    }

    if args.listen.is_none() && !args.subscribe {
        ah::bail!("either --listen or --subscribe required");
    }

    if args.subscribe && (args.pubkeys.is_none() || args.kinds.is_none()) {
        ah::bail!("--subscribe requires --pubkeys and --kinds");
    }

    if let Some(nostr_utils::EventKinds(kinds)) = &args.kinds
        && (kinds.contains(&EventKind::Seal) || kinds.contains(&EventKind::GiftWrap))
    {
        ah::bail!("event kinds 13 and 1059 are not supported");
    }

    if !args.subscribe && args.no_protect {
        ah::bail!("--no-protect requires --subscribe");
    }

    if args.no_gossip_discovery && args.no_nip66_discovery && args.relays.is_none() {
        ah::bail!("--no-gossip-discovery and --no-nip66-discovery require --relays");
    }

    if args.update_interval.0 < args.connect_timeout.0 + args.request_timeout.0 {
        ah::bail!("--update-interval should be greater than --connect-timeout + --request-timeout");
    }

    if args.max_events_per_min
        < cmp::max(
            args.max_events_by_author_per_min,
            args.max_events_by_ip_per_min,
        )
    {
        ah::bail!(
            "--max-events-per-min must be greater than max(--max-events-by-author-per-min, \
             --max-events-by-ip-per-min)"
        )
    }

    if args.no_mentions && args.pubkeys.is_none() {
        ah::bail!("--no-mentions requires --pubkeys");
    }

    if let Some(max_relays) = args.max_relays
        && max_relays < MIN_POOL_SIZE
    {
        ah::bail!("--max-relays should be at least {MIN_POOL_SIZE}");
    }

    if args.proxy.is_some() && args.tor_proxy.is_some() {
        ah::bail!("ambiguous proxy arguments");
    }
    if let Some(size) = [
        args.tcp_backlog as usize,
        args.max_msg_size,
        args.max_frame_size,
    ]
    .into_iter()
    .find(|i| *i < MIN_SIZE)
    {
        ah::bail!("{size} too small");
    }

    log::info!("starting {VERSION} {args:#?}");

    let _ = crypto::CryptoProvider::install_default(crypto::aws_lc_rs::default_provider());

    RELAY_INFO
        .set(nostr_utils::relay_info(&args)?)
        .map_err(|e| ah::anyhow!("{e:?}"))?;
    REDIRECT
        .set(nostr_utils::redirect(&args)?)
        .map_err(|e| ah::anyhow!("{e:?}"))?;

    let ws_message_size = args.max_msg_size * 4;
    let ws_config = WebSocketConfig::default()
        .max_write_buffer_size(
            WebSocketConfig::default()
                .write_buffer_size
                .saturating_add(ws_message_size),
        )
        .max_message_size(Some(ws_message_size))
        .max_frame_size(Some(args.max_frame_size as usize));

    let RelaysAndSenders {
        relays,
        azzamo_block_pubkeys_sender,
    } = RelaysAndSenders::new(&args)?;

    Toplevel::new({
        let nostr_client = relays.nostr_client.clone();
        async move |s: &mut SubsystemHandle| {
            s.start(SubsystemBuilder::new(SHUTDOWN, {
                let nostr_client = nostr_client.clone();
                async move |subsys: &mut SubsystemHandle| {
                    subsys.on_shutdown_requested().await;
                    nostr_client.shutdown().await;
                    log::info!("exiting");
                    Ok::<_, ah::Error>(())
                }
            }));
            s.start(SubsystemBuilder::new(
                "main",
                async move |subsys: &mut SubsystemHandle| {
                    let listeners = maybe_new_listeners(&args).await?.into_iter().map({
                        let relays = relays.clone();
                        move |listener| serve(listener, ws_config, relays.clone()).boxed()
                    });

                    if let Err(e) = try_join_all(
                        [
                            async {
                                subsys.on_shutdown_requested().await;
                                ah::bail!(SHUTDOWN);
                            }
                            .boxed(),
                            Relays::run(relays).boxed(),
                            spam::run_azzamo(&args, azzamo_block_pubkeys_sender).boxed(),
                        ]
                        .into_iter()
                        .chain(listeners),
                    )
                    .await
                    {
                        if format!("{e}") == SHUTDOWN {
                            log::info!("{e}");
                        } else {
                            log::error!("{e}");
                        }
                    }
                    Ok::<_, ah::Error>(())
                },
            ));
        }
    })
    .catch_signals()
    .handle_shutdown_requests(Duration::from_millis(4000))
    .await?;
    Ok(())
}

async fn serve(
    listener: TcpListener,
    ws_config: WebSocketConfig,
    relays: Arc<Relays>,
) -> ah::Result<()> {
    loop {
        match listener.accept().await {
            Ok((stream, _client_addr)) => {
                tokio::spawn(
                    nostr_utils::handle_ws_connection(stream, ws_config, relays.clone()).map_err(
                        move |e| {
                            log::info!("failed to handle connection from client: {e}");
                        },
                    ),
                );
            },
            Err(e) => {
                log::info!("failed to accept connection from client: {e}");
            },
        }
    }
}

async fn maybe_new_listeners(args: &Broadcastr) -> ah::Result<Vec<TcpListener>> {
    let mut result = vec![];
    if let Some(listen) = &args.listen {
        for listen_addr in listen.socket_addrs(|| None)? {
            let domain = match listen_addr {
                SocketAddr::V4(_) => socket2::Domain::IPV4,
                SocketAddr::V6(_) => socket2::Domain::IPV6,
            };
            let socket =
                socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;

            if listen_addr.is_ipv6() {
                socket.set_only_v6(true)?;
            }
            socket.set_reuse_address(true)?;

            #[cfg(unix)]
            socket.set_reuse_port(true)?;

            socket.bind(&listen_addr.into())?;
            socket.listen(args.tcp_backlog)?;

            let std_listener: std::net::TcpListener = socket.into();
            std_listener.set_nonblocking(true)?;
            let listener = TcpListener::from_std(std_listener)?;

            log::info!("listening on {listen_addr}");
            result.push(listener);
        }
    }
    Ok(result)
}

fn proxied_client_builder(args: &Broadcastr) -> ah::Result<ClientBuilder> {
    fn socks5(proxy: SocketAddr) -> String {
        format!("socks5h://{proxy}")
    }

    let client = ClientBuilder::new()
        .user_agent(USER_AGENT)
        .connect_timeout(args.connect_timeout.0)
        .timeout(args.request_timeout.0)
        .proxy(Proxy::custom({
            let tor_proxy = args.tor_proxy;
            let proxy = args.proxy;
            move |url| {
                if is_local(url) {
                    None
                } else if is_onion(url) {
                    tor_proxy.map(socks5)
                } else {
                    proxy.map(socks5)
                }
            }
        }));
    Ok(client)
}

fn backoff(args: &Broadcastr) -> ExponentialBuilder {
    ExponentialBuilder::default()
        .with_jitter()
        .without_max_times()
        .with_min_delay(Duration::from_millis(500))
        .with_max_delay(args.max_backoff_interval.0)
}

fn now() -> Duration {
    Duration::from_secs(Timestamp::now().as_secs())
}

fn is_onion(url: &Url) -> bool {
    url.domain().is_some_and(|host| host.ends_with(".onion"))
}

fn is_local(url: &Url) -> bool {
    if let Some(host) = url.host_str() {
        if host == "localhost" {
            return true;
        }

        if let Ok(addr) = IpAddr::from_str(host) {
            return match addr {
                IpAddr::V4(ipv4) => ipv4.is_loopback() || ipv4.is_private(),
                IpAddr::V6(ipv6) => ipv6.is_loopback(),
            };
        }
    }

    false
}

impl FromStr for Urls {
    type Err = String;

    fn from_str(urls: &str) -> Result<Self, Self::Err> {
        urls.split(',')
            .map(|i| i.parse::<Url>().map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl FromStr for DurationArg {
    type Err = String;

    fn from_str(duration: &str) -> Result<Self, Self::Err> {
        let result = humantime::Duration::from_str(duration)
            .map_err(|e| e.to_string())?
            .into();
        Ok(Self(result))
    }
}
