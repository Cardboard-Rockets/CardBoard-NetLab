//! Opt-in host network adapter. No virtual app can use host networking except
//! this bounded flow boundary; there are no listeners, OS config writes,
//! redirects, shell commands or hostname-based host connects.
use crate::{Locale, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{Drop as PacketDrop, tcp, wan};
use netlab_topology::{Endpoint, NodeId, Project};
use std::{
    cell::Cell,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(not(windows))]
const FLOW_TIMEOUT: Duration = Duration::from_secs(6);
#[cfg(windows)]
const FLOW_TIMEOUT: Duration = Duration::from_secs(18);
const IO_SLICE: Duration = Duration::from_millis(200);
const DNS_ID: u16 = 0x4e4c;
const READ_LIMIT: usize = tcp::MAX_PAYLOAD;
const MIN_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure {
    Disabled,
    Busy,
    Rate,
    InvalidInput,
    Tls,
    NoBoundary,
    Policy,
    NoSystemRoute,
    Cancelled,
    Connect,
    Transfer,
    PageLimit,
    Timeout,
    DnsMalformed,
    DnsNoAddress,
    Network(netlab_packet_core::Error),
    Virtual(PacketDrop),
    Refused,
}

impl Failure {
    fn message(self, locale: Locale) -> String {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Disabled => tr("Enable the Internet gateway for this session first.", "Сначала разрешите выход в Интернет на шлюзе для текущего сеанса.").into(),
            Self::Busy => tr("One WAN request is active.", "Один запрос WAN уже выполняется.").into(),
            Self::Rate => tr("Wait one second between requests.", "Подождите секунду между запросами.").into(),
            Self::InvalidInput => tr("Use a public IPv4 or DNS name and http:// or https://.", "Введите публичный IPv4 или DNS-имя и http:// либо https://.").into(),
            Self::Tls => tr("The host rejected the HTTPS TLS handshake or certificate.", "Хост отклонил TLS-рукопожатие или сертификат HTTPS.").into(),
            Self::NoBoundary => tr("Configure and connect an Ethernet WAN boundary first.", "Сначала настройте и подключите Ethernet-шлюз WAN.").into(),
            Self::Policy => tr("Blocked by the public IPv4/port policy.", "Адрес или порт запрещён политикой публичного IPv4.").into(),
            Self::NoSystemRoute => tr("System default route changed or unavailable. Local and non-default routes are blocked.", "Системный маршрут по умолчанию изменился или недоступен. Локальные и обходные маршруты запрещены.").into(),
            Self::Cancelled => tr("Request cancelled.", "Запрос отменён.").into(),
            Self::Connect => tr("Real socket connection failed.", "Не удалось установить реальное TCP-соединение.").into(),
            Self::Transfer => tr("Real socket transfer failed.", "Ошибка передачи через реальное TCP-соединение.").into(),
            Self::PageLimit => tr("The visual page exceeded its response, resource or redirect budget.", "Визуальная страница превысила лимит ответа, ресурсов или перенаправлений.").into(),
            Self::Timeout => tr("Real connection timed out.", "Истекло время ожидания реального соединения.").into(),
            Self::DnsMalformed => tr("Invalid or oversized external DNS response.", "Некорректный или слишком большой внешний DNS-ответ.").into(),
            Self::DnsNoAddress => tr("No permitted IPv4 answer in the external DNS reply.", "Во внешнем DNS-ответе нет разрешённого IPv4.").into(),
            Self::Network(error) => format!("{}: {error:?}", tr("Virtual network", "Виртуальная сеть")),
            Self::Virtual(reason) => format!("{}: {reason:?}", tr("Virtual packet dropped", "Виртуальный пакет отброшен")),
            Self::Refused => tr("Virtual TCP connection refused.", "Виртуальное TCP-соединение отклонено.").into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Address {
    Ip(Ipv4Addr),
    Name(netlab_topology::DnsName),
}

impl Address {
    fn parse(value: &str) -> Result<Self, Failure> {
        if let Ok(ip) = value.parse::<Ipv4Addr>() {
            return wan::public_ipv4(ip)
                .then_some(Self::Ip(ip))
                .ok_or(Failure::Policy);
        }
        // DNS names must be complete ASCII domain names; do not submit search
        // suffixes or local hostnames to a public resolver.
        let normalized = value.trim_end_matches('.').to_ascii_lowercase();
        if !normalized.contains('.')
            || !value.is_ascii()
            || [
                ".local",
                ".localhost",
                ".internal",
                ".home.arpa",
                ".test",
                ".invalid",
                ".example",
                ".onion",
                ".lan",
                ".home",
            ]
            .iter()
            .any(|suffix| normalized.ends_with(suffix))
        {
            return Err(Failure::InvalidInput);
        }
        // Prevent curl interpreting dotted numeric or hex pseudo-hostnames
        // as an alternative literal IPv4 despite a pinned DNS entry.
        let last = normalized.rsplit('.').next().ok_or(Failure::InvalidInput)?;
        if !last.bytes().any(|byte| byte.is_ascii_alphabetic()) || last.starts_with("0x") {
            return Err(Failure::InvalidInput);
        }
        netlab_topology::DnsName::parse(value)
            .map(Self::Name)
            .ok_or(Failure::InvalidInput)
    }

    fn to_host(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Name(name) => name.as_str().to_owned(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Request {
    Dns(Address),
    Http {
        address: Address,
        path: String,
        tls: bool,
    },
}

impl Request {
    fn http(input: &str) -> Result<Self, Failure> {
        let (rest, tls) = if let Some(rest) = input.strip_prefix("https://") {
            (rest, true)
        } else {
            (
                input.strip_prefix("http://").ok_or(Failure::InvalidInput)?,
                false,
            )
        };
        let at = rest.find('/').unwrap_or(rest.len());
        let (host, path) = rest.split_at(at);
        let host = host
            .strip_suffix(if tls { ":443" } else { ":80" })
            .unwrap_or(host);
        let address = Address::parse(host)?;
        let path = if path.is_empty() { "/" } else { path };
        if path.len() > 768
            || !path.bytes().all(|ch| (0x21..=0x7e).contains(&ch))
            || path.contains(['#', '\\'])
            || path.starts_with("//")
        {
            return Err(Failure::InvalidInput);
        }
        Ok(Self::Http {
            address,
            path: path.into(),
            tls,
        })
    }
}

#[derive(Clone, Copy)]
struct Permit {
    boundary: NodeId,
    resolver: Ipv4Addr,
    revision: u64,
}

struct Job {
    cancelled: Arc<AtomicBool>,
    result: mpsc::Receiver<Result<ResultPage, Failure>>,
}

#[derive(Debug)]
struct ResultPage {
    interface: String,
    ip: Ipv4Addr,
    text: String,
    partial: bool,
    tls_proxy: bool,
    packets: usize,
    nat_out: u64,
    nat_in: u64,
}

mod web_page;
pub(crate) use web_page::WebUrl;

pub(crate) struct Runtime {
    permit: Option<Permit>,
    page_job: Option<web_page::Job>,
    page_last: Option<(NodeId, Result<web_page::Page, Failure>)>,
    job: Option<Job>,
    resolver: String,
    last: Option<Result<ResultPage, Failure>>,
    last_start: Option<Instant>,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            permit: None,
            page_job: None,
            page_last: None,
            job: None,
            resolver: "1.1.1.1".into(),
            last: None,
            last_start: None,
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.revoke();
    }
}

impl Runtime {
    pub(crate) fn revoke(&mut self) {
        self.permit = None;
        self.last = None;
        self.page_last = None;
        if let Some(job) = &self.page_job {
            job.cancelled.store(true, Ordering::Release);
        }
        if let Some(job) = &self.job {
            job.cancelled.store(true, Ordering::Release);
        }
    }

    fn enable(
        &mut self,
        project: &Project,
        boundary: NodeId,
        revision: u64,
    ) -> Result<(), Failure> {
        wan::boundary(project, boundary).ok_or(Failure::NoBoundary)?;
        let resolver = self
            .resolver
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| Failure::InvalidInput)?;
        if !wan::public_ipv4(resolver) {
            return Err(Failure::Policy);
        }
        if self.job.is_some() || self.page_job.is_some() {
            return Err(Failure::Busy);
        }
        self.permit = Some(Permit {
            boundary,
            resolver,
            revision,
        });
        self.last = None;
        Ok(())
    }

    fn poll(&mut self, revision: u64) {
        if self
            .permit
            .is_some_and(|permit| permit.revision != revision)
        {
            self.revoke();
        }
        if let Some(job) = &self.page_job {
            let result = match job.result.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Disconnected) => Some(Err(Failure::Transfer)),
                Err(mpsc::TryRecvError::Empty) => None,
            };
            if let Some(result) = result {
                if !job.cancelled.load(Ordering::Acquire) {
                    self.page_last = Some((job.client, result));
                }
                self.page_job = None;
            }
        }
        let Some(job) = &self.job else {
            return;
        };
        let result = match job.result.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => Err(Failure::Transfer),
        };
        if !job.cancelled.load(Ordering::Acquire) {
            self.last = Some(result);
        }
        self.job = None;
    }

    fn start(
        &mut self,
        project: Project,
        client: NodeId,
        request: Request,
        revision: u64,
    ) -> Result<(), Failure> {
        self.poll(revision);
        let permit = self.permit.ok_or(Failure::Disabled)?;
        if self.job.is_some() || self.page_job.is_some() {
            return Err(Failure::Busy);
        }
        if self
            .last_start
            .is_some_and(|started| started.elapsed() < MIN_INTERVAL)
        {
            return Err(Failure::Rate);
        }
        wan::boundary(&project, permit.boundary).ok_or(Failure::NoBoundary)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let token = cancelled.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("netlab-wan".into())
            .spawn(move || {
                let result = execute(&project, client, permit, request, &token);
                let _ = tx.send(result);
            })
            .map_err(|_| Failure::Transfer)?;
        self.job = Some(Job {
            cancelled,
            result: rx,
        });
        self.last_start = Some(Instant::now());
        self.last = None;
        Ok(())
    }
}

fn check_cancel(token: &AtomicBool, deadline: Instant) -> Result<(), Failure> {
    if token.load(Ordering::Acquire) {
        Err(Failure::Cancelled)
    } else if Instant::now() >= deadline {
        Err(Failure::Timeout)
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum TransportKind<'a> {
    Dns,
    Http,
    Https { address: &'a Address, path: &'a str },
}

// One explicit request, including its DNS lookup. Never retry via another
// interface if the tunnel disappears between DNS and the subsequent GET.
struct Flow<'a> {
    token: &'a AtomicBool,
    route: std::cell::OnceCell<SystemRoute>,
}

impl<'a> Flow<'a> {
    fn new(token: &'a AtomicBool) -> Self {
        Self {
            token,
            route: Default::default(),
        }
    }

    fn pin(&self, current: SystemRoute) -> Result<&SystemRoute, Failure> {
        if self
            .route
            .get()
            .is_some_and(|previous| previous != &current)
        {
            return Err(Failure::NoSystemRoute);
        }
        Ok(self.route.get_or_init(|| current))
    }
}

/// Only this function can invoke host TCP in production. Numeric destination,
/// fixed protocol ports, public-only and system-route policy before connect,
/// then the identical check after connect before any request bytes.
fn host_exchange(
    ip: Ipv4Addr,
    kind: TransportKind<'_>,
    data: &[u8],
    flow: &Flow<'_>,
) -> Result<(Vec<u8>, bool), Failure> {
    let token = flow.token;
    let deadline = Instant::now() + FLOW_TIMEOUT;
    check_cancel(token, deadline)?;
    if !wan::public_ipv4(ip) {
        return Err(Failure::Policy);
    }
    let route = flow.pin(system_default_route(ip, None, token, deadline)?)?;
    if let TransportKind::Https { address, path } = kind {
        return https_exchange(ip, address, path, route, token, deadline);
    }
    check_cancel(token, deadline)?;
    let port = match kind {
        TransportKind::Http => 80,
        TransportKind::Dns => 53,
        TransportKind::Https { .. } => return Err(Failure::Policy),
    };
    let target = SocketAddr::from((ip, port));
    let mut stream =
        TcpStream::connect_timeout(&target, CONNECT_TIMEOUT).map_err(|_| Failure::Connect)?;
    check_cancel(token, deadline)?;
    if stream.peer_addr().ok() != Some(target) {
        return Err(Failure::Policy);
    }
    let Ok(SocketAddr::V4(local)) = stream.local_addr() else {
        return Err(Failure::NoSystemRoute);
    };
    flow.pin(system_default_route(
        ip,
        Some(*local.ip()),
        token,
        deadline,
    )?)?;
    check_cancel(token, deadline)?;
    let result = transfer(&mut stream, kind, data, token, deadline)?;
    check_cancel(token, deadline)?;
    flow.pin(system_default_route(
        ip,
        Some(*local.ip()),
        token,
        deadline,
    )?)?;
    check_cancel(token, deadline)?;
    Ok(result)
}

/// Strict application-layer HTTPS proxy. It uses the host system TLS stack
/// through a fixed system binary; no shell, arbitrary command or host DNS.
/// The virtual TCP/443 payload is the HTTP request/response of this boundary,
/// not TLS records. The URL and pinned IP are independently validated.
#[cfg(any(target_os = "macos", windows))]
fn https_command(
    ip: Ipv4Addr,
    address: &Address,
    path: &str,
    route: &SystemRoute,
) -> Result<std::process::Command, Failure> {
    curl_command(ip, address, path, route, true, true)
}

#[cfg(any(target_os = "macos", windows))]
fn curl_command(
    ip: Ipv4Addr,
    address: &Address,
    path: &str,
    route: &SystemRoute,
    tls: bool,
    preview: bool,
) -> Result<std::process::Command, Failure> {
    use std::process::{Command, Stdio};
    if !wan::public_ipv4(ip) || matches!(address, Address::Ip(literal) if *literal != ip) {
        return Err(Failure::Policy);
    }
    let host = address.to_host();
    let scheme = if tls { "https" } else { "http" };
    let protocol = if tls { "=https" } else { "=http" };
    let url = format!("{scheme}://{host}{path}");
    if Request::http(&url)?
        != (Request::Http {
            address: address.clone(),
            path: path.into(),
            tls,
        })
    {
        return Err(Failure::Policy);
    }
    let resolved = format!("{host}:{}:{ip}", if tls { 443 } else { 80 });
    let maximum = if preview {
        "4096".into()
    } else {
        tcp::MAX_STREAM_PAYLOAD.to_string()
    };
    #[cfg(target_os = "macos")]
    let (mut command, binding) = {
        if !allowed_interface(&route.interface) {
            return Err(Failure::Policy);
        }
        (
            Command::new("/usr/bin/curl"),
            format!("if!{}", route.interface),
        )
    };
    #[cfg(windows)]
    let (mut command, binding) = {
        // Windows curl can bind a numeric interface source. The OS route
        // evidence supplies it; never accept an arbitrary source or proxy.
        let source = route.source.ok_or(Failure::Policy)?;
        (
            Command::new(windows_system_path("curl.exe")?),
            source.to_string(),
        )
    };
    command
        // First argument is essential: never load ~/.curlrc.
        .arg("-q")
        .env_clear()
        .args([
            "--silent",
            "--globoff",
            "--ipv4",
            "--noproxy",
            "*",
            "--proxy",
            "",
            "--proto",
            protocol,
            "--proto-redir",
            protocol,
            "--no-location",
            "--max-redirs",
            "0",
            "--http1.1",
            "--tlsv1.2",
            "--connect-timeout",
            "2",
            "--max-time",
            "6",
            "--max-filesize",
            &maximum,
            "--request",
            "GET",
            "--user-agent",
            "CardBoard-NetLab",
            "--header",
            if preview {
                "Accept: text/plain, text/html"
            } else {
                "Accept: text/html,text/css,image/*,*/*;q=0.1"
            },
            "--header",
            "Accept-Encoding: identity",
            "--include",
            "--output",
            "-",
            "--resolve",
            &resolved,
            "--interface",
            &binding,
            "--url",
            &url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let root = windows_system_root()?;
        command
            .env("SystemRoot", &root)
            .env("WINDIR", &root)
            .creation_flags(0x0800_0000);
    }
    if preview {
        command.args(["--range", "0-999"]);
    }
    Ok(command)
}

#[cfg(any(target_os = "macos", windows))]
fn https_exchange(
    ip: Ipv4Addr,
    address: &Address,
    path: &str,
    route: &SystemRoute,
    token: &AtomicBool,
    deadline: Instant,
) -> Result<(Vec<u8>, bool), Failure> {
    let command = https_command(ip, address, path, route)?;
    curl_exchange(command, ip, route, token, deadline, READ_LIMIT)
}

#[cfg(any(target_os = "macos", windows))]
fn curl_exchange(
    mut command: std::process::Command,
    ip: Ipv4Addr,
    route: &SystemRoute,
    token: &AtomicBool,
    deadline: Instant,
    limit: usize,
) -> Result<(Vec<u8>, bool), Failure> {
    use std::process::Child;
    check_cancel(token, deadline)?;
    // If route changed while preparing the command, do not launch it.
    if &system_default_route(ip, None, token, deadline)? != route {
        return Err(Failure::NoSystemRoute);
    }
    check_cancel(token, deadline)?;

    fn stop(child: &mut Child) {
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut child = command.spawn().map_err(|_| Failure::Connect)?;
    let Some(stdout) = child.stdout.take() else {
        stop(&mut child);
        return Err(Failure::Transfer);
    };
    let (tx, rx) = mpsc::sync_channel(1);
    let reader = match std::thread::Builder::new()
        .name("netlab-https-bounded".into())
        .spawn(move || {
            let mut bytes = Vec::with_capacity(limit + 1);
            let result = stdout.take((limit + 1) as u64).read_to_end(&mut bytes);
            let _ = tx.send(result.map(|_| bytes));
        }) {
        Ok(reader) => reader,
        Err(_) => {
            stop(&mut child);
            return Err(Failure::Transfer);
        }
    };
    let mut output = None;
    let mut status = None;
    let result = loop {
        if let Err(reason) = check_cancel(token, deadline) {
            stop(&mut child);
            break Err(reason);
        }
        if output.is_none() {
            match rx.try_recv() {
                Ok(Ok(bytes)) if bytes.len() > limit => {
                    // An oversized body cannot continue downloading in the
                    // background. Kill/reap, and report a visibly clipped result.
                    stop(&mut child);
                    break if http_header_valid(&bytes) {
                        Ok((bytes[..limit].to_vec(), true))
                    } else {
                        Err(Failure::Transfer)
                    };
                }
                Ok(Ok(bytes)) => output = Some(bytes),
                Err(mpsc::TryRecvError::Empty) => {}
                Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {
                    stop(&mut child);
                    break Err(Failure::Transfer);
                }
            }
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(found) => status = found,
                Err(_) => {
                    stop(&mut child);
                    break Err(Failure::Transfer);
                }
            }
        }
        if let (Some(bytes), Some(exit)) = (output.as_ref(), status.as_ref()) {
            if exit.success() && http_header_valid(bytes) {
                break Ok((bytes.clone(), false));
            }
            break match exit.code() {
                // curl's own transfer ceiling; headers are emitted only after
                // successful verified TLS. Do not claim a full HTTP response.
                Some(63) if http_header_valid(bytes) => Ok((bytes.clone(), true)),
                Some(28) => Err(Failure::Timeout),
                Some(7) => Err(Failure::Connect),
                Some(35 | 51 | 58 | 59 | 60 | 77 | 80 | 82 | 83 | 90 | 91) => Err(Failure::Tls),
                _ => Err(Failure::Transfer),
            };
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // Child has exited or been killed/reaped; draining the capped pipe is safe.
    let _ = reader.join();
    check_cancel(token, deadline)?;
    if &system_default_route(ip, None, token, deadline)? != route {
        return Err(Failure::NoSystemRoute);
    }
    check_cancel(token, deadline)?;
    result
}

#[cfg(any(target_os = "macos", windows))]
fn http_header_valid(bytes: &[u8]) -> bool {
    let status = bytes
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| bytes.strip_prefix(b"HTTP/1.0 "));
    status.is_some_and(|tail| {
        tail.len() >= 4
            && matches!(tail[0], b'1'..=b'5')
            && tail[1..3].iter().all(u8::is_ascii_digit)
            && tail[3] == b' '
    })
}

#[cfg(not(any(target_os = "macos", windows)))]
fn https_exchange(
    _: Ipv4Addr,
    _: &Address,
    _: &str,
    _: &SystemRoute,
    _: &AtomicBool,
    _: Instant,
) -> Result<(Vec<u8>, bool), Failure> {
    Err(Failure::NoSystemRoute)
}

fn transfer(
    stream: &mut TcpStream,
    kind: TransportKind<'_>,
    data: &[u8],
    token: &AtomicBool,
    deadline: Instant,
) -> Result<(Vec<u8>, bool), Failure> {
    if data.len() > READ_LIMIT || matches!(kind, TransportKind::Https { .. }) {
        return Err(Failure::Policy);
    }
    stream
        .set_read_timeout(Some(IO_SLICE))
        .map_err(|_| Failure::Transfer)?;
    stream
        .set_write_timeout(Some(IO_SLICE))
        .map_err(|_| Failure::Transfer)?;
    let mut sent = 0;
    while sent < data.len() {
        check_cancel(token, deadline)?;
        match stream.write(&data[sent..]) {
            Ok(0) => return Err(Failure::Transfer),
            Ok(n) => sent += n,
            Err(error) if retry_io(&error) => {}
            Err(_) => return Err(Failure::Transfer),
        }
    }
    let mut response = Vec::new();
    let mut temp = [0u8; 512];
    loop {
        check_cancel(token, deadline)?;
        let remaining = READ_LIMIT.saturating_sub(response.len());
        if remaining == 0 {
            return Ok((response, true));
        }
        let n = match stream.read(&mut temp[..remaining.min(512)]) {
            Ok(0) => {
                return if matches!(kind, TransportKind::Http) && !response.is_empty() {
                    Ok((response, false))
                } else {
                    Err(Failure::Transfer)
                };
            }
            Ok(n) => n,
            Err(error) if retry_io(&error) => continue,
            Err(_) => return Err(Failure::Transfer),
        };
        response.extend_from_slice(&temp[..n]);
        if matches!(kind, TransportKind::Dns) && response.len() >= 2 {
            let size = u16::from_be_bytes([response[0], response[1]]) as usize + 2;
            if size > READ_LIMIT {
                return Err(Failure::DnsMalformed);
            }
            if response.len() == size {
                return Ok((response, false));
            }
            if response.len() > size {
                return Err(Failure::DnsMalformed);
            }
        }
    }
}

fn retry_io(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
    )
}

// No system resolver or shell is used. macOS route/ifconfig are invoked only
// as read-only numeric policy queries, never with parameters from user text.
#[cfg(target_os = "macos")]
fn system_default_route(
    ip: Ipv4Addr,
    source: Option<Ipv4Addr>,
    token: &AtomicBool,
    deadline: Instant,
) -> Result<SystemRoute, Failure> {
    use std::process::Command;
    check_cancel(token, deadline)?;
    let get = |target: &str| {
        let output = Command::new("/sbin/route")
            .args(["-n", "get", "-inet", target])
            .output()
            .map_err(|_| Failure::NoSystemRoute)?;
        if !output.status.success() {
            return Err(Failure::NoSystemRoute);
        }
        parse_route(&String::from_utf8_lossy(&output.stdout)).ok_or(Failure::NoSystemRoute)
    };
    let standard = get("default")?;
    let route = get(&ip.to_string())?;
    if route != standard {
        return Err(Failure::NoSystemRoute);
    }
    let output = Command::new("/sbin/ifconfig")
        .arg("-a")
        .output()
        .map_err(|_| Failure::NoSystemRoute)?;
    if !output.status.success() {
        return Err(Failure::NoSystemRoute);
    }
    let local = in_local_prefix(
        &String::from_utf8_lossy(&output.stdout),
        ip,
        &route.interface,
        source,
    )
    .ok_or(Failure::NoSystemRoute)?;
    if local || route.gateway == Some(ip) {
        return Err(Failure::Policy);
    }
    check_cancel(token, deadline)?;
    Ok(route)
}

// Read-only OS route evidence through fixed system executables. The only
// interpolated parameter is a parsed numeric IPv4 address, never CLI text.
#[cfg(windows)]
fn windows_system_root() -> Result<std::path::PathBuf, Failure> {
    let root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .ok_or(Failure::NoSystemRoute)?;
    if !root.is_absolute() {
        return Err(Failure::NoSystemRoute);
    }
    Ok(root)
}

#[cfg(windows)]
fn windows_system_path(program: &str) -> Result<std::path::PathBuf, Failure> {
    let path = windows_system_root()?.join("System32").join(program);
    netlab_project_format::validate_windows_file(&path, false)
        .map_err(|_| Failure::NoSystemRoute)?;
    Ok(path)
}

#[cfg(windows)]
fn system_default_route(
    ip: Ipv4Addr,
    source: Option<Ipv4Addr>,
    token: &AtomicBool,
    deadline: Instant,
) -> Result<SystemRoute, Failure> {
    use std::{
        os::windows::process::CommandExt,
        process::{Command, Stdio},
    };
    if !wan::public_ipv4(ip) {
        return Err(Failure::Policy);
    }
    // Strong host sending and an effective 0/0 route are mandatory. Reject
    // split/non-default routes, weak host configuration and ambiguous data.
    let script = format!(
        r#"
$ErrorActionPreference = 'Stop'
Import-Module "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules\NetTCPIP\NetTCPIP.psd1" -ErrorAction Stop
$f = @(Find-NetRoute -RemoteIPAddress '{}')
$a = @($f | Where-Object {{$_.CimClass.CimClassName -eq 'MSFT_NetIPAddress'}})
$r = @($f | Where-Object {{$_.CimClass.CimClassName -eq 'MSFT_NetRoute'}})
if ($a.Count -ne 1 -or $r.Count -ne 1 -or $a[0].InterfaceIndex -ne $r[0].InterfaceIndex -or $r[0].DestinationPrefix -ne '0.0.0.0/0') {{ exit 1 }}
$i = @(Get-NetIPInterface -InterfaceIndex $r[0].InterfaceIndex -AddressFamily IPv4)
if ($i.Count -ne 1 -or $i[0].WeakHostSend.ToString() -ne 'Disabled') {{ exit 1 }}
"ROUTE|$($r[0].InterfaceIndex)|$($a[0].IPAddress)|$($r[0].NextHop)"
Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {{
    "ADDR|$($_.InterfaceIndex)|$($_.IPAddress)|$($_.PrefixLength)"
}}
"#,
        ip
    );
    let root = windows_system_root()?;
    let mut command = Command::new(windows_system_path(
        "WindowsPowerShell/v1.0/powershell.exe",
    )?);
    command
        .env_clear()
        .env("SystemRoot", &root)
        .env("WINDIR", &root)
        .env(
            "PSModulePath",
            root.join("System32/WindowsPowerShell/v1.0/Modules"),
        )
        .creation_flags(0x0800_0000)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| Failure::NoSystemRoute)?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Failure::NoSystemRoute);
    };
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.take(32769).read_to_end(&mut bytes).map(|_| bytes)
    });
    let probe_deadline = deadline.min(Instant::now() + Duration::from_secs(3));
    let success = loop {
        match child.try_wait() {
            Ok(Some(exit)) => break exit.success(),
            Ok(None) if check_cancel(token, probe_deadline).is_ok() => {
                std::thread::sleep(Duration::from_millis(20))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    check_cancel(token, deadline)?;
    if !success {
        return Err(Failure::NoSystemRoute);
    }
    let output = reader
        .join()
        .ok()
        .and_then(Result::ok)
        .filter(|b| b.len() <= 32768 && success)
        .ok_or(Failure::NoSystemRoute)?;
    let output = std::str::from_utf8(&output).map_err(|_| Failure::NoSystemRoute)?;
    parse_windows_route(output, ip, source)
}

#[cfg(any(windows, test))]
fn parse_windows_route(
    output: &str,
    target: Ipv4Addr,
    connected: Option<Ipv4Addr>,
) -> Result<SystemRoute, Failure> {
    let mut rows = output.lines();
    let route: Vec<_> = rows
        .next()
        .ok_or(Failure::NoSystemRoute)?
        .split('|')
        .collect();
    let ["ROUTE", index, source, gateway] = route.as_slice() else {
        return Err(Failure::NoSystemRoute);
    };
    let index: u32 = index.parse().map_err(|_| Failure::NoSystemRoute)?;
    let source: Ipv4Addr = source.parse().map_err(|_| Failure::NoSystemRoute)?;
    let gateway: Ipv4Addr = gateway.parse().map_err(|_| Failure::NoSystemRoute)?;
    if index == 0
        || source.is_unspecified()
        || source.is_loopback()
        || source.is_multicast()
        || source.is_broadcast()
        || source.is_link_local()
        || gateway.is_loopback()
        || gateway.is_multicast()
        || gateway.is_broadcast()
        || connected.is_some_and(|actual| actual != source)
        || gateway == target
    {
        return Err(Failure::NoSystemRoute);
    }
    let mut source_present = false;
    for row in rows {
        let columns: Vec<_> = row.split('|').collect();
        let ["ADDR", interface, address, bits] = columns.as_slice() else {
            return Err(Failure::NoSystemRoute);
        };
        let interface: u32 = interface.parse().map_err(|_| Failure::NoSystemRoute)?;
        let address: Ipv4Addr = address.parse().map_err(|_| Failure::NoSystemRoute)?;
        let bits: u8 = bits.parse().map_err(|_| Failure::NoSystemRoute)?;
        if !(1..=32).contains(&bits) {
            return Err(Failure::NoSystemRoute);
        }
        let mask = u32::MAX << (32 - bits);
        if u32::from(target) & mask == u32::from(address) & mask {
            return Err(Failure::Policy);
        }
        source_present |= interface == index && address == source;
    }
    if !source_present {
        return Err(Failure::NoSystemRoute);
    }
    Ok(SystemRoute {
        interface: format!("if#{index}"),
        gateway: (!gateway.is_unspecified()).then_some(gateway),
        #[cfg(windows)]
        source: Some(source),
    })
}

#[cfg(test)]
#[test]
fn windows_route_evidence_rejects_local_and_ambiguous_routes() {
    let evidence = "ROUTE|7|10.5.0.2|0.0.0.0\nADDR|7|10.5.0.2|24\nADDR|9|45.1.2.3|24";
    let public = Ipv4Addr::new(8, 8, 8, 8);
    assert!(parse_windows_route(evidence, public, Some(Ipv4Addr::new(10, 5, 0, 2))).is_ok());
    assert_eq!(
        parse_windows_route(evidence, Ipv4Addr::new(45, 1, 2, 9), None),
        Err(Failure::Policy)
    );
    assert_eq!(
        parse_windows_route(evidence, public, Some(Ipv4Addr::LOCALHOST)),
        Err(Failure::NoSystemRoute)
    );
    assert!(parse_windows_route("ROUTE|7|10.5.0.2|0.0.0.0", public, None).is_err());
    assert!(parse_windows_route(&format!("{evidence}\nUNKNOWN"), public, None).is_err());
}

#[cfg(not(any(target_os = "macos", windows)))]
fn system_default_route(
    _: Ipv4Addr,
    _: Option<Ipv4Addr>,
    _: &AtomicBool,
    _: Instant,
) -> Result<SystemRoute, Failure> {
    Err(Failure::NoSystemRoute)
}

#[derive(Debug, Eq, PartialEq)]
struct SystemRoute {
    interface: String,
    gateway: Option<Ipv4Addr>,
    #[cfg(windows)]
    source: Option<Ipv4Addr>,
}

#[cfg(any(target_os = "macos", test))]
fn allowed_interface(name: &str) -> bool {
    name.len() < 16
        && ["en", "utun", "ppp"].iter().any(|prefix| {
            name.strip_prefix(prefix).is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|c| c.is_ascii_digit())
            })
        })
}

#[cfg(any(target_os = "macos", test))]
fn parse_route(output: &str) -> Option<SystemRoute> {
    let values = |key| {
        let mut rows = output
            .lines()
            .filter_map(|line| line.trim().strip_prefix(key).map(str::trim));
        let value = rows.next();
        rows.next().is_none().then_some(value)
    };
    let interface = values("interface:")??;
    let gateway = values("gateway:")?
        .map(str::parse::<Ipv4Addr>)
        .transpose()
        .ok()?;
    let flags = values("flags:")??
        .strip_prefix('<')?
        .strip_suffix('>')?
        .split(',')
        .collect::<Vec<_>>();
    // macOS point-to-point defaults commonly have neither gateway nor GATEWAY.
    if !allowed_interface(interface)
        || (interface.starts_with("en") && gateway.is_none())
        || gateway.is_some() != flags.contains(&"GATEWAY")
        || gateway.is_some_and(|ip| {
            ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast()
        })
        || !flags.contains(&"UP")
        || flags.iter().any(|flag| {
            flag.is_empty()
                || !flag
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                || matches!(
                    *flag,
                    "REJECT" | "BLACKHOLE" | "LOCAL" | "BROADCAST" | "MULTICAST"
                )
        })
    {
        return None;
    }
    Some(SystemRoute {
        interface: interface.into(),
        gateway,
        #[cfg(windows)]
        source: None,
    })
}

// Check every local prefix, including the far endpoint of /32 tunnels.
// The selected interface must have IPv4 and own the connected socket source.
#[cfg(any(target_os = "macos", test))]
fn in_local_prefix(
    output: &str,
    target: Ipv4Addr,
    interface: &str,
    source: Option<Ipv4Addr>,
) -> Option<bool> {
    let mut selected = false;
    let mut seen = false;
    for line in output.lines() {
        if !line.starts_with(char::is_whitespace) {
            selected = line
                .split_once(':')
                .is_some_and(|(name, _)| name == interface);
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.first() != Some(&"inet") {
            continue;
        }
        let addr = fields.get(1)?.parse::<Ipv4Addr>().ok()?;
        let point_to_point = fields.get(2) == Some(&"-->");
        if point_to_point && fields.get(3)?.parse::<Ipv4Addr>().ok()? == target {
            return Some(true);
        }
        if selected
            && (interface.starts_with("en") || point_to_point)
            && source.is_none_or(|ip| ip == addr)
        {
            seen = true;
        }
        let index = fields.iter().position(|&value| value == "netmask")?;
        let mask = fields.get(index + 1)?.strip_prefix("0x")?;
        let mask = u32::from_str_radix(mask, 16).ok()?;
        if mask.leading_ones() != mask.count_ones() {
            return None;
        }
        if u32::from(addr) & mask == u32::from(target) & mask {
            return Some(true);
        }
    }
    seen.then_some(false)
}

fn external_tcp(
    project: &Project,
    client: NodeId,
    permit: Permit,
    ip: Ipv4Addr,
    kind: TransportKind<'_>,
    bytes: &[u8],
    flow: &Flow<'_>,
) -> Result<(tcp::Report, bool), Failure> {
    let actual_failure = Cell::new(None);
    let partial = Cell::new(false);
    let response = |request: &[u8]| match host_exchange(ip, kind, request, flow) {
        Ok((bytes, cut)) => {
            partial.set(cut);
            Ok(bytes)
        }
        Err(reason) => {
            actual_failure.set(Some(reason));
            Err(PacketDrop::TcpTimeout)
        }
    };
    let port = match kind {
        TransportKind::Dns => 53,
        TransportKind::Http => 80,
        TransportKind::Https { .. } => 443,
    };
    let report = wan::exchange(
        project,
        permit.boundary,
        tcp::Send {
            from: tcp::Socket {
                host: Endpoint {
                    node: client,
                    port: 0,
                },
                port: NonZeroU16::new(53001).unwrap(),
            },
            destination: ip,
            port: NonZeroU16::new(port).unwrap(),
            data: bytes,
        },
        &response,
    )
    .map_err(Failure::Network)?;
    if let Some(reason) = actual_failure.get() {
        return Err(reason);
    }
    match &report.outcome {
        tcp::Outcome::Failed(reason) => Err(Failure::Virtual(*reason)),
        tcp::Outcome::Refused => Err(Failure::Refused),
        tcp::Outcome::Received(_) => Ok((report, partial.get())),
    }
}

fn execute(
    project: &Project,
    client: NodeId,
    permit: Permit,
    request: Request,
    token: &AtomicBool,
) -> Result<ResultPage, Failure> {
    let flow = Flow::new(token);
    let mut packets = 0;
    let mut nat_out = 0;
    let mut nat_in = 0;
    let mut stats = |report: &tcp::Report| {
        packets += report.trace.len();
        for counts in report.nat_hits.values() {
            nat_out += u64::from(counts.outbound);
            nat_in += u64::from(counts.inbound);
        }
    };
    let address = match &request {
        Request::Dns(address) | Request::Http { address, .. } => address,
    };
    let ip = match address {
        Address::Ip(ip) => *ip,
        Address::Name(name) => {
            let query = dns_query(name);
            let (report, partial) = external_tcp(
                project,
                client,
                permit,
                permit.resolver,
                TransportKind::Dns,
                &query,
                &flow,
            )?;
            stats(&report);
            let tcp::Outcome::Received(bytes) = report.outcome else {
                unreachable!()
            };
            if partial {
                return Err(Failure::DnsMalformed);
            }
            read_dns(&bytes, name)?
        }
    };
    let (text, partial, tls_proxy) = match request {
        Request::Dns(_) => (ip.to_string(), false, false),
        Request::Http { address, path, tls } => {
            let data = format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: CardBoard-NetLab\r\nAccept: text/plain, text/html\r\nAccept-Encoding: identity\r\nRange: bytes=0-999\r\nConnection: close\r\n\r\n",
                address.to_host()
            );
            let (report, cut) = external_tcp(
                project,
                client,
                permit,
                ip,
                if tls {
                    TransportKind::Https {
                        address: &address,
                        path: &path,
                    }
                } else {
                    TransportKind::Http
                },
                data.as_bytes(),
                &flow,
            )?;
            stats(&report);
            let tcp::Outcome::Received(bytes) = report.outcome else {
                unreachable!()
            };
            // Display only inert bounded bytes. No automatic links, assets, redirects, scripts.
            let text = String::from_utf8_lossy(&bytes)
                .chars()
                .map(|ch| {
                    if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
                        '�'
                    } else {
                        ch
                    }
                })
                .collect::<String>();
            (text, cut, tls)
        }
    };
    Ok(ResultPage {
        interface: flow
            .route
            .into_inner()
            .ok_or(Failure::NoSystemRoute)?
            .interface,
        ip,
        text,
        partial,
        tls_proxy,
        packets,
        nat_out,
        nat_in,
    })
}

fn dns_query(name: &netlab_topology::DnsName) -> Vec<u8> {
    let mut message = vec![0, 0];
    message.extend_from_slice(&DNS_ID.to_be_bytes());
    message.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.as_str().trim_end_matches('.').split('.') {
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.extend_from_slice(&[0, 0, 1, 0, 1]);
    let size = (message.len() - 2) as u16;
    message[..2].copy_from_slice(&size.to_be_bytes());
    message
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
fn dns_name(bytes: &[u8], at: &mut usize) -> Option<String> {
    let mut pos = *at;
    let mut next = None;
    let mut labels = Vec::new();
    let mut length = 0usize;
    for _ in 0..128 {
        let size = *bytes.get(pos)?;
        if size == 0 {
            *at = next.unwrap_or(pos + 1);
            return Some(labels.join("."));
        }
        if size & 0xc0 == 0xc0 {
            let pointer = ((size as usize & 0x3f) << 8) | *bytes.get(pos + 1)? as usize;
            if pointer >= pos {
                return None;
            }
            next.get_or_insert(pos + 2);
            pos = pointer;
            continue;
        }
        if size > 63 {
            return None;
        }
        let label = std::str::from_utf8(bytes.get(pos + 1..pos + 1 + size as usize)?).ok()?;
        if !label
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_')
        {
            return None;
        }
        length += label.len() + 1;
        if length > 253 {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        pos += 1 + size as usize;
    }
    None
}

fn read_dns(response: &[u8], query: &netlab_topology::DnsName) -> Result<Ipv4Addr, Failure> {
    let parse = || -> Option<Ipv4Addr> {
        let size = word(response, 0)? as usize;
        let bytes = response.get(2..)?;
        if bytes.len() != size
            || bytes.len() < 12
            || word(bytes, 0)? != DNS_ID
            || word(bytes, 2)? & 0xfa0f != 0x8000
            || word(bytes, 4)? != 1
        {
            return None;
        }
        let count = word(bytes, 6)? as usize;
        if count > 32 {
            return None;
        }
        let mut at = 12;
        let queried = dns_name(bytes, &mut at)?;
        if queried != query.as_str().trim_end_matches('.').to_ascii_lowercase()
            || word(bytes, at)? != 1
            || word(bytes, at + 2)? != 1
        {
            return None;
        }
        at += 4;
        let mut answers = Vec::new();
        let mut aliases = Vec::new();
        for _ in 0..count {
            let owner = dns_name(bytes, &mut at)?;
            let kind = word(bytes, at)?;
            let class = word(bytes, at + 2)?;
            let len = word(bytes, at + 8)? as usize;
            at += 10;
            let end = at.checked_add(len)?;
            let record = bytes.get(at..end)?;
            if kind == 1 && class == 1 && len == 4 {
                answers.push((
                    owner,
                    Ipv4Addr::new(record[0], record[1], record[2], record[3]),
                ));
            } else if kind == 5 && class == 1 {
                let mut pos = at;
                let target = dns_name(bytes, &mut pos)?;
                if pos != end {
                    return None;
                }
                aliases.push((owner, target));
            }
            at = end;
        }
        let mut name = queried;
        for _ in 0..=aliases.len() {
            if let Some(ip) = answers
                .iter()
                .filter_map(|(owner, ip)| (owner == &name && wan::public_ipv4(*ip)).then_some(*ip))
                .next()
            {
                return Some(ip);
            }
            name = aliases
                .iter()
                .find_map(|(owner, target)| (owner == &name).then_some(target.clone()))?;
        }
        None
    };
    parse().ok_or(Failure::DnsNoAddress)
}

/// Offer an atomic setup only for an entirely blank, directly connected Cloud.
/// No route, existing address or user service is silently overwritten.
fn suggested_link(
    project: &Project,
    router: NodeId,
    cloud: NodeId,
) -> Option<(Endpoint, Ipv4Addr, Ipv4Addr)> {
    use netlab_topology::{EquipmentModel, LinkState, Medium, routing::Network};
    if project.node(cloud)?.model != Some(EquipmentModel::InternetCloud)
        || project.host_ipv4(cloud, false).is_some()
        || project.host_gateway(cloud, false).is_some()
        || project.dhcp_client(cloud, false)
        || project
            .static_routes(router, false)
            .is_some_and(|table| table.iter().any(|route| route.destination.prefix() == 0))
    {
        return None;
    }
    let cloud_end = Endpoint {
        node: cloud,
        port: 0,
    };
    let (_, link) = project.link_at(cloud_end)?;
    let wan = link.ends.into_iter().find(|&end| end != cloud_end)?;
    if link.medium != Medium::Copper
        || wan.node != router
        || project.link_state(wan) != Some(LinkState::Up)
        || !project.permits_interface_ipv4(wan)
        || project.interface_ipv4(wan, false).is_some()
    {
        return None;
    }
    let mut used = Vec::new();
    for (node, device) in project.nodes() {
        if let Some(ip) = project.host_ipv4(node, false) {
            used.push(Network::containing(ip.address(), ip.prefix())?);
        }
        for (port, _) in device.ports().iter() {
            if let Some(ip) = project.interface_ipv4(Endpoint { node, port }, false) {
                used.push(Network::containing(ip.address(), ip.prefix())?);
            }
        }
        if let Some(routes) = project.static_routes(node, false) {
            used.extend(
                routes
                    .iter()
                    .filter(|r| r.destination.prefix() != 0)
                    .map(|r| r.destination),
            );
        }
    }
    for [a, b, c] in [[192, 0, 2], [198, 51, 100], [203, 0, 113]] {
        for offset in (0u8..=252).step_by(4) {
            let network = Network::new(Ipv4Addr::new(a, b, c, offset), 30)?;
            if used
                .iter()
                .any(|other| other.contains(network.address()) || network.contains(other.address()))
            {
                continue;
            }
            return Some((
                wan,
                Ipv4Addr::new(a, b, c, offset + 1),
                Ipv4Addr::new(a, b, c, offset + 2),
            ));
        }
    }
    None
}

fn configure_blank_cloud(workspace: &mut Workspace, router: NodeId, cloud: NodeId) -> bool {
    use netlab_topology::{
        HostIpv4,
        routing::{Network, Static},
    };
    let Some((wan, router_ip, cloud_ip)) = suggested_link(&workspace.topology, router, cloud)
    else {
        return false;
    };
    let before = workspace.topology.clone();
    let mut next = workspace.console_draft();
    let mut routes = next
        .static_routes(router, false)
        .cloned()
        .unwrap_or_default();
    if routes
        .put(Static {
            destination: Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap(),
            next_hop: cloud_ip,
        })
        .is_err()
        || next
            .cli_set_running_interface_ipv4(wan, Some(HostIpv4::new(router_ip, 30).unwrap()))
            .is_err()
        || next
            .cli_set_running_host_ipv4(cloud, Some(HostIpv4::new(cloud_ip, 30).unwrap()))
            .is_err()
        || next
            .cli_set_running_host_gateway(cloud, Some(router_ip))
            .is_err()
        || next.cli_set_running_static_routes(router, routes).is_err()
    {
        return false;
    }
    workspace.commit_console_draft(next);
    workspace.record_if_changed(before);
    true
}

/// Explicit permission panel for a router directly cabled to the boundary.
/// No IP or default route is silently changed by permission controls.
pub(crate) fn router_panel(
    ui: &mut egui::Ui,
    workspace: &mut Workspace,
    router: NodeId,
    locale: Locale,
) {
    ui.separator();
    ui.heading(label(
        locale,
        "WAN / Internet gateway",
        "WAN / Интернет-шлюз",
    ));
    ui.weak(label(locale,
        "Connect an Internet Cloud (or Server) directly to a WAN port. Set the router and boundary IPv4 in one subnet, boundary default gateway = router's WAN address, and add router default route via the boundary. Optional virtual NAT uses a distinct translation address.",
        "Подключите «Интернет (WAN)» или сервер напрямую к WAN-порту. Назначьте роутеру и шлюзу IPv4 одной подсети, на шлюзе укажите IP WAN-порта роутера как основной шлюз, а на роутере — маршрут по умолчанию через Internet. Для виртуального NAT используйте отдельный адрес трансляции."));
    let unconfigured: Vec<_> = workspace
        .topology
        .nodes()
        .filter_map(|(id, node)| {
            let (port, router_ip, cloud_ip) = suggested_link(&workspace.topology, router, id)?;
            Some((id, node.name.clone(), port, router_ip, cloud_ip))
        })
        .collect();
    for (cloud, name, port, router_ip, cloud_ip) in unconfigured {
        ui.group(|ui| {
            let port_name = workspace
                .topology
                .node(router)
                .and_then(|node| node.port(port.port))
                .map_or("WAN", |port| port.name);
            ui.strong(format!("{port_name} -> {name}"));
            ui.label(format!("{router_ip}/30 -> {cloud_ip}/30"));
            if ui
                .button(label(
                    locale,
                    "Configure virtual WAN addresses and default route",
                    "Настроить виртуальный WAN и маршрут по умолчанию",
                ))
                .clicked()
                && !configure_blank_cloud(workspace, router, cloud)
            {
                workspace.wan.last = Some(Err(Failure::NoBoundary));
            }
            ui.weak(label(
                locale,
                "No real Internet permission is granted by this action.",
                "Это действие не разрешает реальный выход в Интернет.",
            ));
        });
    }
    gateway_controls(ui, workspace, Some(router), locale);
}

fn gateway_controls(
    ui: &mut egui::Ui,
    workspace: &mut Workspace,
    router: Option<NodeId>,
    locale: Locale,
) {
    let tr = |en, ru| label(locale, en, ru);
    let project = &workspace.topology;
    let revision = workspace.revision;
    workspace.wan.poll(revision);
    if let Some(permit) = workspace.wan.permit {
        let name = project
            .node(permit.boundary)
            .map_or("Internet", |node| node.name.as_str());
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(
                egui::Color32::from_rgb(231, 160, 52),
                format!(
                    "{}: {name} · DNS {}",
                    tr("REAL NETWORK ENABLED", "РЕАЛЬНАЯ СЕТЬ РАЗРЕШЕНА"),
                    permit.resolver
                ),
            );
            if ui.button(tr("Disable WAN", "Отключить WAN")).clicked() {
                workspace.wan.revoke();
            }
        });
        return;
    }
    ui.weak(tr(
        "External requests are sent via this computer ONLY after you explicitly open a real URL or request DNS. The visual page action loads bounded public linked assets and redirects. The remote peer sees the computer's egress IP. HTTPS uses host-verified TLS, not simulated TLS frames. Requests follow the system default route, including VPN if active on that route. LAN, inbound connections and ICMP are blocked. Permission resets on network edits or project close.",
        "Внешние запросы отправляются через этот компьютер ТОЛЬКО при явном открытии реального URL или DNS-запросе. Визуальный режим загружает ограниченные публичные ресурсы и перенаправления. Внешний сервер увидит исходящий IP компьютера. HTTPS использует TLS с проверкой на хосте, не симуляцию TLS-кадров. Запросы идут по системному маршруту по умолчанию, в том числе через VPN, если он выбран системой для этого маршрута. LAN, входящие соединения и ICMP запрещены. Разрешение сбрасывается при изменении сети или закрытии проекта."));
    #[cfg(windows)]
    ui.weak(tr(
        "Windows requires a verifiable IPv4 system default, strong-host sending and system curl for HTTPS and visual page requests. Split VPN routes or unavailable OS evidence are blocked.",
        "Windows требует подтверждённый маршрут IPv4 по умолчанию, strong-host и системный curl для HTTPS и визуальных страниц. Раздельные маршруты VPN или недоступные данные ОС блокируются.",
    ));
    let candidates: Vec<_> = project
        .nodes()
        .filter_map(|(node, _)| wan::boundary(project, node))
        .filter(|b| router.is_none_or(|id| id == b.router.node))
        .collect();
    ui.horizontal(|ui| {
        ui.label(tr("Public DNS (TCP/53)", "Публичный DNS (TCP/53)"));
        ui.add(
            egui::TextEdit::singleline(&mut workspace.wan.resolver)
                .char_limit(15)
                .desired_width(100.0),
        );
    });
    if candidates.is_empty() {
        ui.weak(tr(
            "No configured, directly cabled WAN boundary.",
            "Нет настроенного WAN-шлюза, напрямую подключённого к роутеру.",
        ));
    }
    for boundary in candidates {
        let gateway = project
            .node(boundary.gateway.node)
            .map_or("Internet", |node| node.name.as_str());
        let router = project
            .node(boundary.router.node)
            .map_or("Router", |node| node.name.as_str());
        let port = project
            .node(boundary.router.node)
            .and_then(|node| node.port(boundary.router.port))
            .map(|descriptor| crate::port_label(true, boundary.router.port, descriptor))
            .unwrap_or_else(|| format!("port {}", boundary.router.port));
        let default = project
            .static_routes(boundary.router.node, false)
            .is_some_and(|table| {
                table.iter().any(|route| {
                    route.destination.prefix() == 0
                        && route.next_hop == boundary.gateway_ip.address()
                })
            });
        let nat = project
            .nat(boundary.router.node, false)
            .and_then(|policy| policy.side(boundary.router.port))
            == Some(netlab_topology::nat::Side::Outside);
        ui.group(|ui| {
            ui.strong(format!(
                "{router} {port} {} -> {gateway} {}/{}",
                boundary.router_ip.address(),
                boundary.gateway_ip.address(),
                boundary.gateway_ip.prefix()
            ));
            ui.label(format!(
                "0.0.0.0/0: {} · NAT: {}",
                if default {
                    tr("configured", "настроен")
                } else {
                    tr("missing", "не задан")
                },
                if nat {
                    "outside"
                } else {
                    tr("optional / off", "необязательно / выкл.")
                }
            ));
            if ui
                .add_enabled(
                    workspace.wan.job.is_none() && workspace.wan.page_job.is_none() && default,
                    egui::Button::new(tr(
                        "Allow real Internet for this session",
                        "Разрешить реальный Интернет в этом сеансе",
                    )),
                )
                .clicked()
                && let Err(error) = workspace
                    .wan
                    .enable(project, boundary.gateway.node, revision)
            {
                workspace.wan.last = Some(Err(error));
            }
        });
    }
    if let Some(Err(error)) = &workspace.wan.last {
        ui.colored_label(ui.visuals().error_fg_color, error.message(locale));
    }
}

#[derive(Default)]
pub(crate) struct Browser {
    http: String,
    dns: String,
    render: crate::web::render::RenderState,
    seen_page: Option<String>,
    page_token: Option<Arc<AtomicBool>>,
}

impl Browser {
    pub(crate) fn cancel(&mut self) {
        if let Some(token) = self.page_token.take() {
            token.store(true, Ordering::Release);
        }
        self.render.reset();
        self.seen_page = None;
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        client: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        egui::CollapsingHeader::new(tr("Real WAN • explicit requests only","Реальный WAN • только явные запросы"))
            .id_salt(("wan-browser",client.get())).show(ui,|ui|{
                gateway_controls(ui,workspace,None,locale);
                let active=workspace.wan.permit.is_some() && workspace.wan.job.is_none() && workspace.wan.page_job.is_none();
                let mut request=None;
                let mut open_page=None;
                ui.label(tr("Experimental visual GET browser: HTML, basic CSS and bounded image assets. No JavaScript, cookies, login, POST or WebSocket. A page load may fetch public linked resources and redirects through the virtual WAN.", "Экспериментальный визуальный GET-браузер: HTML, базовый CSS и ограниченные изображения. Без JavaScript, cookie, входа, POST и WebSocket. Загрузка страницы может получать публичные связанные ресурсы и перенаправления через виртуальный WAN."));
                ui.horizontal_wrapped(|ui|{
                    ui.add(egui::TextEdit::singleline(&mut self.http).char_limit(1024).desired_width(180.0).hint_text("https://example.org/"));
                    if ui.add_enabled(active,egui::Button::new(tr("Open real page + assets","Открыть реальную страницу + ресурсы"))).clicked(){
                        open_page=Some(self.http.trim().to_owned());
                    }
                    if ui.add_enabled(active,egui::Button::new(tr("Real HTTP(S) GET","Реальный HTTP(S) GET"))).clicked(){
                        request=Some(Request::http(self.http.trim()));
                    }
                });
                ui.horizontal_wrapped(|ui|{
                    ui.add(egui::TextEdit::singleline(&mut self.dns).char_limit(253).desired_width(180.0).hint_text("example.org"));
                    if ui.add_enabled(active,egui::Button::new(tr("Real DNS query","Реальный DNS-запрос"))).clicked(){
                        request=Some(Address::parse(self.dns.trim()).and_then(|address|match address {
                            Address::Name(_)=>Ok(Request::Dns(address)), _=>Err(Failure::InvalidInput)
                        }));
                    }
                });
                if let Some((owner, result))=&workspace.wan.page_last && *owner == client {
                        match result {
                            Ok(page) => {
                                let key=page.url.as_string();
                                if self.seen_page.as_ref()!=Some(&key) { self.render.reset(); self.seen_page=Some(key.clone()); }
                                ui.strong(format!("{} {} · {} · {} TCP · NAT {}/{}", tr("REAL PAGE","РЕАЛЬНАЯ СТРАНИЦА"),page.status,key,page.transactions,page.nat_out,page.nat_in));
                                ui.label(format!("{}: {} · {}",tr("System route","Системный маршрут"),page.interface,page.ip));
                                if let Some(document)=&page.document {
                                    if let Some(target)=document.show(ui,&mut self.render,locale) { open_page=Some(target); }
                                } else {
                                    ui.label(format!("{} · {} B",page.mime,page.bytes.len()));
                                    if page.mime.starts_with("text/") {
                                        ui.label(String::from_utf8_lossy(&page.bytes).as_ref());
                                    }
                                }
                            }
                            Err(error)=>{ui.colored_label(ui.visuals().error_fg_color,error.message(locale));}
                        }
                }
                if let Some(target)=open_page {
                    self.http=target.clone();
                    self.render.reset();
                    self.seen_page=None;
                    let snapshot=workspace.service_project();
                    match workspace.wan.start_page(snapshot,client,&target,workspace.revision) {
                        Ok(token)=>self.page_token=Some(token),
                        Err(error)=>workspace.wan.page_last=Some((client,Err(error))),
                    }
                }
                if let Some(job)=&workspace.wan.page_job {
                    ui.horizontal(|ui|{
                        ui.spinner();
                        ui.label(tr("Loading page and public assets through virtual WAN…","Загрузка страницы и публичных ресурсов через виртуальный WAN…"));
                        if ui.button(tr("Cancel page", "Отменить страницу")).clicked(){
                            job.cancelled.store(true,Ordering::Release);
                        }
                    });
                    ui.ctx().request_repaint_after(Duration::from_millis(100));
                }
                if let Some(request)=request {
                    let snapshot=workspace.leased_project();
                    if let Err(error)=request.and_then(|request|workspace.wan.start(snapshot,client,request,workspace.revision)){
                        workspace.wan.last=Some(Err(error));
                    }
                }
                if let Some(job)=&workspace.wan.job {
                    ui.horizontal(|ui|{
                        ui.spinner();ui.label(tr("Real WAN request in progress","Выполняется реальный запрос WAN"));
                        if ui.button(tr("Cancel","Отменить")).clicked(){
                            job.cancelled.store(true,Ordering::Release);
                            workspace.wan.last=Some(Err(Failure::Cancelled));
                        }
                    });
                    ui.ctx().request_repaint_after(Duration::from_millis(100));
                }
                match &workspace.wan.last {
                    Some(Err(error))=>{ui.colored_label(ui.visuals().error_fg_color,error.message(locale));}
                    Some(Ok(page))=>{
                        ui.strong(format!("{} · {} · {} {} · NAT {}/{}",tr("REAL RESPONSE","РЕАЛЬНЫЙ ОТВЕТ"),page.ip,page.packets,tr("virtual events","виртуальных событий"),page.nat_out,page.nat_in));
                        ui.label(format!("{} · {}", tr("System route used", "Системный маршрут запроса"), page.interface));
                        if page.tls_proxy {ui.weak(tr("Host TLS proxy (certificates verified by the host); virtual TCP/443 only, not wire TLS emulation.","TLS-прокси хоста (сертификаты проверяются хостом); виртуальный TCP/443, не эмуляция TLS-кадров."));}
                        if page.partial {ui.weak(tr("Response clipped at one virtual TCP payload; redirects and assets are not followed.","Ответ ограничен одним виртуальным TCP-сегментом; перенаправления и ресурсы не загружаются."));}
                        egui::ScrollArea::both().max_height(140.0).id_salt(("wan-output",client.get())).show(ui,|ui|{ui.monospace(&page.text);});
                    }
                    None=>{}
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn virtual_wan_wizard_avoids_address_overlap_and_never_grants_real_permission() {
        use crate::Kind;
        use netlab_topology::{Command, EquipmentModel, HostIpv4};
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let router = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::InternetCloud));
        let cloud = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let occupied = ws.selected.unwrap();
        ws.topology
            .set_running_host_ipv4(
                occupied,
                Some(HostIpv4::new("192.0.2.10".parse().unwrap(), 24).unwrap()),
            )
            .unwrap();
        assert!(ws.change(Command::Connect {
            a: Endpoint {
                node: router,
                port: 1
            },
            b: Endpoint {
                node: cloud,
                port: 0
            },
            cable: None
        }));
        assert!(configure_blank_cloud(&mut ws, router, cloud));
        let boundary = wan::boundary(&ws.topology, cloud).unwrap();
        assert_eq!(
            boundary.router_ip.address(),
            "198.51.100.1".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(
            boundary.gateway_ip.address(),
            "198.51.100.2".parse::<Ipv4Addr>().unwrap()
        );
        assert!(
            ws.topology
                .static_routes(router, false)
                .unwrap()
                .iter()
                .any(|route| route.destination.prefix() == 0
                    && route.next_hop == boundary.gateway_ip.address())
        );
        assert!(ws.wan.permit.is_none());
        assert!(ws.wan.job.is_none());
        let before = ws.topology.clone();
        assert!(!configure_blank_cloud(&mut ws, router, cloud));
        assert_eq!(ws.topology, before);
    }

    #[test]
    fn requests_cannot_use_local_or_unsafe_targets_and_tls_is_explicit() {
        for value in [
            "http://127.0.0.1",
            "http://10.0.0.1",
            "http://169.254.169.254",
            "http://user@example.org",
            "http://example.org:22",
            "http://example.org/\r\nInjected: x",
            "http://localhost",
            "http://HOST.LOCAL.",
            "https://127.0.0.01/",
            "https://0x7f.0x0.0x0.0x1/",
            "https://example.org:80/",
            "https://example.org//127.0.0.1/",
        ] {
            assert!(Request::http(value).is_err(), "{value}");
        }
        assert!(matches!(
            Request::http("https://example.org"),
            Ok(Request::Http { tls: true, .. })
        ));
        assert!(Request::http("http://example.org/").is_ok());
        assert!(Request::http("http://8.8.8.8:80/").is_ok());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn https_proxy_is_pinned_tls_only_and_cancellation_prevents_launch() {
        let ip = Ipv4Addr::new(8, 8, 8, 8);
        let address = Address::parse("example.org").unwrap();
        let route = SystemRoute {
            interface: "en0".into(),
            gateway: Some(Ipv4Addr::new(192, 168, 0, 1)),
        };
        let command = https_command(ip, &address, "/safe?q=%2F", &route).unwrap();
        assert_eq!(command.get_program(), "/usr/bin/curl");
        let args: Vec<_> = command
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        assert_eq!(args.first().copied(), Some("-q"));
        for pair in [
            ["--resolve", "example.org:443:8.8.8.8"],
            ["--url", "https://example.org/safe?q=%2F"],
            ["--interface", "if!en0"],
            ["--proto", "=https"],
            ["--proxy", ""],
            ["--noproxy", "*"],
            ["--max-time", "6"],
            ["--max-redirs", "0"],
            ["--output", "-"],
        ] {
            assert!(args.windows(2).any(|values| values == pair), "{pair:?}");
        }
        assert!(args.contains(&"--no-location") && args.contains(&"--globoff"));
        assert!(
            !args
                .iter()
                .any(|arg| matches!(*arg, "--insecure" | "-k" | "-L" | "--location" | "--netrc"))
        );
        assert!(https_command(Ipv4Addr::LOCALHOST, &address, "/", &route).is_err());
        assert!(https_command(ip, &address, "//127.0.0.1/", &route).is_err());
        assert!(https_command(ip, &Address::Ip(Ipv4Addr::new(1, 1, 1, 1)), "/", &route).is_err());
        let cancelled = AtomicBool::new(true);
        assert_eq!(
            host_exchange(
                ip,
                TransportKind::Https {
                    address: &address,
                    path: "/"
                },
                b"proxy request",
                &Flow::new(&cancelled)
            ),
            Err(Failure::Cancelled)
        );
        assert!(http_header_valid(b"HTTP/1.1 200 OK\r\n"));
        assert!(!http_header_valid(b"TLS alert"));
    }

    #[test]
    fn tunnel_defaults_and_cloned_routes_must_stay_pinned() {
        let default = "interface: utun9\nflags: <UP,DONE,CLONING,STATIC,GLOBAL>";
        let target = "interface: utun9\nflags: <UP,HOST,DONE,WASCLONED,IFSCOPE,IFREF,GLOBAL>";
        let token = AtomicBool::new(false);
        let flow = Flow::new(&token);
        let route = flow.pin(parse_route(default).unwrap()).unwrap();
        assert_eq!(route.gateway, None);
        assert_eq!(flow.pin(parse_route(target).unwrap()), Ok(route));
        for changed in [
            "interface: utun10\nflags: <UP,DONE>",
            "interface: ppp0\nflags: <UP,DONE>",
            "interface: utun9\ngateway: 10.0.0.1\nflags: <UP,GATEWAY>",
            "interface: en0\ngateway: 192.168.0.1\nflags: <UP,GATEWAY>",
        ] {
            assert_eq!(
                flow.pin(parse_route(changed).unwrap()),
                Err(Failure::NoSystemRoute)
            );
        }
        for invalid in [
            "interface: en0\nflags: <UP,DONE>",
            "interface: utun9\nflags: <UP,GATEWAY>",
            "interface: utun9\nflags: <DONE>",
            "interface: utun9\nflags: <UP,LOCAL>",
            "interface: ppp1\nflags: <UP,BLACKHOLE>",
            "interface: ppp1\ngateway: link#2\nflags: <UP,GATEWAY>",
            "interface: utun1\ninterface: en0\nflags: <UP>",
            "interface: utun1\nflags: <UP, REJECT>",
        ] {
            assert!(parse_route(invalid).is_none(), "{invalid}");
        }
        for name in [
            "utun",
            "utun-1",
            "ppp0x",
            "lo0",
            "bridge1",
            "en0:1",
            "en0.example",
        ] {
            assert!(!allowed_interface(name));
        }
    }

    #[test]
    fn point_to_point_peer_lan_and_wrong_socket_source_are_blocked() {
        let config = "en0:\n inet 9.1.1.2 netmask 0xffffff00\nutun9:\n inet 198.18.0.1 --> 8.8.8.8 netmask 0xffffffff";
        let check =
            |ip: &str, source| in_local_prefix(config, ip.parse().unwrap(), "utun9", source);
        assert_eq!(check("8.8.8.8", None), Some(true));
        assert_eq!(check("9.1.1.3", None), Some(true));
        assert_eq!(check("1.1.1.1", Some(Ipv4Addr::new(9, 1, 1, 2))), None);
        assert_eq!(
            check("1.1.1.1", Some(Ipv4Addr::new(198, 18, 0, 1))),
            Some(false)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn https_tunnel_binding_requires_an_interface_name() {
        for name in ["utun9", "ppp1"] {
            let route = parse_route(&format!("interface: {name}\nflags: <UP>")).unwrap();
            let ip = Ipv4Addr::new(1, 1, 1, 1);
            let command = https_command(ip, &Address::Ip(ip), "/", &route).unwrap();
            assert!(
                command
                    .get_args()
                    .any(|arg| arg.to_str() == Some(&format!("if!{name}")))
            );
        }
    }

    #[test]
    fn route_policy_requires_physical_gateway_and_excludes_local_subnets() {
        let en = "gateway: 192.168.0.1\ninterface: en0\nflags: <UP,GATEWAY,DONE>";
        assert_eq!(parse_route(en).unwrap().interface, "en0");
        assert!(
            parse_route("gateway: 192.168.0.1\ninterface: utun1\nflags: <UP,GATEWAY,REJECT>")
                .is_none()
        );
        assert!(parse_route("gateway: 192.168.0.1\ninterface: en0\nflags: <UP,HOST>").is_none());
        let interfaces = "en0:\n inet 203.0.113.8 netmask 0xffffff00 broadcast 203.0.113.255";
        assert_eq!(
            in_local_prefix(interfaces, "203.0.113.1".parse().unwrap(), "en0", None),
            Some(true)
        );
        assert_eq!(
            in_local_prefix(interfaces, "8.8.8.8".parse().unwrap(), "en0", None),
            Some(false)
        );
        assert_eq!(in_local_prefix("", Ipv4Addr::LOCALHOST, "en0", None), None);
    }

    #[test]
    fn actual_tcp_transport_can_roundtrip_with_test_only_loopback_peer() {
        // Production host_exchange rejects loopback before it can open a socket.
        let token = AtomicBool::new(false);
        assert_eq!(
            host_exchange(
                Ipv4Addr::LOCALHOST,
                TransportKind::Http,
                b"GET /",
                &Flow::new(&token)
            ),
            Err(Failure::Policy)
        );
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (mut server, _) = listener.accept().unwrap();
            let mut request = [0; 5];
            server.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"GET /");
            server.write_all(b"HTTP/1.0 200 OK\r\n\r\nHello").unwrap();
        });
        let mut client = TcpStream::connect_timeout(&target, CONNECT_TIMEOUT).unwrap();
        let (result, partial) = transfer(
            &mut client,
            TransportKind::Http,
            b"GET /",
            &token,
            Instant::now() + FLOW_TIMEOUT,
        )
        .unwrap();
        assert_eq!(result, b"HTTP/1.0 200 OK\r\n\r\nHello");
        assert!(!partial);
        worker.join().unwrap();
    }

    #[test]
    fn dns_answer_compression_and_special_address_filter() {
        let name = netlab_topology::DnsName::parse("example.org").unwrap();
        let query = dns_query(&name);
        let mut reply = query;
        reply[4..6].copy_from_slice(&[0x81, 0x80]);
        reply[8..10].copy_from_slice(&[0, 1]);
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 8, 8, 8, 8]);
        let size = (reply.len() - 2) as u16;
        reply[..2].copy_from_slice(&size.to_be_bytes());
        assert_eq!(read_dns(&reply, &name), Ok(Ipv4Addr::new(8, 8, 8, 8)));
        let len = reply.len();
        reply[len - 4..].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(read_dns(&reply, &name), Err(Failure::DnsNoAddress));
    }
}
