//! Bounded visual WAN GET page loader. This is intentionally not an arbitrary
//! WebView or a JavaScript engine. Every resource, DNS lookup and redirect
//! travels through the same virtual TCP/WAN boundary before host I/O.
use super::*;
use crate::web::render;
use netlab_packet_core::http::Resource;
use std::collections::{BTreeMap, BTreeSet};

const MAX_REQUESTS: usize = 24;
const MAX_PAGE_BYTES: usize = 1024 * 1024;
const MAX_REDIRECTS: usize = 4;
const PAGE_TIMEOUT: Duration = Duration::from_secs(40);

#[derive(Clone, Debug)]
pub(crate) struct WebUrl(url::Url);

impl WebUrl {
    fn validated(mut parsed: url::Url) -> Option<Self> {
        parsed.set_fragment(None);
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return None;
        }
        // Every URL including an automatic redirect or asset goes through the
        // existing strict public address, fixed ports and request-target parser.
        Request::http(parsed.as_str()).ok()?;
        Some(Self(parsed))
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        // Validate the literal authority before URL normalization (no alternate
        // numeric IP spellings, userinfo, local suffixes or nonstandard ports).
        let plain = value.split('#').next()?;
        let scheme = plain.split_once("://")?;
        let end = scheme.1.find(['/', '?']).unwrap_or(scheme.1.len());
        let authority = &scheme.1[..end];
        Request::http(&format!("{}://{authority}/", scheme.0)).ok()?;
        Self::validated(url::Url::parse(plain).ok()?)
    }

    pub(crate) fn resolve(&self, reference: &str) -> Option<Self> {
        // Whitespace/control characters and backslashes must not turn a
        // relative path into another authority in the browser URL parser.
        let reference = reference.trim();
        if reference.is_empty()
            || reference.contains('\\')
            || reference.chars().any(char::is_control)
        {
            return None;
        }
        let candidate = if reference.starts_with("https://") || reference.starts_with("http://") {
            Self::parse(reference)?
        } else if reference.starts_with("//") {
            Self::parse(&format!("{}:{reference}", self.0.scheme()))?
        } else {
            Self::validated(self.0.join(reference).ok()?)?
        };
        // Do not silently downgrade an HTTPS document or asset to plaintext.
        if self.0.scheme() == "https" && candidate.0.scheme() != "https" {
            return None;
        }
        Some(candidate)
    }

    pub(crate) fn as_string(&self) -> String {
        self.0.as_str().to_owned()
    }
}

pub(super) struct Job {
    pub(super) client: NodeId,
    pub(super) cancelled: Arc<AtomicBool>,
    pub(super) result: mpsc::Receiver<Result<Page, Failure>>,
}

pub(super) struct Page {
    pub(super) url: WebUrl,
    pub(super) status: u16,
    pub(super) mime: String,
    pub(super) bytes: Vec<u8>,
    pub(super) ip: Ipv4Addr,
    pub(super) interface: String,
    pub(super) document: Option<render::Document>,
    pub(super) transactions: usize,
    pub(super) nat_out: u64,
    pub(super) nat_in: u64,
}

impl Runtime {
    pub(super) fn start_page(
        &mut self,
        project: Project,
        client: NodeId,
        target: &str,
        revision: u64,
    ) -> Result<Arc<AtomicBool>, Failure> {
        self.poll(revision);
        let permit = self.permit.ok_or(Failure::Disabled)?;
        let url = WebUrl::parse(target).ok_or(Failure::InvalidInput)?;
        if self.job.is_some() || self.page_job.is_some() {
            return Err(Failure::Busy);
        }
        if self
            .last_start
            .is_some_and(|time| time.elapsed() < MIN_INTERVAL)
        {
            return Err(Failure::Rate);
        }
        wan::boundary(&project, permit.boundary).ok_or(Failure::NoBoundary)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let token = cancelled.clone();
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("netlab-wan-page".into())
            .spawn(move || {
                let page = Loader::new(&project, client, permit, &token).page(url);
                let _ = sender.send(page);
            })
            .map_err(|_| Failure::Transfer)?;
        self.page_job = Some(Job {
            client,
            cancelled: cancelled.clone(),
            result: receiver,
        });
        self.page_last = None;
        self.last = None;
        self.last_start = Some(Instant::now());
        Ok(cancelled)
    }
}

struct Response {
    status: u16,
    location: Option<String>,
    resource: Resource,
}

fn parse_response(bytes: Vec<u8>) -> Result<Response, Failure> {
    parse_response_depth(bytes, 0)
}
fn parse_response_depth(bytes: Vec<u8>, interim: usize) -> Result<Response, Failure> {
    let split = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or(Failure::Transfer)?;
    if split > 16 * 1024 {
        return Err(Failure::Transfer);
    }
    let head = std::str::from_utf8(&bytes[..split]).map_err(|_| Failure::Transfer)?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().ok_or(Failure::Transfer)?.splitn(3, ' ');
    if !matches!(first.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err(Failure::Transfer);
    }
    let status: u16 = first
        .next()
        .and_then(|code| code.parse().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or(Failure::Transfer)?;
    if matches!(status, 100 | 102 | 103) && interim < 4 {
        return parse_response_depth(bytes[split + 4..].to_vec(), interim + 1);
    }
    if status < 200 {
        return Err(Failure::Transfer);
    }
    let mut mime = None;
    let mut location = None;
    let mut length = None;
    let mut transfer = false;
    for line in lines {
        let (key, value) = line.split_once(':').ok_or(Failure::Transfer)?;
        let value = value.trim();
        if value.chars().any(char::is_control) {
            return Err(Failure::Transfer);
        }
        match key.to_ascii_lowercase().as_str() {
            "content-type" if mime.is_none() => {
                mime = Some(
                    value
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase(),
                )
            }
            "location" if location.is_none() && value.len() <= 1024 => {
                location = Some(value.to_owned())
            }
            "content-length" if length.is_none() => {
                length = Some(value.parse::<usize>().map_err(|_| Failure::Transfer)?)
            }
            "transfer-encoding" if !transfer && value.eq_ignore_ascii_case("chunked") => {
                transfer = true
            }
            "content-encoding" if value.eq_ignore_ascii_case("identity") => {}
            "content-length" | "transfer-encoding" | "content-type" | "location"
            | "content-encoding" => return Err(Failure::Transfer),
            _ => {}
        }
    }
    // curl decodes chunked transfer framing, not Content-Encoding. Refuse
    // conflicting lengths and compressed or clipped responses.
    let body = bytes[split + 4..].to_vec();
    if (transfer && length.is_some()) || length.is_some_and(|size| size != body.len()) {
        return Err(Failure::Transfer);
    }
    Ok(Response {
        status,
        location,
        resource: Resource {
            mime: mime
                .filter(|m| !m.is_empty() && m.len() <= 128)
                .unwrap_or_else(|| "application/octet-stream".into()),
            bytes: body,
        },
    })
}

struct Fetched {
    url: WebUrl,
    ip: Ipv4Addr,
    response: Response,
}

#[cfg(test)]
type TestGet =
    fn(Ipv4Addr, &Address, &str, bool, &Flow<'_>, Instant, usize) -> Result<Vec<u8>, Failure>;

struct Loader<'a> {
    project: &'a Project,
    client: NodeId,
    permit: Permit,
    flow: Flow<'a>,
    deadline: Instant,
    cache: BTreeMap<String, Ipv4Addr>,
    requests: usize,
    bytes: usize,
    transactions: usize,
    nat_out: u64,
    nat_in: u64,
    #[cfg(test)]
    test_get: Option<TestGet>,
}

impl<'a> Loader<'a> {
    fn new(project: &'a Project, client: NodeId, permit: Permit, cancel: &'a AtomicBool) -> Self {
        Self {
            project,
            client,
            permit,
            flow: Flow::new(cancel),
            deadline: Instant::now() + PAGE_TIMEOUT,
            cache: BTreeMap::new(),
            requests: 0,
            bytes: 0,
            transactions: 0,
            nat_out: 0,
            nat_in: 0,
            #[cfg(test)]
            test_get: None,
        }
    }

    fn record(&mut self, report: &tcp::Report) {
        self.transactions += 1;
        for counts in report.nat_hits.values() {
            self.nat_out += u64::from(counts.outbound);
            self.nat_in += u64::from(counts.inbound);
        }
    }

    fn address(&mut self, address: &Address) -> Result<Ipv4Addr, Failure> {
        check_cancel(self.flow.token, self.deadline)?;
        match address {
            Address::Ip(ip) => Ok(*ip),
            Address::Name(name) => {
                if let Some(ip) = self.cache.get(name.as_str()) {
                    return Ok(*ip);
                }
                let query = dns_query(name);
                let (report, partial) = external_tcp(
                    self.project,
                    self.client,
                    self.permit,
                    self.permit.resolver,
                    TransportKind::Dns,
                    &query,
                    &self.flow,
                )?;
                self.record(&report);
                let tcp::Outcome::Received(bytes) = report.outcome else {
                    return Err(Failure::Transfer);
                };
                if partial {
                    return Err(Failure::DnsMalformed);
                }
                let ip = read_dns(&bytes, name)?;
                // Pin each DNS answer for this page; no hostname-based connect
                // or repeated DNS rebinding can evade the numeric address check.
                if !wan::public_ipv4(ip) {
                    return Err(Failure::Policy);
                }
                self.cache.insert(name.as_str().into(), ip);
                Ok(ip)
            }
        }
    }

    fn fetch(&mut self, mut url: WebUrl) -> Result<Fetched, Failure> {
        let mut visited = BTreeSet::new();
        for _ in 0..=MAX_REDIRECTS {
            check_cancel(self.flow.token, self.deadline)?;
            if self.requests >= MAX_REQUESTS
                || self.bytes >= MAX_PAGE_BYTES
                || !visited.insert(url.as_string())
            {
                return Err(Failure::PageLimit);
            }
            self.requests += 1;
            let Request::Http { address, path, tls } = Request::http(&url.as_string())? else {
                return Err(Failure::InvalidInput);
            };
            let ip = self.address(&address)?;
            let result = self.request(ip, &address, &path, tls)?;
            self.bytes = self.bytes.saturating_add(result.len());
            if self.bytes > MAX_PAGE_BYTES {
                return Err(Failure::PageLimit);
            }
            let response = parse_response(result)?;
            if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                url = url
                    .resolve(response.location.as_deref().ok_or(Failure::Transfer)?)
                    .ok_or(Failure::Policy)?;
                continue;
            }
            if (300..400).contains(&response.status) {
                return Err(Failure::Transfer);
            }
            return Ok(Fetched { url, ip, response });
        }
        Err(Failure::PageLimit)
    }

    fn request(
        &mut self,
        ip: Ipv4Addr,
        address: &Address,
        path: &str,
        tls: bool,
    ) -> Result<Vec<u8>, Failure> {
        let host = address.to_host();
        let virtual_request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CardBoard-NetLab\r\nAccept: text/html,text/css,image/*,*/*;q=0.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        let limit = (MAX_PAGE_BYTES.saturating_sub(self.bytes)).min(tcp::MAX_STREAM_PAYLOAD);
        if limit == 0 {
            return Err(Failure::PageLimit);
        }
        let failure = Cell::new(None);
        let callback = |request: &[u8]| {
            if request != virtual_request.as_bytes() {
                failure.set(Some(Failure::Policy));
                return Err(PacketDrop::TcpTimeout);
            }
            #[cfg(test)]
            let getter = self.test_get.unwrap_or(host_page_get);
            #[cfg(not(test))]
            let getter = host_page_get;
            match getter(ip, address, path, tls, &self.flow, self.deadline, limit) {
                Ok(data) => Ok(data),
                Err(reason) => {
                    failure.set(Some(reason));
                    Err(PacketDrop::TcpTimeout)
                }
            }
        };
        let report = wan::exchange_streamed(
            self.project,
            self.permit.boundary,
            tcp::Send {
                from: tcp::Socket {
                    host: Endpoint {
                        node: self.client,
                        port: 0,
                    },
                    port: NonZeroU16::new(53001).unwrap(),
                },
                destination: ip,
                port: NonZeroU16::new(if tls { 443 } else { 80 }).unwrap(),
                data: virtual_request.as_bytes(),
            },
            &callback,
        )
        .map_err(Failure::Network)?;
        if let Some(reason) = failure.get() {
            return Err(reason);
        }
        self.record(&report);
        match report.outcome {
            tcp::Outcome::Received(data) => Ok(data),
            tcp::Outcome::Failed(reason) => Err(Failure::Virtual(reason)),
            tcp::Outcome::Refused => Err(Failure::Refused),
        }
    }

    fn page(mut self, url: WebUrl) -> Result<Page, Failure> {
        let fetched = self.fetch(url)?;
        let ip = fetched.ip;
        let status = fetched.response.status;
        let url = fetched.url;
        let resource = fetched.response.resource;
        let document = render::Document::from_real(url.clone(), &resource, |asset| {
            let before = self.transactions;
            let received = self.fetch(asset.clone()).ok()?;
            if received.response.status != 200 {
                return None;
            }
            Some((
                received.response.resource,
                self.transactions - before,
                received.url,
            ))
        });
        if self.flow.token.load(Ordering::Acquire) {
            return Err(Failure::Cancelled);
        }
        let interface = self
            .flow
            .route
            .get()
            .ok_or(Failure::NoSystemRoute)?
            .interface
            .clone();
        Ok(Page {
            url,
            status,
            mime: resource.mime,
            bytes: resource.bytes,
            ip,
            interface,
            document,
            transactions: self.transactions,
            nat_out: self.nat_out,
            nat_in: self.nat_in,
        })
    }
}

#[cfg(any(target_os = "macos", windows))]
fn host_page_get(
    ip: Ipv4Addr,
    address: &Address,
    path: &str,
    tls: bool,
    flow: &Flow<'_>,
    page_deadline: Instant,
    limit: usize,
) -> Result<Vec<u8>, Failure> {
    let deadline = page_deadline.min(Instant::now() + FLOW_TIMEOUT);
    check_cancel(flow.token, deadline)?;
    if !wan::public_ipv4(ip) {
        return Err(Failure::Policy);
    }
    let route = flow.pin(system_default_route(ip, None, flow.token, deadline)?)?;
    let command = curl_command(ip, address, path, route, tls, false)?;
    let (bytes, partial) = curl_exchange(command, ip, route, flow.token, deadline, limit)?;
    if partial {
        return Err(Failure::PageLimit);
    }
    Ok(bytes)
}

#[cfg(not(any(target_os = "macos", windows)))]
fn host_page_get(
    _: Ipv4Addr,
    _: &Address,
    _: &str,
    _: bool,
    _: &Flow<'_>,
    _: Instant,
    _: usize,
) -> Result<Vec<u8>, Failure> {
    Err(Failure::NoSystemRoute)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn url_resolution_rejects_private_local_credentials_nonstandard_ports_and_downgrade() {
        let base = WebUrl::parse("https://example.org/a/index.html").unwrap();
        assert_eq!(
            base.resolve("../style.css?x=1#ref").unwrap().as_string(),
            "https://example.org/style.css?x=1"
        );
        assert_eq!(
            base.resolve("//cdn.example.org/logo.png")
                .unwrap()
                .as_string(),
            "https://cdn.example.org/logo.png"
        );
        for bad in [
            "https://127.0.0.1/",
            "https://10.0.0.1/",
            "https://192.168.1.1/",
            "https://169.254.169.254/",
            "https://0x7f000001/",
            "https://user@example.org/",
            "https://example.org:444/",
            "http://example.org/",
            "https://foo.local/",
            "file:///etc/passwd",
            "data:text/html,test",
            "\\\\127.0.0.1\\",
        ] {
            assert!(base.resolve(bad).is_none(), "{bad}");
        }
    }
    #[test]
    fn complete_response_parser_preserves_binary_and_rejects_truncation_or_compression() {
        let mut bytes =
            b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 4\r\n\r\n".to_vec();
        bytes.extend([0, 255, 1, 2]);
        let result = parse_response(bytes).unwrap();
        assert_eq!(result.resource.bytes, vec![0, 255, 1, 2]);
        assert_eq!(result.resource.mime, "image/png");
        let redirect = parse_response(
            b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n".to_vec(),
        )
        .unwrap();
        assert_eq!(redirect.location.as_deref(), Some("/next"));
        for bad in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nx".as_slice(),
        ] {
            assert!(parse_response(bad.to_vec()).is_err());
        }
    }
    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn full_page_curl_is_pinned_bounded_and_never_redirects_or_loads_credentials() {
        #[cfg(target_os = "macos")]
        let route = SystemRoute {
            interface: "en0".into(),
            gateway: Some("192.168.1.1".parse().unwrap()),
        };
        #[cfg(windows)]
        let route = parse_windows_route(
            "ROUTE|7|10.5.0.2|0.0.0.0\nADDR|7|10.5.0.2|24",
            "8.8.8.8".parse().unwrap(),
            None,
        )
        .unwrap();
        #[cfg(target_os = "macos")]
        let binding = "if!en0";
        #[cfg(windows)]
        let binding = "10.5.0.2";
        let address = Address::parse("example.org").unwrap();
        let command = curl_command(
            "8.8.8.8".parse().unwrap(),
            &address,
            "/page?a=1",
            &route,
            true,
            false,
        )
        .unwrap();
        let args: Vec<_> = command
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        assert_eq!(args[0], "-q");
        let max = tcp::MAX_STREAM_PAYLOAD.to_string();
        for pair in [
            ["--resolve", "example.org:443:8.8.8.8"],
            ["--interface", binding],
            ["--proto", "=https"],
            ["--url", "https://example.org/page?a=1"],
            ["--max-filesize", max.as_str()],
            ["--max-redirs", "0"],
            ["--noproxy", "*"],
        ] {
            assert!(args.windows(2).any(|window| window == pair), "{pair:?}");
        }
        assert!(!args.iter().any(|arg| matches!(
            *arg,
            "--range" | "--insecure" | "--cookie" | "--netrc" | "--location" | "--proxy-user"
        )));
        assert!(curl_command(Ipv4Addr::LOCALHOST, &address, "/", &route, true, false).is_err());
        let plain = curl_command(
            "8.8.8.8".parse().unwrap(),
            &address,
            "/style.css",
            &route,
            false,
            false,
        )
        .unwrap();
        let plain_args: Vec<_> = plain.get_args().map(|arg| arg.to_str().unwrap()).collect();
        for pair in [
            ["--resolve", "example.org:80:8.8.8.8"],
            ["--interface", binding],
            ["--proto", "=http"],
        ] {
            assert!(
                plain_args.windows(2).any(|window| window == pair),
                "{pair:?}"
            );
        }
    }

    #[test]
    fn complete_visual_page_uses_real_wan_fixture_and_mocked_boundary_io_only() {
        let project = netlab_project_format::read_from(std::io::Cursor::new(include_bytes!(
            "../../../../practicals/WAN-OptIn.cnl"
        )))
        .unwrap()
        .project;
        let client = project
            .nodes()
            .find(|(_, node)| node.profile == netlab_topology::Profile::Computer)
            .unwrap()
            .0;
        let boundary = project
            .nodes()
            .find_map(|(id, _)| wan::boundary(&project, id))
            .unwrap()
            .gateway
            .node;
        let permit = Permit {
            boundary,
            resolver: "1.1.1.1".parse().unwrap(),
            revision: 0,
        };
        let token = AtomicBool::new(false);
        let mut loader = Loader::new(&project, client, permit, &token);
        loader.test_get = Some(|ip, _, path, tls, flow, _, limit| {
            assert_eq!(ip, "8.8.8.8".parse::<Ipv4Addr>().unwrap());
            assert!(tls);
            flow.pin(SystemRoute {
                interface: "test".into(),
                gateway: None,
                #[cfg(windows)]
                source: Some("10.5.0.2".parse().unwrap()),
            })?;
            let reply = |mime: &str, body: &[u8]| {
                let mut bytes = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                bytes.extend(body);
                assert!(bytes.len() <= limit);
                Ok(bytes)
            };
            match path {
                "/start"=>Ok(b"HTTP/1.1 302 Found\r\nLocation: /index.html\r\nContent-Length: 0\r\n\r\n".to_vec()),
                "/index.html"=>reply("text/html",br#"<html><head><link rel="stylesheet" href="/site.css"><script src="/never.js"></script></head><body><h1>Virtual WAN</h1><img src="/pic.png"><img src="https://127.0.0.1/private.png"></body></html>"#),
                "/site.css"=> {
                    let mut css=b"h1 { color: red } /*".to_vec();
                    css.extend(std::iter::repeat_n(b'x', 4000));
                    css.extend(b"*/");
                    reply("text/css",&css)
                }
                "/pic.png"=>reply("image/png",&[0,255,1,2]),
                _=>panic!("blocked or unrelated resource reached host callback: {path}"),
            }
        });
        let page = loader
            .page(WebUrl::parse("https://8.8.8.8/start").unwrap())
            .unwrap();
        assert_eq!(page.url.as_string(), "https://8.8.8.8/index.html");
        assert_eq!(page.status, 200);
        assert!(page.document.is_some());
        assert_eq!(page.transactions, 4);
        assert!(page.nat_out > 4 && page.nat_in > 4);
        assert_eq!(page.interface, "test");

        let mut disconnected = project.clone();
        let router = wan::boundary(&disconnected, boundary).unwrap().router.node;
        disconnected
            .set_running_static_routes(router, netlab_topology::routing::Table::default())
            .unwrap();
        let mut loader = Loader::new(&disconnected, client, permit, &token);
        loader.test_get = Some(|_, _, _, _, _, _, _| panic!("missing route invoked host callback"));
        assert!(matches!(
            loader.page(WebUrl::parse("https://8.8.8.8/").unwrap()),
            Err(Failure::Virtual(_))
        ));
    }

    #[test]
    fn permission_denial_happens_before_any_browser_worker_or_network() {
        let mut runtime = Runtime::default();
        let mut workspace = Workspace::new();
        assert!(workspace.add(crate::Kind::Pc));
        assert!(matches!(
            runtime.start_page(
                workspace.topology.clone(),
                workspace.selected.unwrap(),
                "https://example.org/",
                0
            ),
            Err(Failure::Disabled)
        ));
        assert!(runtime.page_job.is_none());
    }
}
