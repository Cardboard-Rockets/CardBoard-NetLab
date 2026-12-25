//! Offline virtual HTTP/1.1 static files. Binary bytes and large documents
//! traverse real MTU-sized TCP segments; larger resources are fetched in
//! validated HTTP byte ranges. No network or filesystem I/O in this module.
use crate::{
    DhcpSession, Drop, Endpoint, Host, Project, Tick, UdpBinding, dns, project_hosts, tcp,
};
use netlab_topology::{
    NodeId,
    http::{Config, MAX_PAGE_BYTES, Path},
};
use std::{net::Ipv4Addr, num::NonZeroU16};

const PORT: NonZeroU16 = NonZeroU16::new(80).unwrap();
const CLIENT_PORT: NonZeroU16 = NonZeroU16::new(49152).unwrap();
const CHUNK_BYTES: usize = 32 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Address {
    Ip(Ipv4Addr),
    Name(dns::Name),
}

fn parse_authority(value: &str) -> Option<Address> {
    let host = value.strip_suffix(":80").unwrap_or(value);
    host.parse()
        .ok()
        .map(Address::Ip)
        .or_else(|| dns::Name::parse(host).map(Address::Name))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Url {
    authority: String,
    address: Address,
    path: Path,
}

impl Url {
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.strip_prefix("http://").unwrap_or(value);
        let end = value.find('/').unwrap_or(value.len());
        let (authority, path) = value.split_at(end);
        Some(Self {
            authority: authority.to_owned(),
            address: parse_authority(authority)?,
            path: Path::parse(if path.is_empty() { "/" } else { path })?,
        })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn as_string(&self) -> String {
        format!("http://{}{}", self.authority, self.path.as_str())
    }

    /// Same-origin automatic resources. Relative href/src values are resolved
    /// solely in the virtual VFS, never by a host URL loader.
    pub fn resolve_relative(&self, reference: &str) -> Option<Self> {
        let reference = reference.trim();
        let reference = reference.split_once('#').map_or(reference, |(a, _)| a);
        if reference.starts_with("http://") {
            let other = Self::parse(reference)?;
            return (other.address == self.address).then_some(other);
        }
        let path = self.path.resolve_relative(reference)?;
        Some(Self {
            authority: self.authority.clone(),
            address: self.address.clone(),
            path,
        })
    }

    fn request_range(&self, offset: usize) -> Vec<u8> {
        format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nRange: bytes={}-{}\r\nConnection: close\r\n\r\n",
            self.path.as_str(),
            self.authority,
            offset,
            offset + CHUNK_BYTES - 1
        )
        .into_bytes()
    }

    #[cfg(test)]
    fn request(&self) -> Vec<u8> {
        format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.path.as_str(),
            self.authority
        )
        .into_bytes()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Dns(dns::Error),
    NxDomain,
    DnsNoData,
    DnsTruncated,
    DnsTimeout,
    Network(crate::Error),
    Refused,
    Dropped(Drop),
    InvalidResponse,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Page {
    pub status: u16,
    pub html: bool,
    pub body: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Resource {
    pub mime: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Visit {
    pub dns: Option<dns::Report>,
    pub tcp: Option<tcp::Report>,
    pub result: Result<Page, Failure>,
    /// Complete reassembled resource, including binary assets. A Page's body
    /// is retained for existing text clients; binary data is never coerced.
    pub resource: Option<Resource>,
    pub transactions: usize,
}

pub fn browse(project: &Project, client: Endpoint, url: &Url) -> Visit {
    browse_with_resolver(project, client, url, project.host_dns(client.node, false))
}

pub fn browse_with_resolver(
    project: &Project,
    client: Endpoint,
    url: &Url,
    resolver: Option<Ipv4Addr>,
) -> Visit {
    browse_cancelable(project, client, url, resolver, &|| false)
}

pub fn browse_cancelable(
    project: &Project,
    client: Endpoint,
    url: &Url,
    resolver: Option<Ipv4Addr>,
    cancelled: &dyn Fn() -> bool,
) -> Visit {
    visit(
        project,
        &project_hosts(project),
        None,
        resolver,
        client,
        url,
        cancelled,
    )
}

impl DhcpSession<'_> {
    pub fn browse(&self, client: Endpoint, url: &Url) -> Visit {
        visit(
            self.project.as_ref(),
            &self.leased_hosts(),
            Some(self),
            None,
            client,
            url,
            &|| false,
        )
    }
    pub fn refresh_http_config(
        &mut self,
        node: NodeId,
        config: Option<Config>,
    ) -> Result<(), netlab_topology::Error> {
        self.project
            .to_mut()
            .set_running_http_config(node, config.clone())?;
        for scope in &mut self.scopes {
            scope
                .project
                .to_mut()
                .set_running_http_config(node, config.clone())?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn visit(
    project: &Project,
    hosts: &[Host],
    dhcp: Option<&DhcpSession<'_>>,
    resolver: Option<Ipv4Addr>,
    client: Endpoint,
    url: &Url,
    cancelled: &dyn Fn() -> bool,
) -> Visit {
    let mut visit = Visit {
        dns: None,
        tcp: None,
        result: Err(Failure::InvalidResponse),
        resource: None,
        transactions: 0,
    };
    visit.result = (|| {
        if cancelled() {
            return Err(Failure::Cancelled);
        }
        let destination = match &url.address {
            Address::Ip(ip) => *ip,
            Address::Name(name) => {
                let binding = UdpBinding {
                    host: client,
                    port: CLIENT_PORT,
                };
                let report = if let Some(dhcp) = dhcp {
                    dhcp.resolve(binding, name, 1)
                } else {
                    let server = resolver.ok_or(Failure::Dns(dns::Error::NoLease))?;
                    dns::query_project(project, hosts, binding, server, name, 1)
                }
                .map_err(Failure::Dns)?;
                let outcome = report.outcome;
                visit.dns = Some(report);
                match outcome {
                    dns::Outcome::Address(record) => record.address,
                    dns::Outcome::NxDomain => return Err(Failure::NxDomain),
                    dns::Outcome::NoData => return Err(Failure::DnsNoData),
                    dns::Outcome::Truncated => return Err(Failure::DnsTruncated),
                    dns::Outcome::Timeout => return Err(Failure::DnsTimeout),
                }
            }
        };
        // The actual TCP SYN selects the receiving endpoint, not a global
        // first-by-IP service (duplicate isolated LANs remain independent).
        let sockets: Vec<_> = hosts
            .iter()
            .filter(|host| host.address == destination)
            .filter(|host| {
                project
                    .http_config(host.port.node, false)
                    .is_some_and(|cfg| cfg.enabled)
            })
            .map(|host| tcp::Socket {
                host: host.port,
                port: PORT,
            })
            .collect();
        let respond = |at: Endpoint, data: &[u8]| {
            project
                .http_config(at.node, false)
                .map_or_else(Vec::new, |cfg| serve(cfg, data))
        };
        let mut bytes = Vec::new();
        let mut mime = String::new();
        let mut expected_total = None;
        let mut status = 200;
        loop {
            if cancelled() {
                return Err(Failure::Cancelled);
            }
            let request = url.request_range(bytes.len());
            let report = tcp::exchange_listeners_on_network(
                project,
                hosts,
                sockets.clone(),
                &respond,
                tcp::Send {
                    from: tcp::Socket {
                        host: client,
                        port: CLIENT_PORT,
                    },
                    destination,
                    port: PORT,
                    data: &request,
                },
                dhcp.map(DhcpSession::lease_network).unwrap_or_default(),
            )
            .map_err(Failure::Network)?;
            visit.transactions += 1;
            let outcome = report.outcome.clone();
            if let Some(aggregate) = &mut visit.tcp {
                merge_report(aggregate, report);
            } else {
                visit.tcp = Some(report);
            }
            let data = match outcome {
                tcp::Outcome::Received(data) => data,
                tcp::Outcome::Refused => return Err(Failure::Refused),
                tcp::Outcome::Failed(drop) => return Err(Failure::Dropped(drop)),
            };
            let decoded = response(&data).ok_or(Failure::InvalidResponse)?;
            if decoded.status != 206 {
                if !bytes.is_empty() {
                    return Err(Failure::InvalidResponse);
                }
                status = decoded.status;
                mime = decoded.mime;
                bytes = decoded.bytes;
                break;
            }
            let range = decoded.range.ok_or(Failure::InvalidResponse)?;
            if range.start != bytes.len()
                || range.end + 1 - range.start != decoded.bytes.len()
                || range.total > MAX_PAGE_BYTES
                || range.end >= range.total
                || expected_total.is_some_and(|total| total != range.total)
                || (!mime.is_empty() && mime != decoded.mime)
            {
                return Err(Failure::InvalidResponse);
            }
            expected_total = Some(range.total);
            mime = decoded.mime;
            bytes.extend_from_slice(&decoded.bytes);
            if bytes.len() == range.total {
                break;
            }
            if decoded.bytes.is_empty() {
                return Err(Failure::InvalidResponse);
            }
        }
        let html = mime == "text/html";
        let text = if mime.starts_with("text/")
            || matches!(
                mime.as_str(),
                "application/json" | "application/javascript" | "application/xml"
            ) {
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            String::new()
        };
        visit.resource = Some(Resource { mime, bytes });
        Ok(Page {
            status,
            html,
            body: text,
        })
    })();
    visit
}

fn merge_report(report: &mut tcp::Report, next: tcp::Report) {
    let base = report.trace.last().map_or(0, |entry| entry.time.0);
    let room = crate::MAX_TRACE.saturating_sub(report.trace.len());
    report.trace_omitted = report
        .trace_omitted
        .saturating_add(next.trace_omitted)
        .saturating_add(next.trace.len().saturating_sub(room));
    report.trace_truncated = report.trace_omitted != 0;
    report
        .trace
        .extend(next.trace.into_iter().take(room).map(|mut entry| {
            entry.time = Tick(base.saturating_add(entry.time.0));
            entry
        }));
    for (endpoint, counts) in next.ports {
        let total = report.ports.entry(endpoint).or_default();
        total.frames_sent = total.frames_sent.saturating_add(counts.frames_sent);
        total.frames_received = total.frames_received.saturating_add(counts.frames_received);
        total.bytes_sent = total.bytes_sent.saturating_add(counts.bytes_sent);
        total.bytes_received = total.bytes_received.saturating_add(counts.bytes_received);
        total.frame_drops = total.frame_drops.saturating_add(counts.frame_drops);
    }
    for (key, counts) in next.acl_hits {
        let total = report.acl_hits.entry(key).or_default();
        total.permitted = total.permitted.saturating_add(counts.permitted);
        total.denied = total.denied.saturating_add(counts.denied);
        total.inspection_returns = total
            .inspection_returns
            .saturating_add(counts.inspection_returns);
    }
    for (key, counts) in next.nat_hits {
        let total = report.nat_hits.entry(key).or_default();
        total.outbound = total.outbound.saturating_add(counts.outbound);
        total.inbound = total.inbound.saturating_add(counts.inbound);
        total.unavailable = total.unavailable.saturating_add(counts.unavailable);
    }
    report.outcome = next.outcome;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Range {
    start: usize,
    end: usize,
    total: usize,
}

#[derive(Debug, Eq, PartialEq)]
struct Target {
    path: Path,
    range: Option<(usize, usize)>,
}

fn target(data: &[u8]) -> Option<Target> {
    let head = std::str::from_utf8(data).ok()?.strip_suffix("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let path = Path::parse(
        lines
            .next()?
            .strip_prefix("GET ")?
            .strip_suffix(" HTTP/1.1")?,
    )?;
    parse_authority(lines.next()?.strip_prefix("Host: ")?)?;
    let mut next = lines.next()?;
    let range = if let Some(value) = next.strip_prefix("Range: bytes=") {
        let (start, end) = value.split_once('-')?;
        let start = start.parse::<usize>().ok()?;
        let end = end.parse::<usize>().ok()?;
        if end < start || end - start >= CHUNK_BYTES || start > MAX_PAGE_BYTES {
            return None;
        }
        next = lines.next()?;
        Some((start, end))
    } else {
        None
    };
    (next == "Connection: close" && lines.next().is_none()).then_some(Target { path, range })
}

fn encode(status: &str, mime: &str, bytes: &[u8], range: Option<Range>) -> Vec<u8> {
    let mut header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(range) = range {
        header.push_str(&format!(
            "Content-Range: bytes {}-{}/{}\r\n",
            range.start, range.end, range.total
        ));
    }
    header.push_str("Connection: close\r\n\r\n");
    let mut data = header.into_bytes();
    data.extend_from_slice(bytes);
    data
}

fn serve(config: &Config, data: &[u8]) -> Vec<u8> {
    let Some(target) = target(data) else {
        return encode("400 Bad Request", "text/plain", b"Bad Request", None);
    };
    let Some(asset) = config.files.asset(&target.path) else {
        return encode("404 Not Found", "text/plain", b"Not Found", None);
    };
    let bytes = asset.bytes();
    let mime = target.path.content_type();
    if let Some((start, end)) = target.range {
        if start == 0 && bytes.len() <= end + 1 {
            return encode("200 OK", mime, bytes, None);
        }
        if start >= bytes.len() {
            return encode(
                "416 Range Not Satisfiable",
                "text/plain",
                b"Range Not Satisfiable",
                None,
            );
        }
        let end = end.min(bytes.len() - 1);
        return encode(
            "206 Partial Content",
            mime,
            &bytes[start..=end],
            Some(Range {
                start,
                end,
                total: bytes.len(),
            }),
        );
    }
    if bytes.len() > CHUNK_BYTES {
        return encode(
            "416 Range Not Satisfiable",
            "text/plain",
            b"Use bounded byte ranges",
            None,
        );
    }
    encode("200 OK", mime, bytes, None)
}

struct Decoded {
    status: u16,
    mime: String,
    bytes: Vec<u8>,
    range: Option<Range>,
}

fn response(data: &[u8]) -> Option<Decoded> {
    let split = data.windows(4).position(|part| part == b"\r\n\r\n")?;
    if split > 1024 {
        return None;
    }
    let head = std::str::from_utf8(&data[..split]).ok()?;
    let bytes = &data[split + 4..];
    let mut lines = head.split("\r\n");
    let status = match lines.next()? {
        "HTTP/1.1 200 OK" => 200,
        "HTTP/1.1 206 Partial Content" => 206,
        "HTTP/1.1 404 Not Found" => 404,
        "HTTP/1.1 400 Bad Request" => 400,
        "HTTP/1.1 416 Range Not Satisfiable" => 416,
        _ => return None,
    };
    let mime = lines.next()?.strip_prefix("Content-Type: ")?;
    if mime.len() > 64
        || !mime
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'-' | b'+' | b'.'))
    {
        return None;
    }
    let len = lines
        .next()?
        .strip_prefix("Content-Length: ")?
        .parse::<usize>()
        .ok()?;
    if len != bytes.len() || len > CHUNK_BYTES {
        return None;
    }
    let mut next = lines.next()?;
    let range = if status == 206 {
        let value = next.strip_prefix("Content-Range: bytes ")?;
        let (start_end, total) = value.split_once('/')?;
        let (start, end) = start_end.split_once('-')?;
        let range = Range {
            start: start.parse().ok()?,
            end: end.parse().ok()?,
            total: total.parse().ok()?,
        };
        if range.end < range.start
            || range.end >= range.total
            || range.total > MAX_PAGE_BYTES
            || range.end - range.start + 1 != len
        {
            return None;
        }
        next = lines.next()?;
        Some(range)
    } else {
        None
    };
    (next == "Connection: close" && lines.next().is_none()).then_some(Decoded {
        status,
        mime: mime.into(),
        bytes: bytes.to_vec(),
        range,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_bounded_local_http_urls() {
        for value in [
            "https://lab.test",
            "file:///etc/hosts",
            "http://u@lab.test",
            "lab.test:8080",
            "lab.test/../a",
            "lab.test/a?b",
            "lab.test/a#b",
            "http://a\r\nHost: b/",
            "",
        ] {
            assert!(Url::parse(value).is_none(), "{value}");
        }
        let url = Url::parse("http://lab.test:80").unwrap();
        assert_eq!(target(&url.request()).unwrap().path.as_str(), "/");
        assert_eq!(target(b"GET / HTTP/1.1\r\nHost: lab.test\r\nHost: other.test\r\nConnection: close\r\n\r\n"),None);
        let base = Url::parse("http://lab.test/pages/index.html").unwrap();
        assert_eq!(
            base.resolve_relative("../assets/img.png")
                .unwrap()
                .as_string(),
            "http://lab.test/assets/img.png"
        );
        for bad in [
            "https://real.example",
            "http://other.test/x",
            "file:///etc/hosts",
            "../../outside",
            "//other.test/x",
        ] {
            assert!(base.resolve_relative(bad).is_none());
        }
    }

    #[test]
    fn response_validates_binary_content_length_mime_and_range() {
        let mut config = Config::default();
        config
            .files
            .put(Path::parse("/index.html").unwrap(), "Привет".into())
            .unwrap();
        let data = serve(&config, &Url::parse("lab.test").unwrap().request());
        let page = response(&data).unwrap();
        assert_eq!(page.status, 200);
        assert_eq!(page.mime, "text/html");
        assert_eq!(page.bytes, "Привет".as_bytes());
        assert!(response(&data[..data.len() - 2]).is_none());
        assert_eq!(
            response(&serve(
                &config,
                &Url::parse("lab.test/missing").unwrap().request()
            ))
            .unwrap()
            .status,
            404
        );
        assert_eq!(
            response(&serve(&config, b"GET / HTTP/1.1\r\n\r\n"))
                .unwrap()
                .status,
            400
        );
        let raw = (0..CHUNK_BYTES + 10)
            .map(|n| (n % 256) as u8)
            .collect::<Vec<_>>();
        let image = Url::parse("lab.test/image.png").unwrap();
        config
            .files
            .put_bytes(image.path.clone(), raw.clone())
            .unwrap();
        let first = response(&serve(&config, &image.request_range(0))).unwrap();
        assert_eq!(first.status, 206);
        assert_eq!(first.mime, "image/png");
        assert_eq!(first.bytes, raw[..CHUNK_BYTES]);
        let second = response(&serve(&config, &image.request_range(CHUNK_BYTES))).unwrap();
        assert_eq!(second.bytes, raw[CHUNK_BYTES..]);
        assert_eq!(
            second.range,
            Some(Range {
                start: CHUNK_BYTES,
                end: raw.len() - 1,
                total: raw.len()
            })
        );
    }

    #[test]
    fn actual_tcp_stream_and_range_transfer_multiple_files() {
        use netlab_topology::HostIpv4;
        use netlab_topology::{Applied, Command, Position, Profile};
        let mut project = Project::default();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            node
        };
        let client = Host {
            port: Endpoint {
                node: add(Profile::Computer, "Client"),
                port: 0,
            },
            address: Ipv4Addr::new(192, 168, 0, 10),
            prefix: 24,
        };
        let server = Host {
            port: Endpoint {
                node: add(Profile::Server, "HTTP"),
                port: 0,
            },
            address: Ipv4Addr::new(192, 168, 0, 20),
            prefix: 24,
        };
        project
            .apply(Command::Connect {
                a: client.port,
                b: server.port,
                cable: None,
            })
            .unwrap();
        for host in [client, server] {
            project
                .set_running_host_ipv4(
                    host.port.node,
                    Some(HostIpv4::new(host.address, host.prefix).unwrap()),
                )
                .unwrap();
        }
        let mut config = Config {
            enabled: true,
            ..Default::default()
        };
        let html = "<html><head><link rel='stylesheet' href='style.css'></head><body><img src='img.png'></body></html>";
        let css = "body { color: red; }";
        let image = (0..CHUNK_BYTES + 1234)
            .map(|n| (n % 251) as u8)
            .collect::<Vec<_>>();
        for (path, text) in [("/index.html", html), ("/style.css", css)] {
            config
                .files
                .put(Path::parse(path).unwrap(), text.into())
                .unwrap();
        }
        config
            .files
            .put_bytes(Path::parse("/img.png").unwrap(), image.clone())
            .unwrap();
        project
            .set_running_http_config(server.port.node, Some(config))
            .unwrap();
        let home = Url::parse(&format!("http://{}/", server.address)).unwrap();
        for (url, expected, mime) in [
            (home.clone(), html.as_bytes(), "text/html"),
            (
                home.resolve_relative("style.css").unwrap(),
                css.as_bytes(),
                "text/css",
            ),
            (
                home.resolve_relative("img.png").unwrap(),
                image.as_slice(),
                "image/png",
            ),
        ] {
            let visit = browse(&project, client.port, &url);
            assert_eq!(visit.result.unwrap().status, 200);
            let resource = visit.resource.unwrap();
            assert_eq!(resource.mime, mime);
            assert_eq!(resource.bytes, expected);
            assert!(visit.tcp.unwrap().ports[&client.port].bytes_received > expected.len() as u64);
            if mime == "image/png" {
                assert_eq!(visit.transactions, 2);
            }
        }
        let cancelled = browse_cancelable(&project, client.port, &home, None, &|| true);
        assert_eq!(cancelled.result, Err(Failure::Cancelled));
        assert!(cancelled.tcp.is_none());
    }
}
