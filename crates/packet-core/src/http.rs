//! Bounded virtual HTTP/1.1 subset. Origin-form and framing follow
//! https://www.rfc-editor.org/rfc/rfc9112.html. No network or filesystem I/O.
use crate::{DhcpSession, Drop, Endpoint, Host, Project, UdpBinding, dns, project_hosts, tcp};
use netlab_topology::{
    NodeId,
    http::{Config, Path},
};
use std::{net::Ipv4Addr, num::NonZeroU16};

const PORT: NonZeroU16 = NonZeroU16::new(80).unwrap();
const CLIENT_PORT: NonZeroU16 = NonZeroU16::new(49152).unwrap();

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
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Page {
    pub status: u16,
    pub html: bool,
    pub body: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Visit {
    pub dns: Option<dns::Report>,
    pub tcp: Option<tcp::Report>,
    pub result: Result<Page, Failure>,
}

pub fn browse(project: &Project, client: Endpoint, url: &Url) -> Visit {
    browse_with_resolver(project, client, url, project.host_dns(client.node, false))
}

/// Browser entry point for a disposable network snapshot and its effective
/// resolver (static setting or a DHCP option). Both DNS and HTTP still
/// traverse the virtual packet engine; no host resolver or HTTP access.
pub fn browse_with_resolver(
    project: &Project,
    client: Endpoint,
    url: &Url,
    resolver: Option<Ipv4Addr>,
) -> Visit {
    visit(
        project,
        &project_hosts(project),
        None,
        resolver,
        client,
        url,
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
        )
    }

    /// Refresh only one typed HTTP setting. Topology, DHCP and DNS cannot
    /// be changed through this API, so acknowledged leases remain valid.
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

fn visit(
    project: &Project,
    hosts: &[Host],
    dhcp: Option<&DhcpSession<'_>>,
    resolver: Option<Ipv4Addr>,
    client: Endpoint,
    url: &Url,
) -> Visit {
    let mut visit = Visit {
        dns: None,
        tcp: None,
        result: Err(Failure::InvalidResponse),
    };
    visit.result = (|| {
        let destination = match &url.address {
            Address::Ip(ip) => *ip,
            Address::Name(name) => {
                let client = UdpBinding {
                    host: client,
                    port: CLIENT_PORT,
                };
                let report = if let Some(dhcp) = dhcp {
                    dhcp.resolve(client, name, 1)
                } else {
                    let server = resolver.ok_or(Failure::Dns(dns::Error::NoLease))?;
                    dns::query_project(project, hosts, client, server, name, 1)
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
        let service = hosts
            .iter()
            .find(|host| host.address == destination)
            .and_then(|host| {
                let config = project.http_config(host.port.node, false)?;
                config.enabled.then_some((host.port, config))
            });
        let respond =
            |data: &[u8]| service.map_or_else(Vec::new, |(_, config)| serve(config, data));
        let report = tcp::exchange_on_network(
            project,
            hosts,
            service.map(|(host, _)| tcp::Listener {
                socket: tcp::Socket { host, port: PORT },
                respond: &respond,
            }),
            tcp::Send {
                from: tcp::Socket {
                    host: client,
                    port: CLIENT_PORT,
                },
                destination,
                port: PORT,
                data: &url.request(),
            },
            dhcp.map(DhcpSession::lease_network).unwrap_or_default(),
        )
        .map_err(Failure::Network)?;
        let result = match &report.outcome {
            tcp::Outcome::Received(body) => response(body).ok_or(Failure::InvalidResponse),
            tcp::Outcome::Refused => Err(Failure::Refused),
            tcp::Outcome::Failed(drop) => Err(Failure::Dropped(*drop)),
        };
        visit.tcp = Some(report);
        result
    })();
    visit
}

fn target(data: &[u8]) -> Option<Path> {
    let head = std::str::from_utf8(data).ok()?.strip_suffix("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let path = Path::parse(
        lines
            .next()?
            .strip_prefix("GET ")?
            .strip_suffix(" HTTP/1.1")?,
    )?;
    parse_authority(lines.next()?.strip_prefix("Host: ")?)?;
    (lines.next() == Some("Connection: close") && lines.next().is_none()).then_some(path)
}

fn serve(config: &Config, data: &[u8]) -> Vec<u8> {
    let (status, html, body) = match target(data) {
        Some(path) => config
            .files
            .get(&path)
            .map_or(("404 Not Found", false, "Not Found"), |body| {
                ("200 OK", path.as_str() == "/" || path.is_html(), body)
            }),
        None => ("400 Bad Request", false, "Bad Request"),
    };
    let mime = if html { "text/html" } else { "text/plain" };
    format!("HTTP/1.1 {status}\r\nContent-Type: {mime}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

fn response(data: &[u8]) -> Option<Page> {
    let (head, body) = std::str::from_utf8(data).ok()?.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let status = match lines.next()? {
        "HTTP/1.1 200 OK" => 200,
        "HTTP/1.1 404 Not Found" => 404,
        "HTTP/1.1 400 Bad Request" => 400,
        _ => return None,
    };
    let html = match lines.next()? {
        "Content-Type: text/html; charset=utf-8" => true,
        "Content-Type: text/plain; charset=utf-8" => false,
        _ => return None,
    };
    let len = lines
        .next()?
        .strip_prefix("Content-Length: ")?
        .parse::<usize>()
        .ok()?;
    (body.len() == len
        && len <= netlab_topology::http::MAX_PAGE_BYTES
        && lines.next() == Some("Connection: close")
        && lines.next().is_none())
    .then(|| Page {
        status,
        html,
        body: body.into(),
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
        assert_eq!(target(&url.request()).unwrap().as_str(), "/");
        assert_eq!(target(b"GET / HTTP/1.1\r\nHost: lab.test\r\nHost: other.test\r\nConnection: close\r\n\r\n"), None);
    }

    #[test]
    fn response_validates_utf8_byte_length_and_status() {
        let mut config = Config::default();
        config
            .files
            .put(Path::parse("/index.html").unwrap(), "Привет".into())
            .unwrap();
        let data = serve(&config, &Url::parse("lab.test").unwrap().request());
        let page = response(&data).unwrap();
        assert_eq!(
            page,
            Page {
                status: 200,
                html: true,
                body: "Привет".into()
            }
        );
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
    }
}
