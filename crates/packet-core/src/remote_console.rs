//! Volatile state for a read-only, offline administration lesson.
//! Uses a virtual path for admission; never implements SSH/Telnet wire protocols.
use super::{Host, TICKS_PER_SECOND, aaa, tcp};
use netlab_simulation_core::Tick;
use netlab_topology::{Endpoint, HostIpv4, Medium, Profile, Project, remote_console};
use std::{collections::BTreeMap, num::NonZeroU16};

// Conventional virtual TCP ports allow ACL/firewall exercises. The
// exchanged records below are NetLab teaching messages, not wire SSH/Telnet.
const CLIENT_PORT: NonZeroU16 = NonZeroU16::new(50_123).unwrap();
const INTRO: &[u8] = b"CNL lesson request";
const ACCEPTED: &[u8] = b"CNL lesson accepted";
const VIEW: &[u8] = b"CNL view settings";

pub const MAX_SESSIONS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lesson {
    Ssh,
    Telnet,
}

impl Lesson {
    fn port(self) -> NonZeroU16 {
        NonZeroU16::new(match self {
            Self::Ssh => 22,
            Self::Telnet => 23,
        })
        .unwrap()
    }

    fn matches(self, profile: remote_console::Profile) -> bool {
        use remote_console::Profile::{EitherExercise, SshExercise, TelnetExercise};
        matches!(
            (self, profile),
            (_, EitherExercise) | (Self::Ssh, SshExercise) | (Self::Telnet, TelnetExercise)
        )
    }
}

/// A handle is scoped to its table and the workspace revision it belongs to.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Handle {
    revision: u64,
    sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub origin: Endpoint,
    pub target: Endpoint,
    pub lesson: Lesson,
    pub principal: aaa::Principal,
    pub proof: aaa::ExampleProof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Problem {
    InvalidOrigin,
    EndpointUnavailable,
    LessonDisabled,
    RouterTransportPending,
    StaticIpv4Required(Endpoint),
    SimulatedNetwork(crate::Error),
    PathUnavailable(crate::Drop),
    Refused,
    Denied(aaa::Reason),
    Busy,
    Capacity,
    NoSuchSession,
    Time,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    View,
    Disconnect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply<'a> {
    Device {
        label: &'a str,
        hostname: Option<&'a str>,
        interface: &'static str,
        ipv4: Option<HostIpv4>,
    },
    Disconnected,
}

struct Active {
    origin: Endpoint,
    target: Endpoint,
    lesson: Lesson,
    idle_ticks: u64,
    expires: Tick,
}

/// Holds an immutable snapshot: drop this table when reopening/editing the
/// workspace (including power, policy, or topology changes). Never serialize it.
pub struct Sessions {
    project: Project,
    revision: u64,
    sequence: u64,
    now: Tick,
    active: BTreeMap<Handle, Active>,
}

impl Sessions {
    pub fn new(project: Project, revision: u64, now: Tick) -> Self {
        Self {
            project,
            revision,
            sequence: 0,
            now,
            active: BTreeMap::new(),
        }
    }

    pub fn advance(&mut self, now: Tick) -> Result<(), Problem> {
        if now < self.now {
            return Err(Problem::Time);
        }
        self.now = now;
        self.active.retain(|_, session| now < session.expires);
        Ok(())
    }

    /// Change the lesson clock explicitly. No wall clock participates.
    pub fn elapse_seconds(&mut self, seconds: u16) -> Result<(), Problem> {
        let offset = u64::from(seconds) * TICKS_PER_SECOND;
        self.advance(Tick(self.now.0.checked_add(offset).ok_or(Problem::Time)?))
    }

    pub fn time(&self) -> Tick {
        self.now
    }

    /// Whole seconds left, rounded up, without refreshing the idle deadline.
    pub fn remaining_seconds(&self, origin: Endpoint, handle: Handle) -> Option<u16> {
        let active = self
            .active
            .get(&handle)
            .filter(|active| active.origin == origin)?;
        u16::try_from(
            active
                .expires
                .0
                .saturating_sub(self.now.0)
                .div_ceil(TICKS_PER_SECOND),
        )
        .ok()
    }

    /// A fixed request and acknowledgment must traverse the in-project TCP
    /// model before a session opens. Static IPv4 virtual PC → Server only.
    /// This is not an SSH/Telnet exchange, nor is the abstract proof put on the wire.
    pub fn connect(&mut self, request: Request, now: Tick) -> Result<Handle, Problem> {
        let (idle_ticks, expires) = self.prepare(request, now)?;
        self.exchange_record(
            request.origin,
            request.target,
            request.lesson,
            INTRO,
            ACCEPTED,
        )?;
        self.admit(request, idle_ticks, expires)
    }

    fn exchange_record(
        &self,
        origin: Endpoint,
        target: Endpoint,
        lesson: Lesson,
        request: &[u8],
        response: &[u8],
    ) -> Result<(), Problem> {
        let get_host = |port: Endpoint| -> Result<Host, Problem> {
            let ip = self
                .project
                .host_ipv4(port.node, false)
                .ok_or(Problem::StaticIpv4Required(port))?;
            Ok(Host {
                port,
                address: ip.address(),
                prefix: ip.prefix(),
            })
        };
        let origin = get_host(origin)?;
        let target = get_host(target)?;
        let port = lesson.port();
        let hosts = crate::project_hosts(&self.project);
        let report = tcp::exchange(
            &self.project,
            &hosts,
            Some(tcp::Listener {
                socket: tcp::Socket {
                    host: target.port,
                    port,
                },
                respond: &|record| {
                    if record == request {
                        response.to_vec()
                    } else {
                        Vec::new()
                    }
                },
            }),
            tcp::Send {
                from: tcp::Socket {
                    host: origin.port,
                    port: CLIENT_PORT,
                },
                destination: target.address,
                port,
                data: request,
            },
        )
        .map_err(Problem::SimulatedNetwork)?;
        match report.outcome {
            tcp::Outcome::Received(reply) if reply == response => Ok(()),
            tcp::Outcome::Failed(cause) => Err(Problem::PathUnavailable(cause)),
            tcp::Outcome::Refused | tcp::Outcome::Received(_) => Err(Problem::Refused),
        }
    }

    /// Deliver the bounded settings view through the virtual network at the
    /// selected lesson port before refreshing the session's idle deadline.
    pub fn exchange_view(
        &mut self,
        origin: Endpoint,
        handle: Handle,
        now: Tick,
    ) -> Result<Reply<'_>, Problem> {
        self.advance(now)?;
        let active = self
            .active
            .get(&handle)
            .filter(|session| session.origin == origin)
            .ok_or(Problem::NoSuchSession)?;
        let target = active.target;
        let node = self
            .project
            .node(target.node)
            .ok_or(Problem::EndpointUnavailable)?;
        let interface = node.port(target.port).ok_or(Problem::EndpointUnavailable)?;
        let ip = self
            .project
            .host_ipv4(target.node, false)
            .ok_or(Problem::StaticIpv4Required(target))?;
        let payload = format!(
            "{}\n{}\n{}\n{}/{}",
            node.name,
            self.project
                .device_hostname(target.node, false)
                .unwrap_or("-"),
            interface.name,
            ip.address(),
            ip.prefix()
        )
        .into_bytes();
        self.exchange_record(origin, target, active.lesson, VIEW, &payload)?;
        self.act(origin, handle, Action::View, now)
    }

    #[cfg(test)]
    fn begin(&mut self, request: Request, now: Tick) -> Result<Handle, Problem> {
        let (idle_ticks, expires) = self.prepare(request, now)?;
        self.admit(request, idle_ticks, expires)
    }

    fn prepare(&mut self, request: Request, now: Tick) -> Result<(u64, Tick), Problem> {
        self.advance(now)?;
        if request.origin.port != 0
            || self.project.powered(request.origin.node) != Some(true)
            || self
                .project
                .node(request.origin.node)
                .is_none_or(|node| node.profile != Profile::Computer)
        {
            return Err(Problem::InvalidOrigin);
        }
        if self.project.powered(request.target.node) != Some(true)
            || self.project.node(request.target.node).is_none_or(|node| {
                !matches!(node.profile, Profile::Server | Profile::Router)
                    || node
                        .port(request.target.port)
                        .is_none_or(|port| port.medium != Medium::Copper)
            })
        {
            return Err(Problem::EndpointUnavailable);
        }
        let config = self
            .project
            .remote_console(request.target.node, false)
            .filter(|config| {
                config.interface() == request.target.port
                    && request.lesson.matches(config.profile())
            })
            .ok_or(Problem::LessonDisabled)?;
        if self
            .project
            .node(request.target.node)
            .is_some_and(|n| n.profile == Profile::Router)
        {
            return Err(Problem::RouterTransportPending);
        }
        let policy = self
            .project
            .aaa_config(request.target.node, false)
            .map(aaa::Policy::from)
            .unwrap_or_default();
        let decision = policy.decide(aaa::Request {
            service: aaa::Service::DeviceAdministration,
            principal: request.principal,
            example_proof: request.proof,
            operation: aaa::Operation::ViewVirtualSettings,
        });
        if !decision.allows() {
            return Err(Problem::Denied(decision.reason));
        }
        if self.active.values().any(|running| {
            running.origin == request.origin || running.target.node == request.target.node
        }) {
            return Err(Problem::Busy);
        }
        if self.active.len() >= MAX_SESSIONS {
            return Err(Problem::Capacity);
        }
        let idle_ticks = u64::from(config.idle_seconds()) * TICKS_PER_SECOND;
        let expires = Tick(now.0.checked_add(idle_ticks).ok_or(Problem::Time)?);
        Ok((idle_ticks, expires))
    }

    fn admit(
        &mut self,
        request: Request,
        idle_ticks: u64,
        expires: Tick,
    ) -> Result<Handle, Problem> {
        self.sequence = self.sequence.checked_add(1).ok_or(Problem::Capacity)?;
        let handle = Handle {
            revision: self.revision,
            sequence: self.sequence,
        };
        self.active.insert(
            handle,
            Active {
                origin: request.origin,
                target: request.target,
                lesson: request.lesson,
                idle_ticks,
                expires,
            },
        );
        Ok(handle)
    }

    pub fn act(
        &mut self,
        origin: Endpoint,
        handle: Handle,
        action: Action,
        now: Tick,
    ) -> Result<Reply<'_>, Problem> {
        self.advance(now)?;
        let session = self
            .active
            .get_mut(&handle)
            .filter(|session| session.origin == origin)
            .ok_or(Problem::NoSuchSession)?;
        if action == Action::Disconnect {
            self.active.remove(&handle);
            return Ok(Reply::Disconnected);
        }
        let target = session.target;
        let node = self
            .project
            .node(target.node)
            .ok_or(Problem::EndpointUnavailable)?;
        let port = node.port(target.port).ok_or(Problem::EndpointUnavailable)?;
        session.expires = Tick(now.0.checked_add(session.idle_ticks).ok_or(Problem::Time)?);
        let ipv4 = self.project.host_ipv4(target.node, false);
        Ok(Reply::Device {
            label: &node.name,
            hostname: self.project.device_hostname(target.node, false),
            interface: port.name,
            ipv4,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position};

    const ON: netlab_topology::aaa::Config = netlab_topology::aaa::Config {
        network_enabled: false,
        administration_enabled: true,
    };
    const IDLE: u64 = 5 * TICKS_PER_SECOND;

    fn endpoint(project: &mut Project, profile: Profile, name: &str) -> Endpoint {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 100, y: 100 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        Endpoint { node, port: 0 }
    }

    fn lesson(project: &mut Project, profile: Profile) -> Request {
        let origin = endpoint(project, Profile::Computer, "Practice PC");
        let target = endpoint(project, profile, "Practice device");
        project
            .set_running_remote_console(
                target.node,
                remote_console::Config::new(0, remote_console::Profile::SshExercise, 5),
            )
            .unwrap();
        if profile == Profile::Server {
            project
                .set_running_aaa_config(target.node, Some(ON))
                .unwrap();
        }
        Request {
            origin,
            target,
            lesson: Lesson::Ssh,
            principal: aaa::Principal::LabStudent,
            proof: aaa::ExampleProof::Matching,
        }
    }

    #[test]
    fn typed_view_refreshes_idle_and_quit_cannot_be_reused() {
        let mut p = Project::default();
        let r = lesson(&mut p, Profile::Server);
        let addr = HostIpv4::new([192, 0, 2, 1].into(), 24).unwrap();
        p.set_running_host_ipv4(r.target.node, Some(addr)).unwrap();
        let before = p.clone();
        let mut s = Sessions::new(p.clone(), 1, Tick(0));
        let id = s.begin(r, Tick(0)).unwrap();
        assert_eq!(
            s.act(r.origin, id, Action::View, Tick(IDLE - 1)),
            Ok(Reply::Device {
                label: "Practice device",
                hostname: None,
                interface: p.node(r.target.node).unwrap().port(0).unwrap().name,
                ipv4: Some(addr)
            })
        );
        assert_eq!(
            s.act(r.origin, id, Action::Disconnect, Tick(IDLE)),
            Ok(Reply::Disconnected)
        );
        let next = s.begin(r, Tick(IDLE)).unwrap();
        assert_ne!(id, next);
        assert_eq!(
            s.act(r.origin, id, Action::View, Tick(IDLE)),
            Err(Problem::NoSuchSession)
        );
        let mut replacement = Sessions::new(p.clone(), 2, Tick(0));
        replacement.begin(r, Tick(0)).unwrap();
        assert_eq!(
            replacement.act(r.origin, id, Action::View, Tick(0)),
            Err(Problem::NoSuchSession)
        );
        assert_eq!(p, before);
    }

    #[test]
    fn authorization_and_exact_lesson_are_enforced_before_opening() {
        let mut p = Project::default();
        let r = lesson(&mut p, Profile::Server);
        let mut disabled = p.clone();
        disabled
            .set_running_aaa_config(r.target.node, None)
            .unwrap();
        let mut off = Sessions::new(disabled, 1, Tick(0));
        assert_eq!(
            off.begin(r, Tick(0)),
            Err(Problem::Denied(aaa::Reason::ServiceOff))
        );
        let mut s = Sessions::new(p.clone(), 1, Tick(0));
        for (request, expected) in [
            (
                Request {
                    principal: aaa::Principal::Visitor,
                    ..r
                },
                Problem::Denied(aaa::Reason::UnrecognizedPrincipal),
            ),
            (
                Request {
                    proof: aaa::ExampleProof::Incorrect,
                    ..r
                },
                Problem::Denied(aaa::Reason::IncorrectExampleProof),
            ),
            (
                Request {
                    lesson: Lesson::Telnet,
                    ..r
                },
                Problem::LessonDisabled,
            ),
            (
                Request {
                    origin: r.target,
                    ..r
                },
                Problem::InvalidOrigin,
            ),
        ] {
            assert_eq!(s.begin(request, Tick(0)), Err(expected));
        }
        let id = s.begin(r, Tick(0)).unwrap();
        assert_eq!(
            s.act(r.target, id, Action::View, Tick(IDLE - 1)),
            Err(Problem::NoSuchSession)
        );
        assert_eq!(
            s.act(r.origin, id, Action::View, Tick(IDLE)),
            Err(Problem::NoSuchSession)
        );
        assert_eq!(s.begin(r, Tick(IDLE - 1)), Err(Problem::Time));
        p.set_power(r.target.node, false).unwrap();
        assert_eq!(
            Sessions::new(p.clone(), 2, Tick(0)).begin(r, Tick(0)),
            Err(Problem::EndpointUnavailable)
        );
    }

    #[test]
    fn virtual_tcp_admission_follows_bidirectional_routing() {
        let mut p = Project::default();
        let r = lesson(&mut p, Profile::Server);
        let mut empty = Sessions::new(p.clone(), 1, Tick(0));
        assert_eq!(
            empty.connect(r, Tick(0)),
            Err(Problem::StaticIpv4Required(r.origin))
        );
        let router = endpoint(&mut p, Profile::Router, "Transit");
        let far = Endpoint { port: 1, ..router };
        for (host, gateway, addr, gw) in [
            (r.origin, router, [192, 0, 2, 2], [192, 0, 2, 1]),
            (r.target, far, [198, 51, 100, 2], [198, 51, 100, 1]),
        ] {
            p.apply(Command::Connect {
                a: host,
                b: gateway,
                cable: None,
            })
            .unwrap();
            p.set_running_host_ipv4(host.node, HostIpv4::new(addr.into(), 24).ok())
                .unwrap();
            p.set_running_host_gateway(host.node, Some(gw.into()))
                .unwrap();
            p.set_running_interface_ipv4(gateway, HostIpv4::new(gw.into(), 24).ok())
                .unwrap();
        }
        p.set_running_remote_console(
            router.node,
            remote_console::Config::new(0, remote_console::Profile::SshExercise, 5),
        )
        .unwrap();
        let mut connected = Sessions::new(p.clone(), 2, Tick(0));
        assert_eq!(
            connected.connect(
                Request {
                    target: router,
                    ..r
                },
                Tick(0)
            ),
            Err(Problem::RouterTransportPending)
        );
        assert_eq!(
            connected.connect(
                Request {
                    lesson: Lesson::Telnet,
                    ..r
                },
                Tick(0)
            ),
            Err(Problem::LessonDisabled)
        );
        let id = connected.connect(r, Tick(0)).unwrap();
        assert!(matches!(
            connected.act(r.origin, id, Action::View, Tick(1)),
            Ok(Reply::Device { ipv4: Some(ip), .. }) if ip.address().octets() == [198, 51, 100, 2]
        ));
        p.set_running_host_gateway(r.target.node, None).unwrap();
        let mut reverse_broken = Sessions::new(p.clone(), 3, Tick(0));
        assert!(matches!(
            reverse_broken.connect(r, Tick(0)),
            Err(Problem::PathUnavailable(_))
        ));
        assert!(reverse_broken.active.is_empty());
        assert_eq!(
            reverse_broken.act(r.origin, id, Action::View, Tick(0)),
            Err(Problem::NoSuchSession)
        );
    }

    #[test]
    fn remaining_time_does_not_keep_a_session_alive() {
        let mut project = Project::default();
        let request = lesson(&mut project, Profile::Server);
        let mut sessions = Sessions::new(project, 42, Tick(10));
        let handle = sessions.begin(request, sessions.time()).unwrap();
        assert_eq!(sessions.remaining_seconds(request.origin, handle), Some(5));
        assert_eq!(sessions.remaining_seconds(request.target, handle), None);
        sessions.elapse_seconds(4).unwrap();
        assert_eq!(sessions.remaining_seconds(request.origin, handle), Some(1));
        sessions.elapse_seconds(1).unwrap();
        assert_eq!(sessions.remaining_seconds(request.origin, handle), None);
    }

    #[test]
    fn bounded_table_reuses_slots_not_handles() {
        let mut p = Project::default();
        let cases: Vec<_> = (0..=MAX_SESSIONS)
            .map(|_| lesson(&mut p, Profile::Server))
            .collect();
        let mut s = Sessions::new(p.clone(), 1, Tick(0));
        for r in &cases[..MAX_SESSIONS] {
            s.begin(*r, Tick(0)).unwrap();
        }
        assert_eq!(s.begin(cases[0], Tick(0)), Err(Problem::Busy));
        assert_eq!(
            s.begin(cases[MAX_SESSIONS], Tick(0)),
            Err(Problem::Capacity)
        );
        s.begin(cases[MAX_SESSIONS], Tick(IDLE)).unwrap();
        assert_eq!(s.active.len(), 1);
        let mut s = Sessions::new(p.clone(), 2, Tick(0));
        assert_eq!(
            s.begin(cases[0], Tick(u64::MAX - IDLE + 1)),
            Err(Problem::Time)
        );
        assert!(s.active.is_empty());
    }
}
