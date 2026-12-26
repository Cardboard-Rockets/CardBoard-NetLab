//! Router DHCP configuration for both historical per-interface pools and
//! IOS named pools. The UI never silently replaces or widens an existing pool.
use crate::{Endpoint, Locale, NodeId, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    DhcpPool, DhcpPoolError, DhcpReservation, HostIpv4, Medium, Project, RouterDhcp,
    RouterDhcpError, RouterSubnet, routing::Network,
};
use std::{net::Ipv4Addr, ops::RangeInclusive};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Name,
    Network,
    HostBits,
    Mask,
    NamedPrefix,
    Start,
    Slots,
    Gateway,
    Dns,
    Tftp,
    ExclusionStart,
    ExclusionEnd,
    ExclusionOrder,
    Stale,
    LegacyPresent,
    NamedPresent,
    Interface,
    InterfaceMismatch,
    NoAddresses,
    MigrationTooLarge,
    MigrationAddsScope,
    MigrationDifferentOffers,
    MigrationChanged,
    Pool(DhcpPoolError),
    Model(RouterDhcpError),
    Device,
}

impl Problem {
    fn message(self, locale: Locale) -> &'static str {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Name | Self::Model(RouterDhcpError::InvalidName) => tr(
                "Pool name: use 1–32 ASCII letters, digits, '_' or '-'.",
                "Имя пула: 1–32 латинские буквы, цифры, '_' или '-'.",
            ),
            Self::Network => tr(
                "Network: enter an IPv4 network address.",
                "Сеть: укажите IPv4-адрес сети.",
            ),
            Self::HostBits => tr(
                "Network: the address must have zero host bits for this mask.",
                "Сеть: адрес должен иметь нулевые биты узла для этой маски.",
            ),
            Self::Mask => tr(
                "Subnet mask: enter a contiguous dotted mask or prefix.",
                "Маска: укажите непрерывную маску или префикс.",
            ),
            Self::NamedPrefix => tr(
                "Subnet mask: named pools require /20–/30 (maximum 4096 addresses). Use a bounded per-port pool for a larger subnet.",
                "Маска: именованный пул требует /20–/30 (до 4096 адресов). Для большой подсети используйте ограниченный пул порта.",
            ),
            Self::Start | Self::Pool(DhcpPoolError::InvalidStart) => tr(
                "Start IPv4: use a usable unicast host address, not a network or broadcast address.",
                "Начальный IPv4: укажите допустимый адрес узла, не адрес сети или broadcast.",
            ),
            Self::Slots | Self::Pool(DhcpPoolError::InvalidSize) => tr(
                "Address slots: enter a count from 1 to 4096.",
                "Количество адресов: от 1 до 4096.",
            ),
            Self::Gateway | Self::Pool(DhcpPoolError::InvalidGateway) => tr(
                "Default gateway: use a usable host IPv4 in the pool subnet, or leave blank.",
                "Шлюз: допустимый IPv4 узла в подсети пула либо пустое поле.",
            ),
            Self::Dns | Self::Pool(DhcpPoolError::InvalidDns) => tr(
                "DNS: use a unicast IPv4 address, or leave blank.",
                "DNS: допустимый unicast IPv4 либо пустое поле.",
            ),
            Self::Tftp | Self::Pool(DhcpPoolError::InvalidTftpServer) => tr(
                "TFTP / option 150: use a unicast IPv4 address, or leave blank.",
                "TFTP / option 150: допустимый unicast IPv4 либо пустое поле.",
            ),
            Self::ExclusionStart => tr(
                "Excluded range: invalid first IPv4 address.",
                "Исключения: неверный начальный IPv4.",
            ),
            Self::ExclusionEnd => tr(
                "Excluded range: invalid final IPv4 address.",
                "Исключения: неверный конечный IPv4.",
            ),
            Self::ExclusionOrder => tr(
                "Excluded range: first address must not exceed the last.",
                "Исключения: начальный адрес не должен превышать конечный.",
            ),
            Self::Stale => tr(
                "This pool already exists or was changed elsewhere. Reload its form before applying.",
                "Пул уже существует или изменён в другой панели. Обновите форму перед применением.",
            ),
            Self::LegacyPresent => tr(
                "Named pools cannot coexist with configured per-port pools. Edit the existing pools or explicitly convert all compatible pools.",
                "Именованные пулы несовместимы с существующими пулами портов. Измените их или явно преобразуйте все совместимые пулы.",
            ),
            Self::NamedPresent => tr(
                "Per-port pools cannot coexist with named pools or their exclusions. Edit the existing named configuration.",
                "Пулы портов несовместимы с именованными пулами или их исключениями. Измените существующую именованную конфигурацию.",
            ),
            Self::Interface => tr(
                "Choose a Copper Ethernet interface with a usable configured IPv4 address. Serial, fiber and console do not serve DHCP.",
                "Выберите медный Ethernet-интерфейс с допустимым настроенным IPv4. Serial, Fiber и Console не обслуживают DHCP.",
            ),
            Self::InterfaceMismatch => tr(
                "The pool subnet and mask must match the selected Ethernet interface.",
                "Подсеть и маска пула должны совпадать с выбранным Ethernet-интерфейсом.",
            ),
            Self::NoAddresses => tr(
                "No assignable address remains after gateway, DNS, exclusions and reservations. Adjust the pool.",
                "После учёта шлюза, DNS, исключений и резервирований не осталось выдаваемых адресов. Измените пул.",
            ),
            Self::MigrationTooLarge => tr(
                "A per-port subnet is larger than /20. Its bounded range cannot be represented by a named pool without changing how addresses are allocated. Keep per-port mode.",
                "Подсеть одного из портов больше /20. Именованный пул не может сохранить её ограниченный диапазон без изменения выдачи. Оставьте режим портов.",
            ),
            Self::MigrationAddsScope => tr(
                "Conversion would attach a scope to another interface or DHCP relay. Keep per-port mode, or adjust the topology first.",
                "Преобразование подключило бы пул к другому интерфейсу или DHCP relay. Оставьте режим портов либо сначала измените схему.",
            ),
            Self::MigrationDifferentOffers => tr(
                "Conversion could not preserve the exact offer set, reservations and network options. No changes were made.",
                "Преобразование не сохраняет точный набор выдаваемых адресов, резервирования и настройки сети. Ничего не изменено.",
            ),
            Self::MigrationChanged => tr(
                "Per-port configuration changed after preview. Preview again.",
                "Конфигурация портов изменилась после просмотра. Подготовьте преобразование заново.",
            ),
            Self::Pool(DhcpPoolError::InvalidPrefix) => tr(
                "Subnet mask: DHCP requires prefix /1–/30.",
                "Маска: DHCP требует префикс /1–/30.",
            ),
            Self::Pool(DhcpPoolError::InvalidEnd) => tr(
                "Address slots: the range crosses the subnet broadcast address. Reduce the count or choose another start.",
                "Количество адресов: диапазон выходит за допустимые адреса подсети. Уменьшите число или измените начало.",
            ),
            Self::Pool(DhcpPoolError::InvalidExclusion)
            | Self::Model(RouterDhcpError::InvalidExclusion) => tr(
                "Excluded range: use ordered valid IPv4 host addresses (at most 256 ranges). Per-port exclusions must be inside the subnet.",
                "Исключения: укажите допустимые IPv4 узлов по возрастанию (максимум 256 диапазонов). Исключения порта должны быть внутри подсети.",
            ),
            Self::Pool(
                DhcpPoolError::TooManyReservations
                | DhcpPoolError::InvalidReservationClient
                | DhcpPoolError::InvalidReservationAddress
                | DhcpPoolError::DuplicateReservation,
            ) => tr(
                "Existing reservations conflict with the range, address options or exclusions. Edit them explicitly rather than dropping them.",
                "Резервирования конфликтуют с диапазоном, сетевыми настройками или исключениями. Измените их явно, не удаляя молча.",
            ),
            Self::Model(RouterDhcpError::InvalidPool(error)) => Self::Pool(error).message(locale),
            Self::Model(RouterDhcpError::OverlappingPools) => tr(
                "Network: this named subnet overlaps another pool.",
                "Сеть: эта подсеть пересекается с другим именованным пулом.",
            ),
            Self::Model(RouterDhcpError::TooManyPools) => tr(
                "At most 16 named pools can be configured on one router.",
                "На одном маршрутизаторе допустимо не более 16 именованных пулов.",
            ),
            Self::Model(RouterDhcpError::UnknownPool) => tr(
                "Pool not found. Reload the current configuration.",
                "Пул не найден. Обновите конфигурацию.",
            ),
            Self::Device => tr(
                "The router rejected the configuration. Existing pools were not changed.",
                "Маршрутизатор отклонил конфигурацию. Существующие пулы не изменены.",
            ),
        }
    }
}

fn optional(value: &str, problem: Problem) -> Result<Option<Ipv4Addr>, Problem> {
    if value.trim().is_empty() {
        Ok(None)
    } else {
        value.trim().parse().map(Some).map_err(|_| problem)
    }
}
fn address_text(value: Option<Ipv4Addr>) -> String {
    value.map_or_else(String::new, |ip| ip.to_string())
}
fn has_addresses(pool: &DhcpPool) -> bool {
    pool.offers().next().is_some() || !pool.reservations().is_empty()
}
fn range(first: &str, last: &str) -> Result<RangeInclusive<Ipv4Addr>, Problem> {
    let a = first
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| Problem::ExclusionStart)?;
    let b = if last.trim().is_empty() {
        a
    } else {
        last.trim().parse().map_err(|_| Problem::ExclusionEnd)?
    };
    if a > b {
        return Err(Problem::ExclusionOrder);
    }
    Ok(a..=b)
}
fn copper_ips(project: &Project, node: NodeId) -> Vec<(Endpoint, &'static str, HostIpv4)> {
    project
        .node(node)
        .into_iter()
        .flat_map(|router| router.ports().iter())
        .filter(|(_, descriptor)| descriptor.medium == Medium::Copper)
        .filter_map(|(port, descriptor)| {
            let end = Endpoint { node, port };
            let ip = project.interface_ipv4(end, false)?;
            Some((end, descriptor.name, ip))
        })
        .collect()
}
fn legacy_pools(project: &Project, node: NodeId) -> Vec<(Endpoint, DhcpPool)> {
    project
        .node(node)
        .into_iter()
        .flat_map(|router| router.ports().iter())
        .filter_map(|(port, _)| {
            let endpoint = Endpoint { node, port };
            Some((endpoint, project.dhcp_pool(endpoint, false)?.clone()))
        })
        .collect()
}
fn interface_name(project: &Project, endpoint: Endpoint) -> &'static str {
    project
        .node(endpoint.node)
        .and_then(|node| node.port(endpoint.port))
        .map_or("?", |p| p.name)
}
fn suggested_tftp(project: &Project, node: NodeId) -> String {
    if let Some(netlab_topology::voip::Config::Cme { settings }) = project.voip(node, false) {
        settings
            .source
            .map_or_else(String::new, |ip| ip.get().to_string())
    } else {
        String::new()
    }
}

#[derive(Clone, Debug, Default)]
struct PoolDraft {
    original: Option<RouterSubnet>,
    name: String,
    network: String,
    mask: String,
    gateway: String,
    dns: String,
    tftp: String,
}

impl PoolDraft {
    fn load(name: &str, subnet: RouterSubnet) -> Self {
        Self {
            original: Some(subnet),
            name: name.into(),
            network: subnet.network.to_string(),
            mask: super::mask_text(subnet.prefix),
            gateway: address_text(subnet.gateway),
            dns: address_text(subnet.dns),
            tftp: address_text(subnet.tftp_server),
        }
    }
    fn from_interface(project: &Project, end: Endpoint, ip: HostIpv4) -> Option<Self> {
        if project.node(end.node)?.port(end.port)?.medium != Medium::Copper
            || !(20..=30).contains(&ip.prefix())
        {
            return None;
        }
        let net = Network::containing(ip.address(), ip.prefix())?;
        let pool = DhcpPool::for_subnet(net.address(), net.prefix(), Some(ip.address()), None, &[])
            .ok()?;
        if !has_addresses(&pool) {
            return None;
        }
        let model = project.router_dhcp(end.node, false);
        if let Some((name, subnet)) = model
            .into_iter()
            .flat_map(RouterDhcp::pools)
            .find(|(_, s)| s.network == net.address() && s.prefix == net.prefix())
        {
            return Some(Self::load(name, subnet));
        }
        let preferred = format!("lan_{}", end.port + 1);
        let name = if model.and_then(|m| m.subnet(&preferred)).is_none() {
            preferred
        } else {
            (1..=32)
                .map(|n| format!("lan_{n}"))
                .find(|n| model.and_then(|m| m.subnet(n)).is_none())?
        };
        Some(Self {
            name,
            network: net.address().to_string(),
            mask: super::mask_text(net.prefix()),
            gateway: ip.address().to_string(),
            tftp: suggested_tftp(project, end.node),
            ..Self::default()
        })
    }
    fn parse(&self) -> Result<RouterSubnet, Problem> {
        if !RouterDhcp::valid_name(self.name.trim()) {
            return Err(Problem::Name);
        }
        let prefix = super::parse_mask(&self.mask).ok_or(Problem::Mask)?;
        if !(20..=30).contains(&prefix) {
            return Err(Problem::NamedPrefix);
        }
        let network = self.network.trim().parse().map_err(|_| Problem::Network)?;
        Network::new(network, prefix).ok_or(Problem::HostBits)?;
        let gateway = optional(&self.gateway, Problem::Gateway)?;
        let dns = optional(&self.dns, Problem::Dns)?;
        let tftp_server = optional(&self.tftp, Problem::Tftp)?;
        DhcpPool::for_subnet(network, prefix, gateway, dns, &[])
            .and_then(|p| p.with_tftp_server(tftp_server))
            .map_err(|error| {
                if error == DhcpPoolError::InvalidStart {
                    Problem::Network
                } else {
                    Problem::Pool(error)
                }
            })?;
        Ok(RouterSubnet {
            network,
            prefix,
            gateway,
            dns,
            tftp_server,
        })
    }
    fn stale(&self, model: &RouterDhcp) -> bool {
        model.subnet(self.name.trim()) != self.original
    }
    fn apply(&self, ws: &mut Workspace, node: NodeId) -> Result<(), Problem> {
        if !legacy_pools(&ws.topology, node).is_empty() {
            return Err(Problem::LegacyPresent);
        }
        let mut model = ws
            .topology
            .router_dhcp(node, false)
            .cloned()
            .unwrap_or_default();
        if self.stale(&model) {
            return Err(Problem::Stale);
        }
        let subnet = self.parse()?;
        model
            .set_pool(self.name.trim(), subnet)
            .map_err(Problem::Model)?;
        let first = Ipv4Addr::from(u32::from(subnet.network) + 1);
        let selector = HostIpv4::new(first, subnet.prefix).map_err(|_| Problem::Network)?;
        if !model
            .pool_for(selector)
            .is_some_and(|pool| has_addresses(&pool))
        {
            return Err(Problem::NoAddresses);
        }
        commit_named(ws, node, model)
    }
}

fn commit_named(ws: &mut Workspace, node: NodeId, model: RouterDhcp) -> Result<(), Problem> {
    if !model.is_empty() && !legacy_pools(&ws.topology, node).is_empty() {
        return Err(Problem::LegacyPresent);
    }
    let before = ws.topology.clone();
    ws.gui_console()
        .cli_set_running_router_dhcp(node, model)
        .map_err(|_| Problem::Device)?;
    ws.record_if_changed(before);
    Ok(())
}

#[derive(Clone, Debug)]
struct LegacyDraft {
    endpoint: Endpoint,
    original: Option<DhcpPool>,
    start: String,
    mask: String,
    slots: String,
    gateway: String,
    dns: String,
    tftp: String,
    exclusions: Vec<RangeInclusive<Ipv4Addr>>,
    reservations: Vec<DhcpReservation>,
    exclude_first: String,
    exclude_last: String,
}
impl LegacyDraft {
    fn load(endpoint: Endpoint, pool: DhcpPool) -> Self {
        Self {
            endpoint,
            original: Some(pool.clone()),
            start: pool.start().to_string(),
            mask: super::mask_text(pool.prefix()),
            slots: pool.slots().to_string(),
            gateway: address_text(pool.gateway()),
            dns: address_text(pool.dns()),
            tftp: address_text(pool.tftp_server()),
            exclusions: pool.exclusions().collect(),
            reservations: pool.reservations().to_vec(),
            exclude_first: String::new(),
            exclude_last: String::new(),
        }
    }
    fn from_interface(project: &Project, end: Endpoint, ip: HostIpv4) -> Option<Self> {
        if project.node(end.node)?.port(end.port)?.medium != Medium::Copper
            || !(1..=30).contains(&ip.prefix())
        {
            return None;
        }
        let network = Network::containing(ip.address(), ip.prefix())?;
        let low = Ipv4Addr::from(u32::from(network.address()) + 1);
        let max_slots = (u32::MAX >> ip.prefix()) - 1;
        let slots = max_slots.min(64);
        let pool = DhcpPool::new(low, ip.prefix(), slots, Some(ip.address()), None, &[]).ok()?;
        if !has_addresses(&pool) {
            return None;
        }
        let mut form = Self::load(end, pool);
        form.original = None;
        form.tftp = suggested_tftp(project, end.node);
        Some(form)
    }
    fn stale(&self, project: &Project) -> bool {
        project.dhcp_pool(self.endpoint, false) != self.original.as_ref()
    }
    fn parse(&self) -> Result<DhcpPool, Problem> {
        let start = self.start.trim().parse().map_err(|_| Problem::Start)?;
        let prefix = super::parse_mask(&self.mask).ok_or(Problem::Mask)?;
        let slots = self.slots.trim().parse().map_err(|_| Problem::Slots)?;
        let gateway = optional(&self.gateway, Problem::Gateway)?;
        let dns = optional(&self.dns, Problem::Dns)?;
        let tftp = optional(&self.tftp, Problem::Tftp)?;
        let pool = DhcpPool::new(start, prefix, slots, gateway, dns, &self.exclusions)
            .and_then(|p| p.with_tftp_server(tftp))
            .and_then(|p| p.with_reservations(&self.reservations))
            .map_err(Problem::Pool)?;
        if !has_addresses(&pool) {
            return Err(Problem::NoAddresses);
        }
        Ok(pool)
    }
    fn apply(&self, ws: &mut Workspace) -> Result<(), Problem> {
        if ws.topology.router_dhcp(self.endpoint.node, false).is_some() {
            return Err(Problem::NamedPresent);
        }
        if self.stale(&ws.topology) {
            return Err(Problem::Stale);
        }
        let pool = self.parse()?;
        let (_, _, ip) = copper_ips(&ws.topology, self.endpoint.node)
            .into_iter()
            .find(|(end, _, _)| *end == self.endpoint)
            .ok_or(Problem::Interface)?;
        if !pool.matches_interface(ip.address(), ip.prefix()) {
            return Err(Problem::InterfaceMismatch);
        }
        let before = ws.topology.clone();
        ws.gui_console()
            .cli_set_running_dhcp_pool(self.endpoint, Some(pool))
            .map_err(|_| Problem::Device)?;
        ws.record_if_changed(before);
        Ok(())
    }
}

/// Atomically prepare a conversion. The model forbids mixing encodings;
/// preserve the exact offer set, reservation owners, options and interfaces.
/// Never silently widen large legacy subnets or activate a new relay scope.
fn prepare_migration(project: &Project, node: NodeId) -> Result<Project, Problem> {
    if project.router_dhcp(node, false).is_some() {
        return Err(Problem::NamedPresent);
    }
    let direct = legacy_pools(project, node);
    if direct.is_empty() {
        return Err(Problem::MigrationChanged);
    }
    let interfaces = copper_ips(project, node);
    let mut model = RouterDhcp::default();
    for (end, pool) in &direct {
        if pool.prefix() < 20 {
            return Err(Problem::MigrationTooLarge);
        }
        let (_, _, ip) = interfaces
            .iter()
            .find(|(port, _, _)| port == end)
            .ok_or(Problem::Interface)?;
        if !pool.matches_interface(ip.address(), ip.prefix()) {
            return Err(Problem::InterfaceMismatch);
        }
        let name = format!("lan_{}", end.port + 1);
        model
            .set_pool(
                &name,
                RouterSubnet {
                    network: pool.network(),
                    prefix: pool.prefix(),
                    gateway: pool.gateway(),
                    dns: pool.dns(),
                    tftp_server: pool.tftp_server(),
                },
            )
            .map_err(Problem::Model)?;
        let low = u32::from(pool.network()) + 1;
        let high = u32::from(pool.network()) + (u32::MAX >> pool.prefix()) - 1;
        let start = u32::from(pool.start());
        let last = start + pool.slots() - 1;
        if low < start {
            model
                .exclude(Ipv4Addr::from(low), Ipv4Addr::from(start - 1))
                .map_err(Problem::Model)?;
        }
        if last < high {
            model
                .exclude(Ipv4Addr::from(last + 1), Ipv4Addr::from(high))
                .map_err(Problem::Model)?;
        }
        for ex in pool.exclusions() {
            model
                .exclude(*ex.start(), *ex.end())
                .map_err(Problem::Model)?;
        }
        model
            .set_reservations(&name, pool.reservations())
            .map_err(Problem::Model)?;
    }
    // A newly named scope could otherwise start serving DHCP relay networks
    // that did not have a configured named pool before.
    for (remote, device) in project.nodes() {
        for (port, _) in device.ports().iter() {
            let ingress = Endpoint { node: remote, port };
            let Some(relay) = project.dhcp_relay(ingress, false) else {
                continue;
            };
            if interfaces
                .iter()
                .any(|(_, _, ip)| ip.address() == relay.server())
                && project
                    .interface_ipv4(ingress, false)
                    .is_some_and(|ip| model.pool_for(ip).is_some())
            {
                return Err(Problem::MigrationAddsScope);
            }
        }
    }
    let mut proposed = netlab_device_cli::console::Draft::preview(project);
    for (end, _) in &direct {
        proposed
            .cli_set_running_dhcp_pool(*end, None)
            .map_err(|_| Problem::Device)?;
    }
    proposed
        .cli_set_running_router_dhcp(node, model)
        .map_err(|_| Problem::Device)?;
    for (end, _, _) in &interfaces {
        let before = direct.iter().find(|(p, _)| p == end).map(|(_, pool)| pool);
        let after = proposed.effective_dhcp_pool(*end, false);
        match (before, after.as_deref()) {
            (None, None) => {}
            (Some(a), Some(b))
                if a.network() == b.network()
                    && a.prefix() == b.prefix()
                    && a.gateway() == b.gateway()
                    && a.dns() == b.dns()
                    && a.tftp_server() == b.tftp_server()
                    && a.reservations() == b.reservations()
                    && a.offers().eq(b.offers()) => {}
            (None, Some(_)) => return Err(Problem::MigrationAddsScope),
            _ => return Err(Problem::MigrationDifferentOffers),
        }
    }
    Ok(proposed.finish().0)
}

#[derive(Default)]
pub(super) struct Editor {
    form: PoolDraft,
    direct_mode: bool,
    legacy_form: Option<LegacyDraft>,
    migration_preview: Option<Vec<(Endpoint, DhcpPool)>>,
    exclude_first: String,
    exclude_last: String,
    problem: Option<Problem>,
    saved: bool,
}
impl Editor {
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let direct = legacy_pools(&ws.topology, node);
        let named = ws
            .topology
            .router_dhcp(node, false)
            .cloned()
            .unwrap_or_default();
        if !direct.is_empty() {
            self.direct_mode = true;
        }
        if !named.is_empty() {
            self.direct_mode = false;
        }
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(direct.is_empty(), |ui| {
                ui.selectable_value(
                    &mut self.direct_mode,
                    false,
                    tr("Named pools (IOS)", "Именованные пулы (IOS)"),
                );
            });
            ui.add_enabled_ui(named.is_empty(), |ui| {
                ui.selectable_value(
                    &mut self.direct_mode,
                    true,
                    tr("Per-port pools", "Пулы портов"),
                );
            });
        });
        if !direct.is_empty() {
            ui.weak(tr("Named mode is unavailable while per-port pools exist; use the conversion preview below if needed.", "Именованный режим недоступен, пока есть пулы портов; при необходимости проверьте преобразование ниже."));
        } else if !named.is_empty() {
            ui.weak(tr(
                "Per-port mode is unavailable while named pools or exclusions exist.",
                "Режим портов недоступен, пока есть именованные пулы или их исключения.",
            ));
        }
        if self.direct_mode {
            self.legacy_ui(ui, ws, node, locale, &direct);
        } else {
            self.named_ui(ui, ws, node, locale);
        }
        if let Some(problem) = self.problem {
            ui.colored_label(ui.visuals().error_fg_color, problem.message(locale));
        } else if self.saved {
            ui.label(tr(
                "Saved DHCP configuration.",
                "Конфигурация DHCP применена.",
            ));
        }
    }

    fn legacy_ui(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
        direct: &[(Endpoint, DhcpPool)],
    ) {
        let tr = |en, ru| label(locale, en, ru);
        ui.weak(tr("Bounded per-port pools also support large subnets. Existing projects keep their exact configured address ranges.", "Ограниченные пулы портов поддерживают и большие подсети. Существующие проекты сохраняют точный диапазон адресов."));
        ui.group(|ui| {
            ui.strong(tr("Configured per-port pools", "Настроенные пулы портов"));
            if direct.is_empty() {
                ui.weak(tr(
                    "No pools. Choose an Ethernet interface below.",
                    "Нет пулов. Выберите Ethernet-интерфейс ниже.",
                ));
            }
            for (end, pool) in direct {
                ui.push_id(("legacy-pool", end.port), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(interface_name(&ws.topology, *end));
                        ui.monospace(format!(
                            "{}/{} ({} {})",
                            pool.start(),
                            pool.prefix(),
                            pool.slots(),
                            tr("slots", "адресов")
                        ));
                        if ui.small_button(tr("Edit", "Изменить")).clicked() {
                            self.legacy_form = Some(LegacyDraft::load(*end, pool.clone()));
                            self.problem = None;
                            self.saved = false;
                        }
                        if ui
                            .small_button(tr("Remove", "Удалить"))
                            .on_hover_text(tr(
                                "Removes this running pool and its reservations; Undo restores it.",
                                "Удаляет текущий пул и резервирования; Undo восстанавливает их.",
                            ))
                            .clicked()
                        {
                            let before = ws.topology.clone();
                            self.problem = ws
                                .gui_console()
                                .cli_set_running_dhcp_pool(*end, None)
                                .err()
                                .map(|_| Problem::Device);
                            if self.problem.is_none() {
                                ws.record_if_changed(before);
                                self.saved = true;
                                self.migration_preview = None;
                                if self
                                    .legacy_form
                                    .as_ref()
                                    .is_some_and(|f| f.endpoint == *end)
                                {
                                    self.legacy_form = None;
                                }
                            }
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.weak(format!(
                            "GW: {}  DNS: {}",
                            pool.gateway().map_or("-".into(), |ip| ip.to_string()),
                            pool.dns().map_or("-".into(), |ip| ip.to_string())
                        ));
                        ui.weak(format!(
                            "{}: {}",
                            tr("Dynamic addresses", "Динамических адресов"),
                            pool.offers().count()
                        ));
                    });
                    if let Some(tftp) = pool.tftp_server() {
                        ui.weak(format!("option 150: {tftp}"));
                    }
                    if !has_addresses(pool) {
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            Problem::NoAddresses.message(locale),
                        );
                    }
                    if !ws
                        .topology
                        .interface_ipv4(*end, false)
                        .is_some_and(|ip| pool.matches_interface(ip.address(), ip.prefix()))
                    {
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            Problem::InterfaceMismatch.message(locale),
                        );
                    }
                });
            }
        });
        ui.add_space(5.0);
        let mut eligible = Vec::new();
        for (end, name, ip) in copper_ips(&ws.topology, node) {
            if direct.iter().any(|(e, _)| *e == end) {
                continue;
            }
            if let Some(draft) = LegacyDraft::from_interface(&ws.topology, end, ip) {
                eligible.push((name, ip, draft));
            }
        }
        if eligible.is_empty() {
            ui.weak(tr(
                "No free Ethernet interface with a usable configured IPv4 address.",
                "Нет свободного Ethernet-интерфейса с допустимым настроенным IPv4.",
            ));
        }
        ui.add_enabled_ui(!eligible.is_empty(), |ui| {
            egui::ComboBox::from_id_salt(("legacy-new", node.get()))
                .selected_text(tr(
                    "Add from Ethernet interface",
                    "Добавить из Ethernet-интерфейса",
                ))
                .show_ui(ui, |ui| {
                    for (name, ip, draft) in eligible {
                        if ui
                            .button(format!("{name}: {}/{}", ip.address(), ip.prefix()))
                            .clicked()
                        {
                            self.legacy_form = Some(draft);
                            self.problem = None;
                            self.saved = false;
                        }
                    }
                });
        });
        if self.legacy_form.is_none()
            && let Some((end, pool)) = legacy_pools(&ws.topology, node).into_iter().next()
        {
            self.legacy_form = Some(LegacyDraft::load(end, pool));
        }
        if let Some(draft) = &mut self.legacy_form {
            ui.group(|ui| {
                ui.strong(format!(
                    "{}: {}",
                    tr("Port", "Порт"),
                    interface_name(&ws.topology, draft.endpoint)
                ));
                let stale = draft.stale(&ws.topology);
                if stale {
                    ui.colored_label(ui.visuals().warn_fg_color, Problem::Stale.message(locale));
                }
                egui::Grid::new(("legacy-fields", node.get()))
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        field(
                            ui,
                            tr("Start IPv4", "Начальный IPv4"),
                            &mut draft.start,
                            "10.0.0.10",
                            15,
                        );
                        field(
                            ui,
                            tr("Subnet mask", "Маска"),
                            &mut draft.mask,
                            "255.0.0.0",
                            15,
                        );
                        field(
                            ui,
                            tr("Address slots", "Количество адресов"),
                            &mut draft.slots,
                            "64",
                            4,
                        );
                        field(
                            ui,
                            tr("Default gateway", "Шлюз"),
                            &mut draft.gateway,
                            "10.0.0.1",
                            15,
                        );
                        field(ui, "DNS", &mut draft.dns, "10.0.0.2", 15);
                        field(ui, "TFTP / option 150", &mut draft.tftp, "10.0.0.1", 15);
                    });
                ui.separator();
                ui.strong(tr("Excluded addresses", "Исключённые адреса"));
                let mut erase = None;
                for (index, item) in draft.exclusions.iter().enumerate() {
                    ui.push_id(("legacy-exclusion", index), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(format!("{} - {}", item.start(), item.end()));
                            if ui.small_button(tr("Remove", "Удалить")).clicked() {
                                erase = Some(index);
                            }
                        });
                    });
                }
                if let Some(index) = erase {
                    draft.exclusions.remove(index);
                }
                if exclusion_fields(
                    ui,
                    locale,
                    &mut draft.exclude_first,
                    &mut draft.exclude_last,
                ) {
                    match range(&draft.exclude_first, &draft.exclude_last) {
                        Ok(entry) => {
                            if !draft.exclusions.contains(&entry) {
                                draft.exclusions.push(entry);
                            }
                            draft.exclude_first.clear();
                            draft.exclude_last.clear();
                            self.problem = None;
                        }
                        Err(problem) => self.problem = Some(problem),
                    }
                }
                ui.strong(tr("Preserved reservations", "Сохранённые резервирования"));
                if draft.reservations.is_empty() {
                    ui.weak(tr("None", "Нет"));
                }
                let mut remove_reserved = None;
                for (index, binding) in draft.reservations.iter().enumerate() {
                    ui.push_id(("legacy-reservation", index), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let mac = binding
                                .client_mac
                                .map(|octet| format!("{octet:02x}"))
                                .join(":");
                            ui.monospace(format!("{mac}  {}", binding.address));
                            if ui.small_button(tr("Remove", "Удалить")).clicked() {
                                remove_reserved = Some(index);
                            }
                        });
                    });
                }
                if let Some(index) = remove_reserved {
                    draft.reservations.remove(index);
                }
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(!stale, egui::Button::new(tr("Apply pool", "Применить пул")))
                        .clicked()
                    {
                        self.problem = draft.apply(ws).err();
                        self.saved = self.problem.is_none();
                        if self.saved {
                            self.migration_preview = None;
                            if let Some(pool) = ws.topology.dhcp_pool(draft.endpoint, false) {
                                *draft = LegacyDraft::load(draft.endpoint, pool.clone());
                            }
                        }
                    }
                    if let Some(pool) = ws.topology.dhcp_pool(draft.endpoint, false)
                        && ui.button(tr("Reload", "Обновить")).clicked()
                    {
                        *draft = LegacyDraft::load(draft.endpoint, pool.clone());
                        self.problem = None;
                        self.saved = false;
                    }
                });
                if let Some(problem) = self.problem {
                    ui.colored_label(ui.visuals().error_fg_color, problem.message(locale));
                } else if self.saved {
                    ui.label(tr("Pool applied.", "Пул применён."));
                }
            });
        }
        if !direct.is_empty() {
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.strong(tr("Convert to named pools (optional)", "Преобразование в именованные пулы (необязательно)"));
                ui.weak(tr("Convert every per-port pool together only if its exact available addresses, reservations, gateway, DNS and TFTP options can be preserved. Active leases may need renewal; startup is not changed.", "Все пулы портов преобразуются вместе, только если сохраняются доступные адреса, резервирования, шлюз, DNS и TFTP. Аренды могут потребовать продления; startup не меняется."));
                if ui.button(tr("Preview conversion", "Проверить преобразование")).clicked() {
                    match prepare_migration(&ws.topology, node) {
                        Ok(_) => { self.migration_preview = Some(legacy_pools(&ws.topology, node)); self.problem = None; self.saved = false; }
                        Err(problem) => { self.problem = Some(problem); self.migration_preview = None; }
                    }
                }
                if let Some(snapshot) = self.migration_preview.as_ref() {
                    ui.label(format!("{}: {}. {}", tr("Compatible pools", "Совместимых пулов"), snapshot.len(), tr("Only the running representation will change.", "Изменится только представление running.")));
                    for (end, pool) in snapshot {
                        ui.monospace(format!("{} -> lan_{}: {}/{}", interface_name(&ws.topology, *end), end.port+1, pool.network(), pool.prefix()));
                    }
                    if ui.button(tr("Convert all pools", "Преобразовать все пулы")).clicked() {
                        let result = if legacy_pools(&ws.topology, node) != *snapshot { Err(Problem::MigrationChanged) }
                            else { prepare_migration(&ws.topology, node) };
                        match result {
                            Ok(next) => {
                                let previous = ws.topology.clone();
                                let mut draft = ws.console_draft();
                                let applied = snapshot.iter().all(|(end,_)| draft.cli_set_running_dhcp_pool(*end,None).is_ok())
                                    && next.router_dhcp(node,false).is_some_and(|model|draft.cli_set_running_router_dhcp(node,model.clone()).is_ok());
                                if !applied { self.problem=Some(Problem::Device);self.saved=false;self.migration_preview=None;return; }
                                ws.commit_console_draft(draft);
                                ws.record_if_changed(previous);
                                self.direct_mode = false; self.legacy_form = None; self.form = PoolDraft::default(); self.problem = None; self.saved = true;
                            }
                            Err(problem) => { self.problem = Some(problem); self.saved = false; }
                        }
                        self.migration_preview = None;
                    } else if ui.button(tr("Cancel preview", "Отменить просмотр")).clicked() {
                        self.migration_preview = None;
                    }
                }
            });
        }
    }

    fn named_ui(&mut self, ui: &mut egui::Ui, ws: &mut Workspace, node: NodeId, locale: Locale) {
        let tr = |en, ru| label(locale, en, ru);
        let mut current = ws
            .topology
            .router_dhcp(node, false)
            .cloned()
            .unwrap_or_default();
        ui.group(|ui| {
            ui.strong(tr("Configured named pools", "Именованные пулы"));
            let mut remove = None;
            if current.pools().next().is_none() { ui.weak(tr("No named pools. Choose an Ethernet interface or configure a relay subnet below.", "Нет именованных пулов. Выберите Ethernet-интерфейс или настройте подсеть relay ниже.")); }
            for (name, subnet) in current.pools() {
                ui.push_id(("router-dhcp-pool", name), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(name); ui.monospace(format!("{}/{}", subnet.network, subnet.prefix));
                        if ui.small_button(tr("Edit", "Изменить")).clicked() {
                            self.form = PoolDraft::load(name, subnet); self.problem = None; self.saved = false;
                        }
                        if ui.small_button(tr("Remove", "Удалить")).on_hover_text(tr("Removes the running pool and its reservations; Undo restores it.", "Удаляет текущий пул и его резервирования; Undo восстанавливает.")).clicked() { remove = Some(name.to_owned()); }
                    });
                    if let Ok(selector) = HostIpv4::new(Ipv4Addr::from(u32::from(subnet.network)+1),subnet.prefix)
                        && let Some(pool)=current.pool_for(selector)
                    {
                        ui.horizontal_wrapped(|ui|{
                            ui.weak(format!("GW: {}  DNS: {}",pool.gateway().map_or("-".into(),|ip|ip.to_string()),pool.dns().map_or("-".into(),|ip|ip.to_string())));
                            ui.weak(format!("{}: {}",tr("Dynamic addresses","Динамических адресов"),pool.offers().count()));
                        });
                        if !has_addresses(&pool){ui.colored_label(ui.visuals().warn_fg_color,Problem::NoAddresses.message(locale));}
                    }
                    if let Some(tftp) = subnet.tftp_server { ui.weak(format!("option 150: {tftp}")); }
                });
            }
            if let Some(name) = remove {
                let mut next = current.clone();
                next.remove_pool(&name);
                self.problem = commit_named(ws, node, next.clone()).err();
                self.saved = self.problem.is_none();
                if self.saved { current = next; if self.form.name == name { self.form = PoolDraft::default(); } }
            }
        });
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.strong(if self.form.original.is_some() { tr("Edit named pool", "Изменить именованный пул") } else { tr("New named pool", "Новый именованный пул") });
            if self.form.original.is_none() {
                let choices: Vec<_> = copper_ips(&ws.topology, node).into_iter().filter_map(|(end, name, ip)|
                    PoolDraft::from_interface(&ws.topology, end, ip).map(|form| (name, ip, form))).collect();
                if choices.is_empty() {
                    ui.weak(tr("No suitable configured Copper Ethernet interface (/20–/30). Serial ports are not DHCP services. A remote relay subnet can be entered manually.", "Нет подходящего настроенного медного Ethernet-интерфейса (/20–/30). Serial не обслуживает DHCP. Подсеть удалённого relay можно ввести вручную."));
                } else {
                    egui::ComboBox::from_id_salt(("dhcp-quick", node.get())).selected_text(tr("Fill from Ethernet interface", "Заполнить из Ethernet-интерфейса")).show_ui(ui, |ui| {
                        for (name, ip, form) in choices {
                            if ui.button(format!("{name}: {}/{}", ip.address(), ip.prefix())).clicked() {
                                self.form = form; self.problem = None; self.saved = false;
                            }
                        }
                    });
                }
            }
            egui::Grid::new(("dhcp-fields", node.get())).num_columns(2).spacing([8.0,6.0]).show(ui, |ui| {
                let form = &mut self.form;
                ui.label(tr("Pool name", "Имя пула"));
                ui.add_enabled(form.original.is_none(), egui::TextEdit::singleline(&mut form.name).desired_width(126.0).char_limit(32).hint_text("voice"));
                ui.end_row();
                field(ui, tr("Network", "Сеть"), &mut form.network, "10.0.0.0", 15);
                field(ui, tr("Subnet mask", "Маска"), &mut form.mask, "255.255.255.0", 15);
                field(ui, tr("Default gateway", "Шлюз"), &mut form.gateway, "10.0.0.1", 15);
                field(ui, "DNS", &mut form.dns, "10.0.0.2", 15);
                field(ui, "TFTP / option 150", &mut form.tftp, "10.0.0.1", 15);
            });
            ui.weak(tr("Named pools: /20–/30, up to 4096 addresses. DNS, gateway and TFTP are optional. Choose per-port mode for larger subnet ranges.", "Именованные пулы: /20–/30, до 4096 адресов. DNS, шлюз и TFTP необязательны. Для более крупной подсети выберите пулы портов."));
            let stale = self.form.stale(&current);
            if stale { ui.colored_label(ui.visuals().warn_fg_color, Problem::Stale.message(locale)); }
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(!stale, egui::Button::new(tr("Apply pool", "Применить пул"))).clicked() {
                    self.problem = self.form.apply(ws, node).err(); self.saved = self.problem.is_none();
                    if self.saved { self.form = PoolDraft::default(); }
                }
                if ui.button(tr("New / reset", "Новый / сброс")).clicked() {
                    self.form = PoolDraft::default(); self.problem = None; self.saved = false;
                }
            });
            if let Some(problem) = self.problem {
                ui.colored_label(ui.visuals().error_fg_color,problem.message(locale));
            } else if self.saved {
                ui.label(tr("Pool applied.", "Пул применён."));
            }
        });
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.strong(tr("Excluded addresses", "Исключённые адреса"));
            let mut model = ws
                .topology
                .router_dhcp(node, false)
                .cloned()
                .unwrap_or_default();
            let mut remove = None;
            for row in model.exclusions() {
                let (a, b) = (*row.start(), *row.end());
                ui.push_id(("named-exclusion", a, b), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(format!("{a} - {b}"));
                        if ui.small_button(tr("Remove", "Удалить")).clicked() {
                            remove = Some((a, b));
                        }
                    });
                });
            }
            if let Some((a, b)) = remove
                && model.unexclude(a, b)
            {
                self.problem = commit_named(ws, node, model.clone()).err();
                self.saved = self.problem.is_none();
            }
            if exclusion_fields(ui, locale, &mut self.exclude_first, &mut self.exclude_last) {
                let result = range(&self.exclude_first, &self.exclude_last)
                    .and_then(|item| {
                        model
                            .exclude(*item.start(), *item.end())
                            .map_err(Problem::Model)
                    })
                    .and_then(|()| commit_named(ws, node, model));
                self.problem = result.err();
                self.saved = self.problem.is_none();
                if self.saved {
                    self.exclude_first.clear();
                    self.exclude_last.clear();
                }
            }
        });
    }
}

fn field(ui: &mut egui::Ui, caption: &str, value: &mut String, hint: &str, limit: usize) {
    ui.label(caption);
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(126.0)
            .char_limit(limit)
            .hint_text(hint),
    );
    ui.end_row();
}
fn exclusion_fields(
    ui: &mut egui::Ui,
    locale: Locale,
    first: &mut String,
    last: &mut String,
) -> bool {
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(first)
                .desired_width(125.0)
                .char_limit(15)
                .hint_text("10.0.0.1"),
        );
        ui.label("-");
        ui.add(
            egui::TextEdit::singleline(last)
                .desired_width(125.0)
                .char_limit(15)
                .hint_text("10.0.0.9"),
        );
        ui.button(label(locale, "Exclude", "Исключить")).clicked()
    })
    .inner
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    fn router() -> (Workspace, NodeId, Endpoint) {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let node = ws.selected.unwrap();
        let endpoint = Endpoint { node, port: 0 };
        (ws, node, endpoint)
    }
    fn ip(value: &str) -> Ipv4Addr {
        value.parse().unwrap()
    }
    fn configured(ws: &mut Workspace, end: Endpoint, address: &str, prefix: u8) {
        ws.topology
            .set_running_interface_ipv4(end, Some(HostIpv4::new(ip(address), prefix).unwrap()))
            .unwrap();
    }
    fn named_form(prefix: &str) -> PoolDraft {
        PoolDraft {
            name: "voice".into(),
            network: "10.0.0.0".into(),
            mask: prefix.into(),
            gateway: "10.0.0.1".into(),
            tftp: "10.0.0.1".into(),
            ..Default::default()
        }
    }
    #[test]
    fn named_pool_slash30_reaches_runtime_and_cli() {
        let (mut ws, node, end) = router();
        configured(&mut ws, end, "10.0.0.1", 30);
        let form = named_form("255.255.255.252");
        form.apply(&mut ws, node).unwrap();
        let pool = ws.topology.effective_dhcp_pool(end, false).unwrap();
        assert_eq!(pool.offers().collect::<Vec<_>>(), vec![ip("10.0.0.2")]);
        assert_eq!(pool.tftp_server(), Some(ip("10.0.0.1")));
        assert!(
            netlab_device_cli::export_config(&ws.topology, node, false)
                .unwrap()
                .contains("option 150 ip 10.0.0.1")
        );
        assert_eq!(form.apply(&mut ws, node), Err(Problem::Stale));
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        let pc_end = Endpoint { node: pc, port: 0 };
        ws.topology
            .apply(netlab_topology::Command::Connect {
                a: end,
                b: pc_end,
                cable: None,
            })
            .unwrap();
        ws.topology.set_running_dhcp_client(pc, true).unwrap();
        let lease = ws.acquire_ipv4(pc).unwrap().address.unwrap();
        assert_eq!(lease.lease.address, ip("10.0.0.2"));
        assert_eq!(lease.tftp_server, Some(ip("10.0.0.1")));
    }
    #[test]
    fn precise_validation_errors_leave_config_untouched() {
        let (mut ws, node, _) = router();
        let before = ws.topology.clone();
        assert_eq!(
            named_form("255.0.255.0").apply(&mut ws, node),
            Err(Problem::Mask)
        );
        assert_eq!(
            named_form("/8").apply(&mut ws, node),
            Err(Problem::NamedPrefix)
        );
        let mut form = named_form("/24");
        form.network = "10.0.0.1".into();
        assert_eq!(form.apply(&mut ws, node), Err(Problem::HostBits));
        form.network = "10.0.0.0".into();
        form.gateway = "20.0.0.1".into();
        assert_eq!(
            form.apply(&mut ws, node),
            Err(Problem::Pool(DhcpPoolError::InvalidGateway))
        );
        form.gateway = "10.0.0.1".into();
        form.dns = "invalid".into();
        assert_eq!(form.apply(&mut ws, node), Err(Problem::Dns));
        form.dns.clear();
        form.tftp = "224.0.0.1".into();
        assert_eq!(
            form.apply(&mut ws, node),
            Err(Problem::Pool(DhcpPoolError::InvalidTftpServer))
        );
        let mut exhausted = named_form("/30");
        exhausted.dns = "10.0.0.2".into();
        assert_eq!(exhausted.apply(&mut ws, node), Err(Problem::NoAddresses));
        assert_eq!(ws.topology, before);
    }
    #[test]
    fn direct_pool_edit_preserves_options_and_reservations_and_blocks_mixed_models() {
        let (mut ws, node, end) = router();
        configured(&mut ws, end, "10.0.0.1", 8);
        let binding = DhcpReservation {
            client_mac: [2, 0, 0, 0, 0, 9],
            address: ip("10.0.0.11"),
        };
        let pool = DhcpPool::new(
            ip("10.0.0.10"),
            8,
            10,
            Some(ip("10.0.0.1")),
            None,
            std::slice::from_ref(&(ip("10.0.0.12")..=ip("10.0.0.12"))),
        )
        .unwrap()
        .with_tftp_server(Some(ip("10.0.0.1")))
        .unwrap()
        .with_reservations(&[binding])
        .unwrap();
        ws.topology
            .set_running_dhcp_pool(end, Some(pool.clone()))
            .unwrap();
        assert_eq!(legacy_pools(&ws.topology, node), vec![(end, pool.clone())]);
        assert_eq!(
            named_form("/24").apply(&mut ws, node),
            Err(Problem::LegacyPresent)
        );
        assert_eq!(
            prepare_migration(&ws.topology, node),
            Err(Problem::MigrationTooLarge)
        );
        let mut draft = LegacyDraft::load(end, pool);
        draft.slots = "12".into();
        draft.apply(&mut ws).unwrap();
        let edited = ws.topology.dhcp_pool(end, false).unwrap();
        assert_eq!(edited.reservations(), &[binding]);
        assert_eq!(edited.exclusions().count(), 1);
        assert_eq!(edited.tftp_server(), Some(ip("10.0.0.1")));
        assert_eq!(edited.slots(), 12);
        assert_eq!(draft.apply(&mut ws), Err(Problem::Stale));
    }
    #[test]
    fn compatible_migration_preserves_exact_offers_and_startup() {
        let (mut ws, node, end) = router();
        configured(&mut ws, end, "10.0.0.1", 24);
        let binding = DhcpReservation {
            client_mac: [2, 0, 0, 0, 0, 9],
            address: ip("10.0.0.11"),
        };
        let pool = DhcpPool::new(
            ip("10.0.0.10"),
            24,
            10,
            Some(ip("10.0.0.1")),
            Some(ip("10.0.0.19")),
            std::slice::from_ref(&(ip("10.0.0.12")..=ip("10.0.0.12"))),
        )
        .unwrap()
        .with_tftp_server(Some(ip("10.0.0.1")))
        .unwrap()
        .with_reservations(&[binding])
        .unwrap();
        ws.topology
            .set_running_dhcp_pool(end, Some(pool.clone()))
            .unwrap();
        ws.topology.copy_running_to_startup(node).unwrap();
        let before = ws.topology.clone();
        let next = prepare_migration(&ws.topology, node).unwrap();
        assert_eq!(ws.topology, before);
        assert_eq!(next.dhcp_pool(end, false), None);
        assert_eq!(next.dhcp_pool(end, true), Some(&pool));
        let converted = next.effective_dhcp_pool(end, false).unwrap();
        assert!(converted.offers().eq(pool.offers()));
        assert_eq!(converted.reservations(), pool.reservations());
        assert_eq!(converted.gateway(), pool.gateway());
        assert_eq!(converted.dns(), pool.dns());
        assert_eq!(converted.tftp_server(), pool.tftp_server());
        assert!(
            netlab_device_cli::export_config(&next, node, false)
                .unwrap()
                .contains("ip dhcp pool lan_1")
        );
        let bytes = netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &next)
            .unwrap()
            .into_inner();
        assert_eq!(
            netlab_project_format::read_from(std::io::Cursor::new(bytes))
                .unwrap()
                .project,
            next
        );
    }
    #[test]
    fn migrated_pool_issues_same_actual_dhcp_address_on_reopened_project() {
        let (mut ws, node, end) = router();
        configured(&mut ws, end, "10.20.1.1", 24);
        let direct = DhcpPool::new(
            ip("10.20.1.10"),
            24,
            16,
            Some(ip("10.20.1.1")),
            Some(ip("10.20.2.20")),
            &[],
        )
        .unwrap()
        .with_tftp_server(Some(ip("10.20.1.1")))
        .unwrap();
        ws.topology
            .set_running_dhcp_pool(end, Some(direct))
            .unwrap();
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        let client = Endpoint { node: pc, port: 0 };
        ws.topology
            .apply(netlab_topology::Command::Connect {
                a: end,
                b: client,
                cable: None,
            })
            .unwrap();
        ws.topology.set_running_dhcp_client(pc, true).unwrap();
        let first = ws.acquire_ipv4(pc).unwrap().address.unwrap();
        assert_eq!(first.lease.address, ip("10.20.1.10"));
        let next = prepare_migration(&ws.topology, node).unwrap();
        let mut reopened = Workspace::with_topology(next).unwrap();
        let second = reopened.acquire_ipv4(pc).unwrap().address.unwrap();
        assert_eq!(second.lease.address, first.lease.address);
        assert_eq!(second.router, first.router);
        assert_eq!(second.dns, first.dns);
        assert_eq!(second.tftp_server, first.tftp_server);
    }
    #[test]
    fn migration_rejects_new_scope_on_another_interface() {
        let (mut ws, node, end) = router();
        configured(&mut ws, end, "10.0.0.1", 24);
        let second = Endpoint { node, port: 1 };
        configured(&mut ws, second, "10.0.0.2", 24);
        let pool = DhcpPool::new(ip("10.0.0.10"), 24, 10, Some(ip("10.0.0.1")), None, &[]).unwrap();
        ws.topology.set_running_dhcp_pool(end, Some(pool)).unwrap();
        let before = ws.topology.clone();
        assert_eq!(
            prepare_migration(&before, node),
            Err(Problem::MigrationAddsScope)
        );
        assert_eq!(ws.topology, before);
    }
    #[test]
    fn populated_legacy_editor_renders_both_locales_at_minimum_width() {
        let (mut ws, node, end) = router();
        configured(&mut ws, end, "10.20.1.1", 24);
        let pool = DhcpPool::new(
            ip("10.20.1.10"),
            24,
            32,
            Some(ip("10.20.1.1")),
            Some(ip("10.20.2.20")),
            &[],
        )
        .unwrap();
        ws.topology
            .set_running_dhcp_pool(end, Some(pool.clone()))
            .unwrap();
        let before = ws.topology.clone();
        for locale in [Locale::En, Locale::Ru] {
            let mut editor = Editor::default();
            let ctx = egui::Context::default();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(355.0, 500.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical()
                            .show(ui, |ui| editor.show(ui, &mut ws, node, locale));
                        assert!(
                            ui.min_rect().right() <= 355.0,
                            "legacy panel overflow {}",
                            ui.min_rect().right()
                        );
                    });
                },
            );
            assert!(!output.shapes.is_empty());
            assert!(editor.direct_mode);
            assert_eq!(editor.legacy_form.unwrap().original, Some(pool.clone()));
        }
        assert_eq!(ws.topology, before);
    }

    #[test]
    fn quick_fill_filters_non_copper_and_large_named_scopes_but_accepts_copper_slash30() {
        let (mut ws, node, end) = router();
        configured(&mut ws, end, "10.0.0.1", 30);
        let ip_config = ws.topology.interface_ipv4(end, false).unwrap();
        assert!(PoolDraft::from_interface(&ws.topology, end, ip_config).is_some());
        assert!(LegacyDraft::from_interface(&ws.topology, end, ip_config).is_some());
        if let Some(serial) = ws
            .topology
            .node(node)
            .unwrap()
            .ports()
            .iter()
            .find_map(|(port, d)| (d.medium == Medium::Serial).then_some(Endpoint { node, port }))
        {
            configured(&mut ws, serial, "172.31.0.1", 30);
            assert!(
                !copper_ips(&ws.topology, node)
                    .iter()
                    .any(|(end, _, _)| *end == serial)
            );
        }
        configured(&mut ws, end, "10.0.0.1", 8);
        let ip_config = ws.topology.interface_ipv4(end, false).unwrap();
        assert!(PoolDraft::from_interface(&ws.topology, end, ip_config).is_none());
        assert!(LegacyDraft::from_interface(&ws.topology, end, ip_config).is_some());
    }
}
