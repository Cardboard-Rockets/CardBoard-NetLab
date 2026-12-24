use crate::{Endpoint, Locale, NodeId, Workspace, egui, services::label};
use netlab_packet_core::{dns, http};
use netlab_topology::http::{Config, FileError, MAX_PAGE_BYTES, Path};

impl Workspace {
    fn update_site(&mut self, id: NodeId, config: Config) -> bool {
        let previous = self.topology.clone();
        if self
            .topology
            .set_running_http_config(id, Some(config.clone()))
            .is_err()
        {
            return false;
        }
        if previous != self.topology {
            self.record_history(previous);
            if let Some((revision, runtime)) = &mut self.dhcp {
                if runtime.refresh_http_config(id, Some(config)).is_ok() {
                    *revision = self.revision;
                } else {
                    self.dhcp = None;
                }
            }
        }
        true
    }

    fn visit(&self, id: NodeId, url: &http::Url) -> http::Visit {
        let client = Endpoint { node: id, port: 0 };
        let project = self.service_project();
        let resolver = self
            .dhcp_address(id)
            .and_then(|lease| lease.dns)
            .or_else(|| self.topology.host_dns(id, false));
        http::browse_with_resolver(&project, client, url, resolver)
    }
}

#[derive(Default)]
pub(crate) struct SiteEditor {
    initialized: bool,
    path: String,
    body: String,
    error: Option<EditError>,
}

enum EditError {
    Path,
    File(FileError),
    Service,
}

impl SiteEditor {
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |a, b| label(locale, a, b);
        let mut config = workspace
            .topology
            .http_config(node, false)
            .cloned()
            .unwrap_or_default();
        if !self.initialized {
            self.initialized = true;
            self.path = "/index.html".into();
            self.body = config
                .files
                .get(&Path::parse(&self.path).unwrap())
                .unwrap_or_default()
                .into();
        }
        ui.heading(tr("HTTP service", "Служба HTTP"));
        if ui
            .checkbox(&mut config.enabled, tr("Enable HTTP", "Включить HTTP"))
            .changed()
            && !workspace.update_site(node, config.clone())
        {
            self.error = Some(EditError::Service);
        }
        egui::ComboBox::from_id_salt(("web-files", node.get()))
            .selected_text(tr("Open a virtual file", "Открыть виртуальный файл"))
            .show_ui(ui, |ui| {
                for (path, body) in config.files.iter() {
                    if ui
                        .selectable_label(path.as_str() == self.path, path.as_str())
                        .clicked()
                    {
                        self.path = path.as_str().into();
                        self.body = body.into();
                        self.error = None;
                    }
                }
            });
        ui.horizontal(|ui| {
            ui.label(tr("Path", "Путь"));
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.path)
                        .desired_width(220.0)
                        .char_limit(96),
                )
                .changed()
            {
                self.error = None;
            }
        });
        if ui
            .add(
                egui::TextEdit::multiline(&mut self.body)
                    .code_editor()
                    .desired_rows(5)
                    .desired_width(f32::INFINITY)
                    .char_limit(MAX_PAGE_BYTES),
            )
            .changed()
        {
            self.error = None;
        }
        ui.weak(format!(
            "{}/{} {}",
            self.body.len(),
            MAX_PAGE_BYTES,
            tr(
                "bytes · HTML or TXT · 8 files",
                "байт · HTML или TXT · 8 файлов"
            )
        ));
        let path = Path::parse(&self.path);
        ui.horizontal_wrapped(|ui| {
            if ui.button(tr("Save page", "Сохранить страницу")).clicked() {
                self.error = (|| {
                    let path = path.clone().ok_or(EditError::Path)?;
                    config
                        .files
                        .put(path, self.body.clone())
                        .map_err(EditError::File)?;
                    workspace
                        .update_site(node, config.clone())
                        .then_some(())
                        .ok_or(EditError::Service)
                })()
                .err();
            }
            if ui
                .add_enabled(
                    path.as_ref()
                        .is_some_and(|p| p.as_str() != "/" && config.files.get(p).is_some()),
                    egui::Button::new(tr("Delete", "Удалить")),
                )
                .clicked()
                && let Some(path) = path
            {
                config.files.remove(&path);
                if workspace.update_site(node, config) {
                    self.body.clear();
                    self.error = None;
                } else {
                    self.error = Some(EditError::Service);
                }
            }
        });
        if let Some(error) = &self.error {
            let msg = match error {
                EditError::Path => tr(
                    "Enter a path such as /index.html.",
                    "Введите путь, например /index.html.",
                ),
                EditError::File(FileError::UnsupportedExtension) => tr(
                    "Use .html, .htm or .txt.",
                    "Используйте .html, .htm или .txt.",
                ),
                EditError::File(FileError::InvalidText) => tr(
                    "The file contains unsupported control characters.",
                    "В файле есть недопустимые управляющие символы.",
                ),
                EditError::File(FileError::FileTooLarge) => tr(
                    "The file exceeds 1200 bytes.",
                    "Размер файла превышает 1200 байт.",
                ),
                EditError::File(FileError::TooManyFiles) => tr(
                    "The server already has eight files.",
                    "На сервере уже восемь файлов.",
                ),
                EditError::Service => tr(
                    "The HTTP change was not applied.",
                    "Не удалось применить настройки HTTP.",
                ),
            };
            ui.colored_label(ui.visuals().error_fg_color, msg);
        }
    }
}

#[derive(Default)]
pub(crate) struct Browser {
    input: String,
    last: Option<String>,
    result: Option<Result<http::Visit, ()>>,
    wan: crate::wan::Browser,
}

impl Browser {
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) -> egui::scroll_area::ScrollAreaOutput<()> {
        egui::ScrollArea::vertical()
            .id_salt(("virtual-web-app", node.get()))
            .auto_shrink([false, false])
            .show(ui, |ui| self.show_content(ui, workspace, node, locale))
    }

    fn show_content(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |a, b| label(locale, a, b);
        ui.heading(tr("Virtual web browser", "Виртуальный браузер"));
        ui.weak(tr(
            "Only sites inside this project. No external resources or scripts.",
            "Только сайты внутри проекта. Внешние ресурсы и скрипты не загружаются.",
        ));
        let mut go = false;
        let mut reload = false;
        ui.horizontal_wrapped(|ui| {
            let input = ui.add(
                egui::TextEdit::singleline(&mut self.input)
                    .desired_width(190.0)
                    .char_limit(360)
                    .hint_text("http://lab.test"),
            );
            go = (input.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)))
                || ui.button(tr("Go", "Открыть")).clicked();
            reload = ui
                .add_enabled(
                    self.last.is_some(),
                    egui::Button::new(tr("Reload", "Обновить")),
                )
                .clicked();
        });
        if go || reload {
            if reload && let Some(last) = &self.last {
                self.input.clone_from(last);
            }
            self.result = Some(
                http::Url::parse(self.input.trim())
                    .map(|url| {
                        self.last = Some(self.input.trim().into());
                        workspace.visit(node, &url)
                    })
                    .ok_or(()),
            );
        }
        // A normal virtual page must stay above the optional real-network
        // controls. The whole app scrolls if either section grows.
        ui.separator();
        self.show_virtual_result(ui, workspace, node, locale);
        ui.separator();
        self.wan.show(ui, workspace, node, locale);
    }

    fn show_virtual_result(
        &self,
        ui: &mut egui::Ui,
        workspace: &Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |a, b| label(locale, a, b);
        let Some(result) = &self.result else {
            return;
        };
        let Ok(visit) = result else {
            ui.colored_label(
                ui.visuals().error_fg_color,
                tr(
                    "Enter an HTTP address, e.g. http://lab.test.",
                    "Введите адрес HTTP, например http://lab.test.",
                ),
            );
            return;
        };
        match &visit.result {
            Ok(page) => {
                let status = match page.status {
                    200 => "200 OK",
                    404 => "404 Not Found",
                    _ => "400 Bad Request",
                };
                ui.label(egui::RichText::new(status).strong());
                egui::ScrollArea::vertical()
                    .max_height(220.0)
                    .show(ui, |ui| {
                        if page.html {
                            for (heading, text) in inert_html(&page.body) {
                                if heading {
                                    ui.heading(text);
                                } else {
                                    ui.label(text);
                                }
                            }
                        } else if page.status == 404 {
                            ui.label(tr(
                                "File not found on the virtual server.",
                                "Файл не найден на виртуальном сервере.",
                            ));
                        } else {
                            ui.label(&page.body);
                        }
                    });
            }
            Err(error) => {
                let message = match error {
                    http::Failure::Dns(dns::Error::NoLease) => tr(
                        "DNS: configure a DNS server or open a literal IPv4 address.",
                        "DNS: настройте DNS-сервер или откройте сайт по IPv4.",
                    ),
                    http::Failure::Dns(dns::Error::NoDnsOption) => tr(
                        "DNS: no resolver is configured or supplied by DHCP.",
                        "DNS: сервер не настроен и не передан через DHCP.",
                    ),
                    http::Failure::Dns(_) | http::Failure::DnsTimeout => tr(
                        "DNS: the virtual DNS server did not answer.",
                        "DNS: виртуальный DNS-сервер не ответил.",
                    ),
                    http::Failure::NxDomain => tr(
                        "DNS: the name does not exist (NXDOMAIN).",
                        "DNS: такого имени нет (NXDOMAIN).",
                    ),
                    http::Failure::DnsNoData => tr(
                        "DNS: the name exists but has no IPv4 address (A record).",
                        "DNS: имя существует, но у него нет записи A с адресом IPv4.",
                    ),
                    http::Failure::DnsTruncated => tr(
                        "DNS reply exceeds the virtual UDP limit.",
                        "Ответ DNS не поместился в виртуальный UDP-пакет.",
                    ),
                    http::Failure::Refused => tr(
                        "TCP: connection refused. Is HTTP enabled on the server?",
                        "TCP: соединение отклонено. Проверьте, включён ли HTTP.",
                    ),
                    http::Failure::Dropped(_) | http::Failure::Network(_) => tr(
                        "TCP: destination unreachable. Check IPv4 and links.",
                        "TCP: узел недоступен. Проверьте IPv4 и соединения.",
                    ),
                    http::Failure::InvalidResponse => tr(
                        "HTTP: invalid virtual response.",
                        "HTTP: некорректный виртуальный ответ.",
                    ),
                };
                ui.colored_label(ui.visuals().error_fg_color, message);
            }
        }
        ui.separator();
        egui::CollapsingHeader::new(tr("Packet trace", "Трасса пакетов"))
            .id_salt(("web-trace", node.get()))
            .show(ui, |ui| {
                let phases = trace_phases(visit, locale);
                if phases.is_empty() {
                    ui.weak(tr("No packets were sent.", "Пакеты не отправлялись."));
                }
                egui::ScrollArea::both()
                    .id_salt(("web-trace-rows", node.get()))
                    .max_height(150.0)
                    .show(ui, |ui| {
                        for phase in phases {
                            ui.strong(phase.title);
                            for (router, counters) in phase.nat_hits {
                                let fallback = format!("#{}", router.get());
                                let name = workspace
                                    .topology
                                    .node(*router)
                                    .map_or(fallback.as_str(), |item| item.name.as_str());
                                ui.weak(format!(
                                    "NAT · {name} · {}: {} · {}: {} · {}: {}",
                                    tr("outbound", "исходящие"),
                                    counters.outbound,
                                    tr("inbound", "входящие"),
                                    counters.inbound,
                                    tr("unavailable", "без трансляции"),
                                    counters.unavailable,
                                ));
                            }
                            for (i, event) in trace_rows(phase.entries) {
                                if i == TRACE_EDGE && phase.entries.len() > 2 * TRACE_EDGE {
                                    ui.weak(format!(
                                        "{}: {}",
                                        tr("Middle events hidden", "Скрыто промежуточных событий"),
                                        phase.entries.len() - 2 * TRACE_EDGE
                                    ));
                                }
                                ui.monospace(crate::lab_trace(locale, event));
                            }
                            if phase.omitted > 0 {
                                ui.weak(format!(
                                    "{}: {}",
                                    locale.get(crate::Text::TraceTruncated),
                                    phase.omitted
                                ));
                            }
                        }
                    });
            });
    }
}

const TRACE_EDGE: usize = 60;

struct TracePhase<'a> {
    title: &'static str,
    entries: &'a [netlab_packet_core::Entry],
    nat_hits: &'a netlab_packet_core::observations::NatHits,
    omitted: usize,
}

fn trace_phases(visit: &http::Visit, locale: Locale) -> Vec<TracePhase<'_>> {
    let mut phases = Vec::new();
    if let Some(report) = &visit.dns {
        phases.push(TracePhase {
            title: label(locale, "DNS request", "Запрос DNS"),
            entries: &report.query.trace,
            nat_hits: &report.query.nat_hits,
            omitted: report.query.trace_omitted,
        });
        if let Some(reply) = &report.reply {
            phases.push(TracePhase {
                title: label(locale, "DNS response", "Ответ DNS"),
                entries: &reply.trace,
                nat_hits: &reply.nat_hits,
                omitted: reply.trace_omitted,
            });
        }
    }
    if let Some(tcp) = &visit.tcp {
        phases.push(TracePhase {
            title: "TCP / HTTP",
            entries: &tcp.trace,
            nat_hits: &tcp.nat_hits,
            omitted: tcp.trace_omitted,
        });
    }
    phases
}

fn trace_rows(
    entries: &[netlab_packet_core::Entry],
) -> impl Iterator<Item = (usize, &netlab_packet_core::Entry)> {
    let split = if entries.len() > 2 * TRACE_EDGE {
        TRACE_EDGE
    } else {
        entries.len()
    };
    let tail = if split < entries.len() {
        entries.len() - TRACE_EDGE
    } else {
        entries.len()
    };
    entries[..split].iter().chain(&entries[tail..]).enumerate()
}

// Converts a tiny static subset to native labels. Never passes HTML to a
// renderer, creates a link widget or acts on any attributes.
fn inert_html(body: &str) -> Vec<(bool, String)> {
    fn emit(out: &mut Vec<(bool, String)>, heading: bool, text: &mut String) {
        let normalized = text
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&nbsp;", " ")
            .replace("&amp;", "&");
        if !normalized.is_empty() {
            out.push((heading, normalized));
        }
        text.clear();
    }
    let mut out = Vec::new();
    let mut text = String::new();
    let mut heading = false;
    let mut hidden: Option<&str> = None;
    let mut rest = body;
    while let Some((before, after)) = rest.split_once('<') {
        if hidden.is_none() {
            text.push_str(before);
        }
        if let Some(comment) = after.strip_prefix("!--") {
            let Some((_, tail)) = comment.split_once("-->") else {
                return out;
            };
            rest = tail;
            continue;
        }
        let Some((tag, tail)) = after.split_once('>') else {
            rest = &rest[before.len()..];
            break;
        };
        rest = tail;
        let name = tag
            .split_ascii_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if let Some(closed) = hidden {
            if name == closed {
                hidden = None;
            }
            continue;
        }
        match name.as_str() {
            "script" => hidden = Some("/script"),
            "style" => hidden = Some("/style"),
            "head" => hidden = Some("/head"),
            "h1" | "h2" | "h3" => {
                emit(&mut out, heading, &mut text);
                heading = true;
            }
            "/h1" | "/h2" | "/h3" => {
                emit(&mut out, heading, &mut text);
                heading = false;
            }
            "p" | "/p" | "br" | "div" | "/div" | "li" | "/li" => emit(&mut out, heading, &mut text),
            _ => {}
        }
    }
    if hidden.is_none() {
        text.push_str(rest);
    }
    emit(&mut out, heading, &mut text);
    out
}

#[cfg(test)]
mod tests {

    #[test]
    fn dhcp_and_static_dns_browse_real_rip_network_and_cnl_roundtrip() {
        use crate::services::service_lab::{CLIENT, NAME, SERVER, routed_lease};
        let (mut ws, pc, _server) = routed_lease();
        let url = http::Url::parse(&format!("http://{NAME}/index.html")).unwrap();
        let assert_visit = |ws: &Workspace| {
            let visit = ws.visit(pc, &url);
            assert!(
                visit.dns.is_some(),
                "hostname lookup must traverse the virtual DNS service"
            );
            assert!(
                visit.tcp.is_some(),
                "HTTP request must traverse the virtual TCP service"
            );
            assert_eq!(visit.result.unwrap().body, "<h1>Service fixture</h1>");
        };
        let before = ws.topology.clone();
        assert_visit(&ws);
        assert_eq!(ws.topology, before);
        assert!(ws.topology.host_dns(pc, false).is_none());
        assert!(ws.release_ipv4(pc).unwrap());
        assert!(ws.visit(pc, &url).result.is_err());

        // Manual DNS is a persisted, independent host config.
        assert!(ws.auto_ipv4(pc, false));
        let previous = ws.topology.clone();
        ws.topology
            .set_running_host_ipv4(pc, netlab_topology::HostIpv4::new(CLIENT, 24).ok())
            .unwrap();
        ws.topology
            .set_running_host_gateway(pc, Some([10, 20, 1, 1].into()))
            .unwrap();
        ws.topology.set_running_host_dns(pc, Some(SERVER)).unwrap();
        ws.record_if_changed(previous);
        let mut rip = netlab_packet_core::rip::Session::new(&ws.topology).unwrap();
        rip.advance(crate::Tick(
            1_000_000 / netlab_simulation_core::MICROS_PER_TICK,
        ))
        .unwrap();
        ws.rip = Some(rip);
        assert_visit(&ws);
        let mut terminal = crate::pc::ComputerDesktop::default();
        assert!(
            terminal
                .command(&mut ws, pc, &format!("nslookup {NAME}"), Locale::En)
                .iter()
                .any(|line| line.contains(&SERVER.to_string()))
        );
        assert!(
            terminal.command(&mut ws, pc, &format!("ping {NAME}"), Locale::En)[0]
                .starts_with("Reply from")
        );
        let saved = netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
            .unwrap();
        let reopened = netlab_project_format::read_from(saved).unwrap().project;
        assert_eq!(reopened.host_dns(pc, false), Some(SERVER));

        // Removing the actual learned route source is not a service-only
        // change and must not leave a hidden forwarding shortcut.
        let router = ws
            .topology
            .nodes()
            .find(|(_, node)| node.profile == crate::Profile::Router)
            .unwrap()
            .0;
        let previous = ws.topology.clone();
        ws.topology.set_running_rip_config(router, None).unwrap();
        ws.record_if_changed(previous);
        assert!(ws.rip.is_none());
        assert!(ws.visit(pc, &url).result.is_err());
    }

    use super::*;
    #[test]
    fn browser_keeps_virtual_page_before_expanded_wan_and_scrolls_to_dns_controls() {
        use crate::services::service_lab::{NAME, routed_lease};
        let (mut ws, pc, _) = routed_lease();
        let address = format!("http://{NAME}/index.html");
        let original = ws.topology.clone();
        for locale in [Locale::Ru, Locale::En] {
            let visit = ws.visit(pc, &http::Url::parse(&address).unwrap());
            assert_eq!(visit.result.as_ref().unwrap().status, 200);
            let mut browser = Browser {
                input: address.clone(),
                result: Some(Ok(visit)),
                ..Default::default()
            };
            let ctx = egui::Context::default();
            crate::appearance::install(&ctx);
            ctx.style_mut(|style| style.animation_time = 0.0);
            let frame =
                |browser: &mut Browser, ws: &mut Workspace, width: f32, height: f32, events| {
                    let mut scroll = None;
                    let output = ctx.run(
                        egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(
                                egui::Pos2::ZERO,
                                egui::vec2(width, height),
                            )),
                            events,
                            ..Default::default()
                        },
                        |ctx| {
                            egui::CentralPanel::default().show(ctx, |ui| {
                                // Physical device window/user app header is outside the browser.
                                ui.add_space(92.0);
                                scroll = Some(browser.show(ui, ws, pc, locale));
                            });
                        },
                    );
                    (output, scroll.unwrap())
                };
            let text = |output: &egui::FullOutput, caption: &str| {
                output
                    .shapes
                    .iter()
                    .find_map(|clipped| match &clipped.shape {
                        egui::Shape::Text(shape) if shape.galley.text() == caption => {
                            Some((shape.visual_bounding_rect(), clipped.clip_rect))
                        }
                        _ => None,
                    })
            };
            let wan_heading = label(
                locale,
                "Real WAN • explicit requests only",
                "Реальный WAN • только явные запросы",
            );
            let dns_button = label(locale, "Real DNS query", "Реальный DNS-запрос");
            // Open the disclosure with ample room first; the current warning
            // is intentionally detailed and can itself require scrolling.
            let (initial, _) = frame(&mut browser, &mut ws, 650.0, 900.0, vec![]);
            let (header, header_clip) = text(&initial, wan_heading).expect("visible WAN heading");
            assert!(header_clip.contains_rect(header));
            let p = header.center();
            let click = |pressed| egui::Event::PointerButton {
                pos: p,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let _ = frame(
                &mut browser,
                &mut ws,
                650.0,
                900.0,
                vec![egui::Event::PointerMoved(p), click(true)],
            );
            let _ = frame(&mut browser, &mut ws, 650.0, 900.0, vec![click(false)]);
            let (expanded_large, _) = frame(&mut browser, &mut ws, 650.0, 900.0, vec![]);
            assert!(
                text(
                    &expanded_large,
                    label(locale, "Real HTTP(S) GET", "Реальный HTTP(S) GET")
                )
                .is_some(),
                "WAN disclosure actually expanded at {locale:?}; rendered: {:?}",
                expanded_large
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::Text(t) => Some(t.galley.text()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            );
            let header = text(&expanded_large, wan_heading).unwrap().0;
            assert!(text(&expanded_large, "200 OK").unwrap().0.bottom() < header.top());
            assert!(text(&expanded_large, "Service fixture").unwrap().0.bottom() < header.top());
            let (expanded, _) = frame(&mut browser, &mut ws, 650.0, 500.0, vec![]);
            let (status, clip) =
                text(&expanded, "200 OK").expect("visible virtual status at default window size");
            assert!(clip.contains_rect(status));
            let (body, body_clip) = text(&expanded, "Service fixture")
                .expect("visible rendered virtual page at default window size");
            assert!(body_clip.contains_rect(body));

            let (_, narrow) = frame(&mut browser, &mut ws, 355.0, 240.0, vec![]);
            assert!(narrow.content_size.y > narrow.inner_rect.height());
            let mut scroll_state = egui::scroll_area::State::load(&ctx, narrow.id).unwrap();
            scroll_state.offset.y = narrow.content_size.y;
            scroll_state.store(&ctx, narrow.id);
            let mut dns_visible = false;
            for _ in 0..3 {
                let (bottom, _) = frame(&mut browser, &mut ws, 355.0, 240.0, vec![]);
                dns_visible |=
                    text(&bottom, dns_button).is_some_and(|(rect, clip)| clip.contains_rect(rect));
            }
            assert!(
                dns_visible,
                "Real DNS form must remain reachable at short viewport: {locale:?}"
            );
            assert_eq!(ws.topology, original);
        }
    }

    #[test]
    fn large_trace_shows_opening_and_final_events_without_rendering_the_middle() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(crate::Kind::Pc));
        let endpoint = Endpoint {
            node: workspace.selected.unwrap(),
            port: 0,
        };
        let entries = (0..4096)
            .map(|time| netlab_packet_core::Entry {
                time: netlab_simulation_core::Tick(time),
                action: netlab_packet_core::Action::Learned { at: endpoint },
            })
            .collect::<Vec<_>>();
        let displayed = trace_rows(&entries)
            .map(|(_, event)| event.time.0)
            .collect::<Vec<_>>();
        assert_eq!(displayed.len(), 2 * TRACE_EDGE);
        assert_eq!(
            (
                displayed[0],
                displayed[TRACE_EDGE - 1],
                displayed[TRACE_EDGE],
                *displayed.last().unwrap()
            ),
            (0, 59, 4036, 4095)
        );
        assert_eq!(trace_rows(&entries[..65]).count(), 65);
    }

    #[test]
    fn inert_labels_show_structure_without_links_or_active_content() {
        assert_eq!(
            inert_html(
                "<head><title>Title</title></head><h1>NetLab</h1><p>Hello &amp; <a href='https://invalid'>world</a><script>hidden</script><!-- hidden --><img src='http://invalid'/></p>"
            ),
            vec![(true, "NetLab".into()), (false, "Hello & world".into())]
        );
        assert_eq!(inert_html("<p>2 &lt; 3</p>"), vec![(false, "2 < 3".into())]);
    }
}
