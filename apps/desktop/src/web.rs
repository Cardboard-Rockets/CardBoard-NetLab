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
        match &self.dhcp {
            Some((revision, runtime)) if *revision == self.revision => runtime.browse(client, url),
            _ => http::browse(&self.topology, client, url),
        }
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
}

impl Browser {
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &Workspace,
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
        ui.separator();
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
                        "DNS: obtain a DHCP address first or open a literal IPv4 address.",
                        "DNS: сначала получите адрес по DHCP или откройте сайт по IPv4.",
                    ),
                    http::Failure::Dns(dns::Error::NoDnsOption) => tr(
                        "DNS: no server was supplied in the DHCP lease.",
                        "DNS: сервер не указан в аренде DHCP.",
                    ),
                    http::Failure::Dns(_) | http::Failure::DnsTimeout => tr(
                        "DNS: the virtual DNS server did not answer.",
                        "DNS: виртуальный DNS-сервер не ответил.",
                    ),
                    http::Failure::NxDomain => tr(
                        "DNS: the name does not exist (NXDOMAIN).",
                        "DNS: такого имени нет (NXDOMAIN).",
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
                            if phase.truncated {
                                ui.weak(locale.get(crate::Text::TraceTruncated));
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
    truncated: bool,
}

fn trace_phases(visit: &http::Visit, locale: Locale) -> Vec<TracePhase<'_>> {
    let mut phases = Vec::new();
    if let Some(report) = &visit.dns {
        phases.push(TracePhase {
            title: label(locale, "DNS request", "Запрос DNS"),
            entries: &report.query.trace,
            truncated: report.query.trace_truncated,
        });
        if let Some(reply) = &report.reply {
            phases.push(TracePhase {
                title: label(locale, "DNS response", "Ответ DNS"),
                entries: &reply.trace,
                truncated: reply.trace_truncated,
            });
        }
    }
    if let Some(tcp) = &visit.tcp {
        phases.push(TracePhase {
            title: "TCP / HTTP",
            entries: &tcp.trace,
            truncated: tcp.trace_truncated,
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
    use super::*;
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
