//! Static vector export of committed workspace geometry, with no executable content.
use crate::{Position, canvas_ui, minimap};
use netlab_topology::{Medium, Profile, Project};
use std::fmt::Write as _;

const MARGIN: i64 = 20;
const MAX_BYTES: usize = 8 * 1024 * 1024;
const TILE_WIDTH: i64 = minimap::TILE.x as i64;
const TILE_HEIGHT: i64 = minimap::TILE.y as i64;

fn xml(output: &mut String, input: impl Iterator<Item = char>) {
    for ch in input {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&apos;"),
            '\t' | '\r' | '\n' => output.push(' '),
            '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}' => {
                output.push(ch);
            }
            _ => output.push('\u{fffd}'),
        }
    }
}

fn accent(profile: Profile) -> &'static str {
    match profile {
        Profile::Computer => "#1e40af",
        Profile::Server => "#4c1d95",
        Profile::Router => "#0f766e",
        Profile::Switch => "#0369a1",
        Profile::Hub | Profile::Repeater | Profile::Bridge => "#475569",
    }
}

fn note_rows(text: &str) -> Vec<String> {
    let mut rows = Vec::new();
    for line in text.split('\n') {
        let chars: Vec<_> = line.chars().collect();
        if chars.is_empty() {
            rows.push(String::new());
        } else {
            rows.extend(chars.chunks(30).map(|part| part.iter().collect()));
        }
    }
    rows
}

fn encode(project: &Project) -> Option<String> {
    let mut positions = project
        .nodes()
        .map(|(_, node)| node.position)
        .chain(project.notes().flat_map(|(_, n)| {
            [
                n.position,
                Position {
                    x: n.position.x.saturating_add(220),
                    y: n.position
                        .y
                        .saturating_add(16 + 18 * note_rows(&n.text).len() as i32),
                },
            ]
        }))
        .chain(project.links().filter_map(|(id, _)| project.cable_bend(id)));
    let Position { x, y } = positions.next()?;
    let (min_x, min_y, max_x, max_y) = positions.fold(
        (x, y, x, y),
        |(min_x, min_y, max_x, max_y), Position { x, y }| {
            (min_x.min(x), min_y.min(y), max_x.max(x), max_y.max(y))
        },
    );
    let lanes = canvas_ui::cable_lanes(project);
    // Include expanded lane bends (and overlap loops) inside the export page.
    // Single-link projects retain their previous coordinates and margins.
    let extra = lanes
        .values()
        .map(|lane| lane.offset(1.0, 14.0).abs().ceil() as i64)
        .max()
        .unwrap_or(0);
    let margin = MARGIN + extra;
    let place = |p: Position| {
        (
            i64::from(p.x) - i64::from(min_x) + margin,
            i64::from(p.y) - i64::from(min_y) + margin,
        )
    };
    let (x, y) = place(Position { x: max_x, y: max_y });
    let w = x + TILE_WIDTH + margin;
    let h = y + TILE_HEIGHT + margin;
    let ratio = (1600.0 / w.max(h) as f64).min(1.0);
    let page_w = (w as f64 * ratio).ceil() as i64;
    let page_h = (h as f64 * ratio).ceil() as i64;
    let mut svg = String::new();
    writeln!(
        svg,
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{page_w}" height="{page_h}" viewBox="0 0 {w} {h}" role="img">
<title>CardBoard NetLab</title>
<rect width="{w}" height="{h}" fill="#f8fafc"/>
<g fill="none" stroke="#64748b" stroke-width="1.5">"##,
    ).ok()?;
    for (id, link) in project.links() {
        let [a, b] = link.ends;
        let (x1, y1) = place(project.node(a.node)?.position);
        let (x2, y2) = place(project.node(b.node)?.position);
        let center_x = TILE_WIDTH / 2;
        let center_y = TILE_HEIGHT / 2;
        let dash = match link.medium {
            Medium::Copper => "",
            Medium::Fiber => r#" stroke-dasharray="8 3""#,
            Medium::Serial => r#" stroke-dasharray="5 3""#,
            Medium::Console => r#" stroke-dasharray="2 3""#,
        };
        let lane = lanes[&id];
        if let Some(bend) = project.cable_bend(id) {
            let (bx, by) = place(bend);
            writeln!(
                svg,
                r#"<path d="M{} {} L{bx} {by} L{} {}"{dash}/>"#,
                x1 + center_x,
                y1 + center_y,
                x2 + center_x,
                y2 + center_y
            )
            .ok()?;
        } else if !lane.parallel() && (x1, y1) != (x2, y2) {
            writeln!(
                svg,
                r#"<path d="M{} {} L{} {}"{dash}/>"#,
                x1 + center_x,
                y1 + center_y,
                x2 + center_x,
                y2 + center_y,
            )
            .ok()?;
        } else {
            let [a, p, q, b] = canvas_ui::cable_vertices(
                [(x1 + center_x) as f64, (y1 + center_y) as f64],
                [(x2 + center_x) as f64, (y2 + center_y) as f64],
                lane,
                1.0,
                14.0,
            );
            writeln!(
                svg,
                r#"<path d="M{:.2} {:.2} L{:.2} {:.2} L{:.2} {:.2} L{:.2} {:.2}"{dash}/>"#,
                a[0], a[1], p[0], p[1], q[0], q[1], b[0], b[1]
            )
            .ok()?;
        }
    }
    svg.push_str("</g>\n");
    for (_, device) in project.nodes() {
        let (x, y) = place(device.position);
        let stroke = accent(device.profile);
        write!(svg, r##"<g transform="translate({x} {y})"><title>"##).ok()?;
        xml(&mut svg, device.name.chars());
        let fit = if device.name.chars().count() > 10 {
            r#" textLength="102" lengthAdjust="spacingAndGlyphs""#
        } else {
            ""
        };
        write!(
            svg,
            r##"</title><rect width="{TILE_WIDTH}" height="{TILE_HEIGHT}" rx="7" fill="#ffffff" stroke="{stroke}" stroke-width="2"/><text x="{}" y="{}" text-anchor="middle" fill="#0f172a" font-family="sans-serif" font-size="12"{fit}>"##,
            TILE_WIDTH / 2, TILE_HEIGHT / 2 + 4,
        ).ok()?;
        // Reserve room for wide glyphs; full text stays available as the SVG title.
        let mut chars = device.name.chars();
        xml(&mut svg, chars.by_ref().take(17));
        if chars.next().is_some() {
            svg.push('…');
        }
        svg.push_str("</text></g>\n");
        if svg.len() > MAX_BYTES {
            return None;
        }
    }
    for (_, note) in project.notes() {
        let (x, y) = place(note.position);
        let rows = note_rows(&note.text);
        let height = 16 + 18 * rows.len();
        write!(svg,r##"<g transform="translate({x} {y})"><rect width="220" height="{height}" rx="5" fill="#fff9e0" stroke="#a87932"/><text x="9" y="18" font-family="sans-serif" font-size="13" fill="#211e18">"##).ok()?;
        for (index, row) in rows.iter().enumerate() {
            let line_y = 18 + 18 * index;
            let fit = if row.chars().count() >= 25 {
                r#" textLength="202" lengthAdjust="spacingAndGlyphs""#
            } else {
                ""
            };
            write!(svg, r#"<tspan x="9" y="{line_y}"{fit}>"#).ok()?;
            xml(&mut svg, row.chars());
            svg.push_str("</tspan>");
        }
        svg.push_str("</text></g>\n");
        if svg.len() > MAX_BYTES {
            return None;
        }
    }
    svg.push_str("</svg>\n");
    (svg.len() <= MAX_BYTES).then_some(svg)
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(super) fn choose_path() -> Option<std::path::PathBuf> {
    rfd::FileDialog::new()
        .add_filter("SVG", &["svg"])
        .set_file_name("topology.svg")
        .save_file()
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(super) fn save(project: &Project, path: &std::path::Path) -> std::io::Result<()> {
    use std::io::{ErrorKind, Write};
    if path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("svg"))
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    #[cfg(windows)]
    netlab_project_format::validate_windows_file(path, true)?;
    let directory = path.parent().ok_or(ErrorKind::InvalidInput)?;
    let document = encode(project).ok_or(ErrorKind::InvalidData)?;
    let mut temp = tempfile::Builder::new()
        .prefix(".netlab-export-")
        .tempfile_in(directory)?;
    temp.write_all(document.as_bytes())?;
    temp.as_file_mut().sync_all()?;
    #[cfg(windows)]
    netlab_project_format::validate_windows_file(path, true)?;
    temp.persist_noclobber(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, Kind, Workspace};
    use netlab_topology::Endpoint;

    fn sample() -> Workspace {
        let mut ws = Workspace::new();
        ws.add(Kind::Pc);
        let pc = ws.selected.unwrap();
        ws.add(Kind::Switch);
        let switch = ws.selected.unwrap();
        ws.add(Kind::Server);
        assert!(ws.change(Change::Rename {
            node: pc,
            name: "Пульт <script>&".into()
        }));
        assert!(ws.change(Change::Move {
            node: pc,
            position: Position { x: -180, y: -70 }
        }));
        assert!(ws.change(Change::Move {
            node: switch,
            position: Position { x: 120, y: 40 }
        }));
        assert!(ws.change(Change::Connect {
            a: Endpoint { node: pc, port: 0 },
            b: Endpoint {
                node: switch,
                port: 0
            },
            cable: None,
        }));
        ws
    }

    #[test]
    fn display_annotations_and_bends_are_escaped_and_exported() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let a = ws.selected.unwrap();
        assert!(ws.add(Kind::Switch));
        let b = ws.selected.unwrap();
        assert!(ws.change(Change::Connect {
            a: Endpoint { node: a, port: 0 },
            b: Endpoint { node: b, port: 0 },
            cable: Some(Medium::Copper)
        }));
        let link = ws.topology.links().next().unwrap().0;
        assert!(ws.change(Change::SetCableBend {
            link,
            bend: Some(Position { x: -120, y: 220 })
        }));
        assert!(ws.change(Change::AddNote {
            position: Position { x: 40, y: 20 },
            text: "<script>&\nСеть".into()
        }));
        let svg = encode(&ws.topology).unwrap();
        assert!(svg.contains("&lt;script&gt;&amp;"));
        assert!(svg.contains("Сеть"));
        assert!(!svg.contains("<script>"));
        assert_eq!(
            svg.lines()
                .find(|line| line.starts_with("<path "))
                .unwrap()
                .matches(" L")
                .count(),
            2
        );
    }

    #[test]
    fn parallel_copper_connections_export_distinct_paths_and_keep_signed_layout() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let a = ws.selected.unwrap();
        assert!(ws.add(Kind::Switch));
        let b = ws.selected.unwrap();
        assert!(ws.change(Change::Move {
            node: a,
            position: Position { x: -150, y: -300 }
        }));
        assert!(ws.change(Change::Move {
            node: b,
            position: Position { x: 180, y: 80 }
        }));
        for port in 0..6 {
            assert!(ws.change(Change::Connect {
                a: Endpoint { node: a, port },
                b: Endpoint { node: b, port },
                cable: Some(Medium::Copper)
            }));
        }
        let original = ws.topology.clone();
        let svg = encode(&ws.topology).unwrap();
        let paths: std::collections::BTreeSet<_> = svg
            .lines()
            .filter(|line| line.starts_with("<path "))
            .collect();
        assert_eq!(paths.len(), 6);
        assert!(paths.iter().all(|path| path.matches(" L").count() == 3));
        assert_eq!(svg, encode(&ws.topology).unwrap());
        assert_eq!(ws.topology, original);
    }

    #[test]
    fn svg_contains_geometry_and_plain_text_only_without_editing() {
        assert!(encode(&Workspace::new().topology).is_none());
        let ws = sample();
        let topology = ws.topology.clone();
        let svg = encode(&topology).unwrap();
        assert_eq!(svg, encode(&topology).unwrap());
        assert_eq!(svg.matches("<path ").count(), 1);
        assert_eq!(svg.matches("<text ").count(), 3); // includes disconnected device
        assert!(svg.contains("translate(20 20)"));
        assert!(svg.contains("translate(320 130)"));
        assert!(svg.contains("M81 47 L381 157"));
        assert!(svg.contains("Пульт &lt;script&gt;&amp;"));
        assert!(!svg.contains("<script"));
        assert!(!svg.contains("href="));
        assert_eq!(ws.topology, topology);
    }

    #[test]
    fn wide_connected_diagram_preserves_layout_and_unicode_after_archive_roundtrip() {
        let mut ws = sample();
        let switch = ws
            .topology
            .nodes()
            .find_map(|(id, node)| (node.profile == Profile::Switch).then_some(id))
            .unwrap();
        assert!(ws.change(Change::Move {
            node: switch,
            position: Position { x: 3820, y: 930 },
        }));
        assert!(ws.change(Change::Rename {
            node: switch,
            name: "Диспетчерский пункт & 🛰".into(),
        }));
        let snapshot = ws.topology.clone();
        let archive =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &snapshot).unwrap();
        let reopened = netlab_project_format::read_from(std::io::Cursor::new(archive.into_inner()))
            .unwrap()
            .project;
        let svg = encode(&reopened).unwrap();
        assert!(svg.contains(r#"width="1600" height="421" viewBox="0 0 4162 1094""#));
        assert!(svg.contains(r#"transform="translate(20 20)""#));
        assert!(svg.contains(r#"transform="translate(4020 1020)""#));
        assert!(svg.contains(r#"d="M81 47 L4081 1047""#));
        assert!(svg.contains("<title>Диспетчерский пункт &amp; 🛰</title>"));
        assert!(svg.contains(">Диспетчерский пун…</text>"));
        assert_eq!(svg.matches("<text ").count(), 3);
        assert_eq!(svg.matches("<path ").count(), 1);
        assert_eq!(svg, encode(&snapshot).unwrap());
        assert_eq!(ws.topology, snapshot);
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn export_creates_only_new_svg_and_does_not_replace_project_or_external_file() {
        let ws = sample();
        let dir = tempfile::tempdir().unwrap();
        let project_path = dir.path().join("homework.cnl");
        std::fs::write(&project_path, b"preserve").unwrap();
        assert!(save(&ws.topology, &project_path).is_err());
        assert_eq!(std::fs::read(project_path).unwrap(), b"preserve");
        let svg_path = dir.path().join("topology.svg");
        save(&ws.topology, &svg_path).unwrap();
        let svg = std::fs::read_to_string(&svg_path).unwrap();
        assert_eq!(svg, encode(&ws.topology).unwrap());
        assert_eq!(
            save(&ws.topology, &svg_path).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read_to_string(svg_path).unwrap(), svg);
    }
}
