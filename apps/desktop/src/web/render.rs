//! Native, inert document renderer for the isolated simulated web browser.
//! No WebView, external URL loader, JavaScript, filesystem APIs or script
//! execution. Every linked resource supplied here was fetched by virtual HTTP.
use crate::{Locale, egui, services::label};
use netlab_packet_core::http::{Resource, Url, Visit};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
enum PageUrl {
    Virtual(Url),
    Real(crate::wan::WebUrl),
}
impl PageUrl {
    fn as_string(&self) -> String {
        match self {
            Self::Virtual(url) => url.as_string(),
            Self::Real(url) => url.as_string(),
        }
    }
    fn resolve_relative(&self, reference: &str) -> Option<Self> {
        match self {
            Self::Virtual(url) => url.resolve_relative(reference).map(Self::Virtual),
            Self::Real(url) => url.resolve(reference).map(Self::Real),
        }
    }
    fn navigate(&self, reference: &str) -> Option<Self> {
        match self {
            Self::Virtual(_) if reference.starts_with("http://") => {
                Url::parse(reference).map(Self::Virtual)
            }
            _ => self.resolve_relative(reference),
        }
    }
}
struct Fetched {
    resource: Resource,
    transactions: usize,
    final_url: PageUrl,
}

const MAX_NODES: usize = 4096;
const MAX_DEPTH: usize = 48;
const MAX_ASSETS: usize = 64;
const MAX_PAGE_ASSETS: usize = 24 * 1024 * 1024;
const MAX_DECODE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
struct Element {
    tag: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<Element>,
}

fn entity_text(text: &str) -> String {
    text.replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn tag_end(source: &str) -> Option<usize> {
    let mut quote = None;
    for (at, ch) in source.char_indices() {
        if let Some(active) = quote {
            if active == ch {
                quote = None;
            }
            continue;
        }
        if matches!(ch, '\'' | '"') {
            quote = Some(ch);
        } else if ch == '>' {
            return Some(at);
        }
    }
    None
}

fn attributes(source: &str) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let mut rest = source.trim();
    while !rest.is_empty() && attrs.len() < 32 {
        if rest.starts_with('/') {
            break;
        }
        let end = rest
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '=' | '/' | '>'))
            .unwrap_or(rest.len());
        if end == 0 {
            break;
        }
        let name = rest[..end].to_ascii_lowercase();
        rest = rest[end..].trim_start();
        let mut value = String::new();
        if let Some(after) = rest.strip_prefix('=') {
            rest = after.trim_start();
            if let Some(quote) = rest.chars().next().filter(|ch| matches!(ch, '\'' | '"')) {
                let after = &rest[quote.len_utf8()..];
                if let Some(end) = after.find(quote) {
                    value = entity_text(&after[..end]);
                    rest = after[end + quote.len_utf8()..].trim_start();
                } else {
                    break;
                }
            } else {
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                value = entity_text(&rest[..end]);
                rest = rest[end..].trim_start();
            }
        }
        // Only ordinary bounded attribute values; event handlers never used.
        if name.len() <= 64 && value.len() <= 8192 && !name.starts_with("on") {
            attrs.entry(name).or_insert(value);
        }
    }
    attrs
}

fn close(stack: &mut Vec<Element>) {
    if stack.len() > 1 {
        let node = stack.pop().unwrap();
        stack.last_mut().unwrap().children.push(node);
    }
}

fn parse_html(html: &str) -> Element {
    let mut stack = vec![Element {
        tag: "document".into(),
        ..Default::default()
    }];
    let mut rest = html;
    let mut nodes = 0;
    while !rest.is_empty() && nodes < MAX_NODES {
        let Some(at) = rest.find('<') else {
            if !rest.is_empty() {
                stack.last_mut().unwrap().children.push(Element {
                    tag: "#text".into(),
                    text: entity_text(rest),
                    ..Default::default()
                });
            }
            break;
        };
        if at > 0 {
            stack.last_mut().unwrap().children.push(Element {
                tag: "#text".into(),
                text: entity_text(&rest[..at]),
                ..Default::default()
            });
            nodes += 1;
        }
        rest = &rest[at + 1..];
        if let Some(comment) = rest.strip_prefix("!--") {
            if let Some(end) = comment.find("-->") {
                rest = &comment[end + 3..];
                continue;
            }
            break;
        }
        let Some(end) = tag_end(rest) else {
            break;
        };
        let raw = rest[..end].trim();
        rest = &rest[end + 1..];
        if raw.starts_with(['!', '?']) {
            continue;
        }
        if let Some(end_tag) = raw.strip_prefix('/') {
            let name = end_tag
                .split_ascii_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if let Some(index) = stack
                .iter()
                .rposition(|node| node.tag == name)
                .filter(|i| *i > 0)
            {
                while stack.len() > index {
                    close(&mut stack);
                }
            }
            continue;
        }
        let name_end = raw
            .find(|ch: char| ch.is_whitespace() || ch == '/')
            .unwrap_or(raw.len());
        let name = raw[..name_end].to_ascii_lowercase();
        if name.is_empty()
            || !name
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
        {
            continue;
        }
        let attrs = attributes(&raw[name_end..]);
        nodes += 1;
        // Raw script/style text is never interpreted as markup or executable.
        if matches!(
            name.as_str(),
            "script" | "style" | "iframe" | "object" | "template"
        ) {
            let lower = rest.to_ascii_lowercase();
            let marker = format!("</{name}");
            let Some(at) = lower.find(&marker) else {
                break;
            };
            if name == "style" {
                stack.last_mut().unwrap().children.push(Element {
                    tag: name,
                    attrs,
                    text: rest[..at].into(),
                    children: vec![],
                });
            }
            let Some(end) = rest[at..].find('>') else {
                break;
            };
            rest = &rest[at + end + 1..];
            continue;
        }
        let node = Element {
            tag: name.clone(),
            attrs,
            ..Default::default()
        };
        if raw.ends_with('/')
            || matches!(
                name.as_str(),
                "img"
                    | "br"
                    | "hr"
                    | "meta"
                    | "link"
                    | "input"
                    | "source"
                    | "area"
                    | "wbr"
                    | "base"
                    | "embed"
            )
            || stack.len() >= MAX_DEPTH
        {
            stack.last_mut().unwrap().children.push(node);
        } else {
            stack.push(node);
        }
    }
    while stack.len() > 1 {
        close(&mut stack);
    }
    stack.pop().unwrap_or_default()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AssetKind {
    Style,
    Image,
    Audio,
}
#[derive(Clone)]
struct Reference {
    kind: AssetKind,
    value: String,
}
fn references(node: &Element, out: &mut Vec<Reference>) {
    let attr = |name: &str| {
        node.attrs
            .get(name)
            .filter(|value| !value.is_empty())
            .cloned()
    };
    let value = match node.tag.as_str() {
        "link"
            if node
                .attrs
                .get("rel")
                .is_some_and(|value| value.eq_ignore_ascii_case("stylesheet")) =>
        {
            attr("href").map(|value| Reference {
                kind: AssetKind::Style,
                value,
            })
        }
        "img" => attr("src").map(|value| Reference {
            kind: AssetKind::Image,
            value,
        }),
        "audio" | "source" => attr("src").map(|value| Reference {
            kind: AssetKind::Audio,
            value,
        }),
        _ => None,
    };
    if let Some(value) = value {
        out.push(value);
    }
    for child in &node.children {
        references(child, out);
    }
}

#[derive(Clone, Debug)]
struct Rule {
    selector: String,
    spec: u16,
    order: usize,
    props: Vec<(String, String)>,
}

fn declarations(text: &str) -> Vec<(String, String)> {
    text.split(';')
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            let name = name.trim().to_ascii_lowercase();
            let value = value
                .trim()
                .trim_end_matches("!important")
                .trim()
                .to_owned();
            (!name.is_empty() && !value.is_empty() && name.len() < 64 && value.len() <= 4096)
                .then_some((name, value))
        })
        .take(128)
        .collect()
}
fn css_url(value: &str) -> Option<&str> {
    let (_, after) = value.split_once("url(")?;
    let (inside, _) = after.split_once(')')?;
    let inside = inside.trim().trim_matches(['\'', '"']);
    (!inside.is_empty()).then_some(inside)
}

fn css_references(text: &str, base: &PageUrl, out: &mut Vec<Reference>) {
    let mut rest = text;
    while let Some((_, after)) = rest.split_once("url(") {
        let Some((inside, tail)) = after.split_once(')') else {
            break;
        };
        let href = inside.trim().trim_matches(['\'', '"']);
        if let Some(url) = base.resolve_relative(href) {
            out.push(Reference {
                kind: AssetKind::Image,
                value: url.as_string(),
            });
        }
        if out.len() >= MAX_ASSETS {
            break;
        }
        rest = tail;
    }
}

fn inline_css_refs(node: &Element, base: &PageUrl, refs: &mut Vec<Reference>) {
    if node.tag == "style" {
        css_references(&node.text, base, refs);
    }
    if let Some(style) = node.attrs.get("style") {
        css_references(style, base, refs);
    }
    for child in &node.children {
        inline_css_refs(child, base, refs);
    }
}

fn canonical_css_props(props: &mut [(String, String)], base: &PageUrl) {
    for (name, value) in props {
        if matches!(name.as_str(), "background" | "background-image")
            && let Some(href) = css_url(value)
            && let Some(url) = base.resolve_relative(href)
        {
            *value = format!("url({})", url.as_string());
        }
    }
}

fn stylesheet(text: &str, rules: &mut Vec<Rule>, base: Option<&PageUrl>) {
    let mut cleaned = String::new();
    let mut remaining = text;
    while let Some((before, after)) = remaining.split_once("/*") {
        cleaned.push_str(before);
        if let Some((_, tail)) = after.split_once("*/") {
            remaining = tail;
        } else {
            remaining = "";
            break;
        }
    }
    cleaned.push_str(remaining);
    let mut rest = cleaned.as_str();
    while let Some((selectors, after)) = rest.split_once('{') {
        let Some((body, tail)) = after.split_once('}') else {
            break;
        };
        rest = tail;
        if selectors.trim_start().starts_with('@') {
            continue;
        }
        let mut props = declarations(body);
        if let Some(base) = base {
            canonical_css_props(&mut props, base);
        }

        for selector in selectors
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if rules.len() >= 1024 {
                return;
            }
            // Type/id/class and simple descendant selectors only. Unsupported
            // pseudo/attribute/combinator/at-rule syntax never executes.
            if selector.len() > 240
                || !selector.bytes().all(|ch| {
                    ch.is_ascii_alphanumeric()
                        || matches!(ch, b'#' | b'.' | b'-' | b'_' | b'*' | b' ')
                })
            {
                continue;
            }
            let spec = selector
                .split_whitespace()
                .map(|part| {
                    (part.bytes().filter(|&ch| ch == b'#').count() * 100
                        + part.bytes().filter(|&ch| ch == b'.').count() * 10
                        + usize::from(!part.starts_with(['#', '.', '*'])))
                        as u16
                })
                .sum();
            rules.push(Rule {
                selector: selector.into(),
                spec,
                order: rules.len(),
                props: props.clone(),
            });
        }
    }
}

fn selector_part(node: &Element, part: &str) -> bool {
    let end = part.find(['#', '.']).unwrap_or(part.len());
    let tag = &part[..end];
    if !tag.is_empty() && tag != "*" && !tag.eq_ignore_ascii_case(&node.tag) {
        return false;
    }
    let mut rest = &part[end..];
    while let Some(prefix) = rest.chars().next() {
        rest = &rest[prefix.len_utf8()..];
        let end = rest.find(['#', '.']).unwrap_or(rest.len());
        let value = &rest[..end];
        let ok = if prefix == '#' {
            node.attrs.get("id").is_some_and(|id| id == value)
        } else {
            node.attrs
                .get("class")
                .is_some_and(|classes| classes.split_whitespace().any(|class| class == value))
        };
        if value.is_empty() || !ok {
            return false;
        }
        rest = &rest[end..];
    }
    true
}
fn matches_selector(node: &Element, ancestors: &[&Element], selector: &str) -> bool {
    let mut parts = selector.split_whitespace().rev();
    if !parts.next().is_some_and(|part| selector_part(node, part)) {
        return false;
    }
    let mut ancestors = ancestors.iter().rev();
    for part in parts {
        if !ancestors.any(|parent| selector_part(parent, part)) {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Length {
    Px(f32),
    Percent(f32),
}
impl Length {
    fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if let Some(percent) = value.strip_suffix('%') {
            return Some(Self::Percent(
                percent.parse::<f32>().ok()?.clamp(0.0, 100.0),
            ));
        }
        let number = value
            .strip_suffix("px")
            .unwrap_or(value)
            .parse::<f32>()
            .ok()?;
        number
            .is_finite()
            .then_some(Self::Px(number.clamp(0.0, 2048.0)))
    }
    fn resolve(self, available: f32) -> f32 {
        match self {
            Self::Px(px) => px.min(available),
            Self::Percent(p) => available * p / 100.0,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Display {
    Block,
    Inline,
    Flex,
    Hidden,
}
#[derive(Clone, Debug)]
struct Style {
    color: egui::Color32,
    background: Option<egui::Color32>,
    background_image: Option<String>,
    size: f32,
    bold: bool,
    italic: bool,
    align: egui::Align,
    display: Display,
    width: Option<Length>,
    height: Option<Length>,
    padding: f32,
    margin: f32,
    gap: f32,
    radius: f32,
    border: Option<(f32, egui::Color32)>,
}
impl Default for Style {
    fn default() -> Self {
        Self {
            color: egui::Color32::from_rgb(28, 32, 39),
            background: None,
            background_image: None,
            size: 15.0,
            bold: false,
            italic: false,
            align: egui::Align::Min,
            display: Display::Block,
            width: None,
            height: None,
            padding: 0.0,
            margin: 0.0,
            gap: 5.0,
            radius: 0.0,
            border: None,
        }
    }
}
fn color(value: &str) -> Option<egui::Color32> {
    let value = value.trim().to_ascii_lowercase();
    let named = match value.as_str() {
        "black" => Some([0, 0, 0]),
        "white" => Some([255, 255, 255]),
        "red" => Some([255, 0, 0]),
        "green" => Some([0, 128, 0]),
        "blue" => Some([0, 0, 255]),
        "navy" => Some([0, 0, 128]),
        "gray" | "grey" => Some([128, 128, 128]),
        "silver" => Some([192, 192, 192]),
        "yellow" => Some([255, 255, 0]),
        "orange" => Some([255, 165, 0]),
        "purple" => Some([128, 0, 128]),
        "teal" => Some([0, 128, 128]),
        "pink" => Some([255, 192, 203]),
        "transparent" => return Some(egui::Color32::TRANSPARENT),
        _ => None,
    };
    if let Some([r, g, b]) = named {
        return Some(egui::Color32::from_rgb(r, g, b));
    }
    if let Some(hex) = value.strip_prefix('#') {
        if !hex.bytes().all(|ch| ch.is_ascii_hexdigit()) {
            return None;
        }
        let read = |s: &str| u8::from_str_radix(s, 16).ok();
        return match hex.len() {
            3 => Some(egui::Color32::from_rgb(
                read(&hex[0..1])? * 17,
                read(&hex[1..2])? * 17,
                read(&hex[2..3])? * 17,
            )),
            6 => Some(egui::Color32::from_rgb(
                read(&hex[0..2])?,
                read(&hex[2..4])?,
                read(&hex[4..6])?,
            )),
            8 => Some(egui::Color32::from_rgba_unmultiplied(
                read(&hex[0..2])?,
                read(&hex[2..4])?,
                read(&hex[4..6])?,
                read(&hex[6..8])?,
            )),
            _ => None,
        };
    }
    let inside = value.strip_prefix("rgb(")?.strip_suffix(')')?;
    let rgb = inside
        .split(',')
        .map(|part| part.trim().parse::<u8>().ok())
        .collect::<Option<Vec<_>>>()?;
    let [r, g, b] = rgb.as_slice() else {
        return None;
    };
    Some(egui::Color32::from_rgb(*r, *g, *b))
}
fn px(value: &str) -> Option<f32> {
    let Length::Px(px) = Length::parse(value.split_whitespace().next()?)? else {
        return None;
    };
    Some(px)
}
fn style(node: &Element, parent: &Style, ancestors: &[&Element], rules: &[Rule]) -> Style {
    let mut style = Style {
        color: parent.color,
        size: parent.size,
        bold: parent.bold,
        italic: parent.italic,
        align: parent.align,
        ..Default::default()
    };
    match node.tag.as_str() {
        "#text" | "span" | "strong" | "em" | "b" | "i" | "a" | "img" | "small" | "code" => {
            style.display = Display::Inline
        }
        "head" | "title" | "style" | "link" | "meta" | "script" | "source" => {
            style.display = Display::Hidden
        }
        "h1" => {
            style.size = 32.0;
            style.bold = true;
            style.margin = 9.0;
        }
        "h2" => {
            style.size = 25.0;
            style.bold = true;
            style.margin = 7.0;
        }
        "h3" | "h4" | "h5" | "h6" => {
            style.size = 20.0;
            style.bold = true;
            style.margin = 5.0;
        }
        "p" | "ul" | "ol" | "pre" => style.margin = 5.0,
        "tr" => style.display = Display::Flex,
        "button" | "input" => {
            style.background = Some(egui::Color32::LIGHT_GRAY);
            style.padding = 5.0;
            style.radius = 3.0;
        }
        _ => {}
    }
    match node.tag.as_str() {
        "strong" | "b" => style.bold = true,
        "em" | "i" => style.italic = true,
        "a" => style.color = egui::Color32::from_rgb(0, 89, 190),
        "small" => style.size *= 0.85,
        _ => {}
    }
    let mut selected: Vec<_> = rules
        .iter()
        .filter(|rule| matches_selector(node, ancestors, &rule.selector))
        .collect();
    selected.sort_by_key(|rule| (rule.spec, rule.order));
    let inline = node
        .attrs
        .get("style")
        .map(|text| declarations(text))
        .unwrap_or_default();
    for (name, value) in selected
        .into_iter()
        .flat_map(|rule| rule.props.iter())
        .chain(inline.iter())
    {
        match name.as_str() {
            "color" => {
                if let Some(value) = color(value) {
                    style.color = value;
                }
            }
            "background" | "background-color" | "background-image" => {
                if let Some(value) = color(value) {
                    style.background = Some(value);
                }
                if let Some(href) = css_url(value) {
                    style.background_image = Some(href.into());
                }
            }
            "font-size" => {
                let float = value
                    .strip_suffix("rem")
                    .and_then(|v| v.parse::<f32>().ok())
                    .map(|v| v * 16.0)
                    .or_else(|| px(value));
                if let Some(v) = float.filter(|v| v.is_finite()) {
                    style.size = v.clamp(8.0, 64.0);
                }
            }
            "font-weight" => {
                style.bold = matches!(
                    value.as_str(),
                    "bold" | "bolder" | "600" | "700" | "800" | "900"
                )
            }
            "font-style" => style.italic = matches!(value.as_str(), "italic" | "oblique"),
            "text-align" => {
                style.align = match value.as_str() {
                    "center" => egui::Align::Center,
                    "right" | "end" => egui::Align::Max,
                    _ => egui::Align::Min,
                }
            }
            "display" => {
                style.display = match value.as_str() {
                    "none" => Display::Hidden,
                    "flex" => Display::Flex,
                    "inline" | "inline-block" => Display::Inline,
                    _ => Display::Block,
                }
            }
            "flex-direction" if value == "column" => style.display = Display::Block,
            "width" | "max-width" => style.width = Length::parse(value),
            "height" | "max-height" => style.height = Length::parse(value),
            "padding" => {
                if let Some(v) = px(value) {
                    style.padding = v.min(64.0);
                }
            }
            "margin" => {
                if let Some(v) = px(value) {
                    style.margin = v.min(64.0);
                }
            }
            "gap" => {
                if let Some(v) = px(value) {
                    style.gap = v.min(64.0);
                }
            }
            "border-radius" => {
                if let Some(v) = px(value) {
                    style.radius = v.min(64.0);
                }
            }
            "border" => {
                let width = px(value).unwrap_or(1.0).min(8.0);
                let c = value
                    .split_whitespace()
                    .find_map(color)
                    .unwrap_or(egui::Color32::GRAY);
                style.border = Some((width, c));
            }
            _ => {}
        }
    }
    if style.width.is_none() {
        style.width = node
            .attrs
            .get("width")
            .and_then(|value| Length::parse(value));
    }
    if style.height.is_none() {
        style.height = node
            .attrs
            .get("height")
            .and_then(|value| Length::parse(value));
    }
    style
}

struct Pixels {
    size: [usize; 2],
    rgba: Vec<u8>,
}
struct Loaded {
    base: PageUrl,
    resource: Resource,
    pixels: Option<Pixels>,
    transactions: usize,
}
pub(crate) struct Document {
    url: PageUrl,
    root: Element,
    rules: Vec<Rule>,
    assets: BTreeMap<String, Loaded>,
    errors: Vec<String>,
}

fn process_image(resource: &Resource, budget: usize) -> Option<Pixels> {
    if !matches!(
        resource.mime.as_str(),
        "image/png" | "image/jpeg" | "image/bmp"
    ) {
        return None;
    }
    let mut reader = image::ImageReader::new(std::io::Cursor::new(&resource.bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(2048);
    limits.max_image_height = Some(2048);
    limits.max_alloc = Some(budget.min(32 * 1024 * 1024) as u64);
    reader.limits(limits);
    let decoded = reader.decode().ok()?.to_rgba8();
    let size = [decoded.width() as usize, decoded.height() as usize];
    let rgba = decoded.into_raw();
    (rgba.len() <= budget).then_some(Pixels { size, rgba })
}

impl Document {
    pub(super) fn from_result(
        url: Url,
        visit: &Visit,
        mut fetch: impl FnMut(&Url) -> Visit,
    ) -> Option<Self> {
        let page = visit.result.as_ref().ok()?;
        if !page.html {
            return None;
        }
        Self::build(PageUrl::Virtual(url), &page.body, |address| {
            let PageUrl::Virtual(url) = address else {
                return None;
            };
            let visit = fetch(url);
            if !visit.result.as_ref().is_ok_and(|page| page.status == 200) {
                return None;
            }
            Some(Fetched {
                resource: visit.resource?,
                transactions: visit.transactions,
                final_url: address.clone(),
            })
        })
    }

    pub(crate) fn from_real(
        url: crate::wan::WebUrl,
        resource: &Resource,
        mut fetch: impl FnMut(&crate::wan::WebUrl) -> Option<(Resource, usize, crate::wan::WebUrl)>,
    ) -> Option<Self> {
        if resource.mime != "text/html" {
            return None;
        }
        let html = String::from_utf8_lossy(&resource.bytes);
        Self::build(PageUrl::Real(url), &html, |address| {
            let PageUrl::Real(url) = address else {
                return None;
            };
            let (resource, transactions, final_url) = fetch(url)?;
            Some(Fetched {
                resource,
                transactions,
                final_url: PageUrl::Real(final_url),
            })
        })
    }

    fn build(
        url: PageUrl,
        html: &str,
        mut fetch: impl FnMut(&PageUrl) -> Option<Fetched>,
    ) -> Option<Self> {
        let root = parse_html(html);
        let mut refs = Vec::new();
        references(&root, &mut refs);
        inline_css_refs(&root, &url, &mut refs);
        let mut refs: std::collections::VecDeque<_> = refs.into();
        let mut assets = BTreeMap::new();
        let mut errors = Vec::new();
        let mut seen = BTreeSet::new();
        let mut bytes = 0usize;
        let mut decoded_bytes = 0usize;
        let mut attempts = 0;
        while let Some(reference) = refs.pop_front() {
            if attempts >= MAX_ASSETS {
                errors.push("Resource count limit reached".into());
                break;
            }
            attempts += 1;
            let Some(resolved) = url.resolve_relative(&reference.value) else {
                errors.push(format!("Blocked resource: {}", reference.value));
                continue;
            };
            let key = resolved.as_string();
            if !seen.insert(key.clone()) {
                continue;
            }
            if bytes >= MAX_PAGE_ASSETS {
                errors.push("Resource budget reached".into());
                break;
            }
            // External page previews deliberately do not load remote media
            // or scripts. CSS and images use the bounded WAN fetch callback.
            if matches!(url, PageUrl::Real(_)) && reference.kind == AssetKind::Audio {
                continue;
            }
            let Some(Fetched {
                resource,
                transactions,
                final_url,
            }) = fetch(&resolved)
            else {
                errors.push(format!("{} · unavailable", resolved.as_string()));
                continue;
            };
            if bytes + resource.bytes.len() > MAX_PAGE_ASSETS {
                errors.push("Resource budget reached".into());
                continue;
            }
            bytes += resource.bytes.len();
            if reference.kind == AssetKind::Style
                && resource.mime == "text/css"
                && let Ok(css) = std::str::from_utf8(&resource.bytes)
            {
                let mut nested = Vec::new();
                css_references(css, &final_url, &mut nested);
                refs.extend(nested);
            }
            let pixels = if reference.kind == AssetKind::Image && decoded_bytes < MAX_DECODE_BYTES {
                process_image(&resource, MAX_DECODE_BYTES - decoded_bytes)
            } else {
                None
            };
            decoded_bytes += pixels.as_ref().map_or(0, |pixels| pixels.rgba.len());
            assets.insert(
                key,
                Loaded {
                    base: final_url,
                    resource,
                    pixels,
                    transactions,
                },
            );
        }
        // Cascade linked CSS and inline style blocks in document order.
        fn rules_in_order(
            node: &Element,
            url: &PageUrl,
            assets: &BTreeMap<String, Loaded>,
            rules: &mut Vec<Rule>,
        ) {
            if node.tag == "style" {
                stylesheet(&node.text, rules, Some(url));
            }
            if node.tag == "link"
                && node
                    .attrs
                    .get("rel")
                    .is_some_and(|value| value.eq_ignore_ascii_case("stylesheet"))
                && let Some(href) = node.attrs.get("href")
                && let Some(resolved) = url.resolve_relative(href)
                && let Some(loaded) = assets.get(&resolved.as_string())
                && loaded.resource.mime == "text/css"
                && let Ok(css) = std::str::from_utf8(&loaded.resource.bytes)
            {
                stylesheet(css, rules, Some(&loaded.base));
            }
            for child in &node.children {
                rules_in_order(child, url, assets, rules);
            }
        }
        let mut rules = Vec::new();
        rules_in_order(&root, &url, &assets, &mut rules);
        Some(Self {
            url,
            root,
            rules,
            assets,
            errors,
        })
    }

    fn asset(&self, reference: &str) -> Option<(&str, &Loaded)> {
        let key = self.url.resolve_relative(reference)?.as_string();
        self.assets
            .get_key_value(&key)
            .map(|(key, loaded)| (key.as_str(), loaded))
    }

    pub(crate) fn show(
        &self,
        ui: &mut egui::Ui,
        state: &mut RenderState,
        locale: Locale,
    ) -> Option<String> {
        let mut navigate = None;
        egui::Frame::new()
            .fill(egui::Color32::WHITE)
            .inner_margin(egui::Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let mut renderer = Renderer {
                    document: self,
                    state,
                    locale,
                    navigate: &mut navigate,
                };
                renderer.node(ui, &self.root, &Style::default(), &[]);
            });
        if !self.assets.is_empty() || !self.errors.is_empty() {
            egui::CollapsingHeader::new(label(locale, "Virtual resources", "Виртуальные ресурсы"))
                .show(ui, |ui| {
                    for (url, asset) in &self.assets {
                        ui.small(format!(
                            "{} · {} · {} B · {} TCP",
                            url,
                            asset.resource.mime,
                            asset.resource.bytes.len(),
                            asset.transactions
                        ));
                    }
                    for error in &self.errors {
                        ui.colored_label(ui.visuals().error_fg_color, error);
                    }
                });
        }
        navigate
    }
}

#[derive(Default)]
pub(crate) struct RenderState {
    textures: BTreeMap<String, egui::TextureHandle>,
    audio: AudioPlayer,
}
impl RenderState {
    pub(crate) fn reset(&mut self) {
        self.textures.clear();
        self.audio.stop();
    }
}

struct Renderer<'a> {
    document: &'a Document,
    state: &'a mut RenderState,
    locale: Locale,
    navigate: &'a mut Option<String>,
}
impl Renderer<'_> {
    fn text(&self, text: &str, style: &Style) -> egui::RichText {
        let mut rich = egui::RichText::new(text)
            .color(style.color)
            .size(style.size);
        if style.bold {
            rich = rich.strong();
        }
        if style.italic {
            rich = rich.italics();
        }
        rich
    }
    fn flattened(node: &Element) -> String {
        let mut result = node.text.clone();
        for child in &node.children {
            result.push_str(&Self::flattened(child));
        }
        result
    }
    fn node(&mut self, ui: &mut egui::Ui, node: &Element, parent: &Style, ancestors: &[&Element]) {
        let style = style(node, parent, ancestors, &self.document.rules);
        if style.display == Display::Hidden {
            return;
        }
        if node.tag == "#text" {
            let bounded = node
                .text
                .floor_char_boundary(node.text.len().min(64 * 1024));
            let text = node.text[..bounded]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !text.is_empty() {
                ui.label(self.text(&text, &style));
            }
            return;
        }
        match node.tag.as_str() {
            "br" => {
                ui.add_space(style.size * 0.5);
                return;
            }
            "hr" => {
                ui.separator();
                return;
            }
            "img" => {
                self.image(ui, node, &style);
                return;
            }
            "audio" => {
                self.audio(ui, node, &style);
                return;
            }
            "a" => {
                let text = Self::flattened(node);
                if ui.link(self.text(text.trim(), &style)).clicked()
                    && let Some(href) = node.attrs.get("href")
                    && let Some(url) = self.document.url.navigate(href)
                {
                    *self.navigate = Some(url.as_string());
                }
                return;
            }
            "input" => {
                let text = node
                    .attrs
                    .get("value")
                    .or_else(|| node.attrs.get("placeholder"))
                    .map_or("", String::as_str);
                ui.label(self.text(text, &style));
                return;
            }
            _ => {}
        }
        let mut next = ancestors.to_vec();
        next.push(node);
        let background = style.background_image.as_deref().and_then(|href| {
            let (key, asset) = self.document.asset(href)?;
            let pixels = asset.pixels.as_ref()?;
            let tex = self
                .state
                .textures
                .entry(key.to_owned())
                .or_insert_with(|| {
                    ui.ctx().load_texture(
                        key,
                        egui::ColorImage::from_rgba_unmultiplied(pixels.size, &pixels.rgba),
                        egui::TextureOptions::LINEAR,
                    )
                });
            Some((ui.painter().add(egui::Shape::Noop), tex.id()))
        });
        let frame = egui::Frame::new()
            .fill(if background.is_some() {
                egui::Color32::TRANSPARENT
            } else {
                style.background.unwrap_or(egui::Color32::TRANSPARENT)
            })
            .inner_margin(egui::Margin::same(style.padding as i8))
            .outer_margin(egui::Margin::same(style.margin as i8))
            .corner_radius(egui::CornerRadius::same(style.radius as u8))
            .stroke(style.border.map_or(egui::Stroke::NONE, |(width, color)| {
                egui::Stroke::new(width, color)
            }));
        let frame_result = frame.show(ui, |ui| {
            if let Some(width) = style.width {
                ui.set_width(width.resolve(ui.available_width()));
            } else if style.display == Display::Block && parent.display != Display::Flex {
                ui.set_min_width(ui.available_width());
            }
            if let Some(height) = style.height {
                ui.set_min_height(height.resolve(2048.0));
            }
            ui.spacing_mut().item_spacing = egui::vec2(style.gap, style.gap);
            if style.display == Display::Flex {
                ui.horizontal_wrapped(|ui| {
                    for child in &node.children {
                        self.node(ui, child, &style, &next);
                    }
                });
            } else {
                ui.with_layout(egui::Layout::top_down(style.align), |ui| {
                    let mut at = 0;
                    while at < node.children.len() {
                        let child = &node.children[at];
                        let inline =
                            crate::web::render::style(child, &style, &next, &self.document.rules)
                                .display
                                == Display::Inline;
                        if inline {
                            let end = node.children[at..]
                                .iter()
                                .position(|child| {
                                    crate::web::render::style(
                                        child,
                                        &style,
                                        &next,
                                        &self.document.rules,
                                    )
                                    .display
                                        != Display::Inline
                                })
                                .map_or(node.children.len(), |off| at + off);
                            ui.horizontal_wrapped(|ui| {
                                for child in &node.children[at..end] {
                                    self.node(ui, child, &style, &next);
                                }
                            });
                            at = end;
                        } else {
                            self.node(ui, child, &style, &next);
                            at += 1;
                        }
                    }
                });
            }
        });
        if let Some((shape, texture)) = background {
            let mut mesh = egui::Mesh::with_texture(texture);
            mesh.add_rect_with_uv(
                frame_result.response.rect,
                egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
            ui.painter().set(shape, egui::Shape::mesh(mesh));
        }
    }
    fn image(&mut self, ui: &mut egui::Ui, node: &Element, style: &Style) {
        let Some(source) = node.attrs.get("src") else {
            return;
        };
        let alt = node.attrs.get("alt").map_or("Image", String::as_str);
        let Some((key, asset)) = self.document.asset(source) else {
            ui.label(self.text(&format!("[{alt}: unavailable]"), style));
            return;
        };
        let Some(pixels) = &asset.pixels else {
            ui.label(self.text(
                &format!(
                    "[{alt}: {} · {} B]",
                    asset.resource.mime,
                    asset.resource.bytes.len()
                ),
                style,
            ));
            return;
        };
        let texture = self.state.textures.entry(key.into()).or_insert_with(|| {
            ui.ctx().load_texture(
                key,
                egui::ColorImage::from_rgba_unmultiplied(pixels.size, &pixels.rgba),
                egui::TextureOptions::LINEAR,
            )
        });
        let width = style
            .width
            .map_or(pixels.size[0] as f32, |w| w.resolve(ui.available_width()))
            .min(ui.available_width())
            .max(1.0);
        let height = style
            .height
            .map_or(width * pixels.size[1] as f32 / pixels.size[0] as f32, |h| {
                h.resolve(2048.0)
            });
        ui.add(egui::Image::new((texture.id(), egui::vec2(width, height.max(1.0)))).alt_text(alt));
    }
    fn audio(&mut self, ui: &mut egui::Ui, node: &Element, style: &Style) {
        let source = node.attrs.get("src").or_else(|| {
            node.children
                .iter()
                .find(|child| child.tag == "source")
                .and_then(|child| child.attrs.get("src"))
        });
        let Some(source) = source else {
            return;
        };
        let Some((_, asset)) = self.document.asset(source) else {
            ui.label(self.text(
                label(self.locale, "Audio unavailable", "Аудио недоступно"),
                style,
            ));
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(self.text(
                &format!(
                    "{} · {} KB",
                    source,
                    asset.resource.bytes.len().div_ceil(1024)
                ),
                style,
            ));
            if ui.button(label(self.locale, "Play", "Играть")).clicked() {
                self.state.audio.play(&asset.resource);
            }
            if ui.button(label(self.locale, "Stop", "Стоп")).clicked() {
                self.state.audio.stop();
            }
        });
        self.state.audio.poll();
        if self.state.audio.failed {
            ui.label(self.text(
                label(
                    self.locale,
                    if cfg!(windows) { "Windows playback supports local PCM WAV only. The file or player may be unavailable." } else { "Unsupported or invalid local audio." },
                    if cfg!(windows) { "В Windows воспроизводится только локальный PCM WAV. Файл или проигрыватель недоступен." } else { "Неподдерживаемый или повреждённый аудиофайл." },
                ),
                style,
            ));
        }
    }
}

#[derive(Default)]
struct AudioPlayer {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    child: Option<std::process::Child>,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    file: Option<tempfile::NamedTempFile>,
    failed: bool,
}
impl AudioPlayer {
    fn poll(&mut self) {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if let Some(child) = &mut self.child
            && let Ok(Some(status)) = child.try_wait()
        {
            self.failed = !status.success();
            self.child = None;
            self.file = None;
        }
    }
    fn stop(&mut self) {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            self.file = None;
        }
        self.failed = false;
    }
    fn play(&mut self, resource: &Resource) {
        self.stop();
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            use std::{
                io::Write,
                process::{Command, Stdio},
            };
            let raw = &resource.bytes;
            let suffix = match resource.mime.as_str() {
                "audio/wav" if raw.starts_with(b"RIFF") && raw.get(8..12) == Some(b"WAVE") => {
                    ".wav"
                }
                "audio/mpeg"
                    if raw.starts_with(b"ID3")
                        || raw
                            .get(0..2)
                            .is_some_and(|b| b[0] == 0xff && b[1] & 0xe0 == 0xe0) =>
                {
                    ".mp3"
                }
                "audio/mp4" if raw.get(4..8) == Some(b"ftyp") => ".m4a",
                "audio/flac" if raw.starts_with(b"fLaC") => ".flac",
                _ => {
                    self.failed = true;
                    return;
                }
            };
            #[cfg(windows)]
            if suffix != ".wav" {
                self.failed = true;
                return;
            }
            let result = (|| -> Option<(tempfile::NamedTempFile, std::process::Child)> {
                let mut file = tempfile::Builder::new()
                    .prefix("netlab-audio-")
                    .suffix(suffix)
                    .tempfile()
                    .ok()?;
                file.write_all(raw).ok()?;
                file.flush().ok()?;
                #[cfg(target_os = "macos")]
                let mut player = {
                    let mut command = Command::new("/usr/bin/afplay");
                    command.arg(file.path()).env_clear();
                    command
                };
                #[cfg(windows)]
                let mut player = {
                    use std::os::windows::process::CommandExt;
                    // A UI Play click only; never run text from the simulated site.
                    // The fixed player script consumes only the private temporary WAV.
                    let root = std::path::PathBuf::from(std::env::var_os("SystemRoot")?);
                    if !root.is_absolute() {
                        return None;
                    }
                    let executable = root.join("System32/WindowsPowerShell/v1.0/powershell.exe");
                    netlab_project_format::validate_windows_file(&executable, false).ok()?;
                    netlab_project_format::validate_windows_file(file.path(), false).ok()?;
                    let mut command = Command::new(executable);
                    command.env_clear().env("SystemRoot", &root).env("WINDIR", &root)
                        .env("NETLAB_LOCAL_AUDIO", file.path())
                        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                            "$ErrorActionPreference = 'Stop'; $p = [System.Media.SoundPlayer]::new($env:NETLAB_LOCAL_AUDIO); try { $p.Load(); $p.PlaySync() } finally { $p.Dispose() }"])
                        .creation_flags(0x0800_0000);
                    command
                };
                let child = player
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .ok()?;
                Some((file, child))
            })();
            if let Some((file, child)) = result {
                self.file = Some(file);
                self.child = Some(child);
            } else {
                self.failed = true;
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = resource;
            self.failed = true;
        }
    }
}
impl Drop for AudioPlayer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn real_document_uses_only_validated_css_and_image_callbacks_no_script_or_local_resource() {
        let base = crate::wan::WebUrl::parse("https://example.org/page/").unwrap();
        let resource=Resource { mime:"text/html".into(), bytes:br#"<html><head><link rel="stylesheet" href="/styles/site.css"><script src="https://example.org/app.js"></script></head><body><h1>Public page</h1><img src="//cdn.example.org/logo.png"><img src="http://127.0.0.1/private"><audio src="/private.wav"></audio></body></html>"#.to_vec() };
        let mut requested = Vec::new();
        let document = Document::from_real(base, &resource, |address| {
            let path = address.as_string();
            requested.push(path.clone());
            let resource = if path.ends_with("site.css") {
                Resource {
                    mime: "text/css".into(),
                    bytes: b"h1 { color: red; background-image: url(icon.png) }".to_vec(),
                }
            } else {
                Resource {
                    mime: "image/png".into(),
                    bytes: vec![0, 1, 2],
                }
            };
            Some((resource, 1, address.clone()))
        })
        .unwrap();
        assert_eq!(
            requested,
            [
                "https://example.org/styles/site.css",
                "https://cdn.example.org/logo.png",
                "https://example.org/styles/icon.png"
            ]
        );
        assert_eq!(document.assets.len(), 3);
        assert!(document.rules.iter().any(|rule| rule.selector == "h1"));
        assert!(
            document
                .errors
                .iter()
                .any(|error| error.contains("127.0.0.1"))
        );
    }

    use super::*;
    #[test]
    fn actual_virtual_document_decodes_css_png_and_wav_without_autoplay_or_external_access() {
        use netlab_packet_core::http;
        use netlab_topology::{Endpoint, Profile};
        let archive = include_bytes!("../../../../practicals/HTTP-Multi-Asset.cnl");
        let project = netlab_project_format::read_from(std::io::Cursor::new(archive))
            .unwrap()
            .project;
        let pc = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        let client = Endpoint { node: pc, port: 0 };
        let url = Url::parse("http://192.168.50.20/").unwrap();
        let visit = http::browse(&project, client, &url);
        assert!(visit.tcp.is_some());
        let mut requests = Vec::new();
        let document = Document::from_result(url.clone(), &visit, |url| {
            requests.push(url.as_string());
            http::browse(&project, client, url)
        })
        .unwrap();
        assert_eq!(requests.len(), 3);
        assert!(
            requests
                .iter()
                .all(|url| url.starts_with("http://192.168.50.20/"))
        );
        assert!(document.rules.iter().any(|rule| rule.selector == ".card"));
        let (_, image) = document.asset("assets/banner.png").unwrap();
        assert_eq!(image.pixels.as_ref().unwrap().size, [600, 180]);
        let (_, audio) = document.asset("assets/test.wav").unwrap();
        assert!(audio.resource.bytes.starts_with(b"RIFF"));
        assert!(audio.transactions > 0 && image.transactions > 0);
        let mut state = RenderState::default();
        let ctx = egui::Context::default();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(850.0, 720.0),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    document.show(ui, &mut state, Locale::En);
                });
            },
        );
        assert_eq!(
            state.textures.len(),
            1,
            "PNG must be decoded to a native texture"
        );
        assert!(!output.shapes.is_empty());
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        assert!(state.audio.child.is_none(), "audio must never autoplay");
        assert!(url.resolve_relative("http://example.org/a.png").is_none());
    }

    #[test]
    fn parser_styles_and_inert_links() {
        let root = parse_html(
            "<html><head><style>.card { color: #ff0000; padding: 12px }</style><script>alert('no')</script></head><body><div class='card'>Hello <b>world</b><img src='../a.png'><audio src='sound.wav' autoplay></audio></div></body></html>",
        );
        let mut refs = Vec::new();
        references(&root, &mut refs);
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].value, "../a.png");
        let html = &root.children[0];
        let body = html
            .children
            .iter()
            .find(|node| node.tag == "body")
            .unwrap();
        let card = &body.children[0];
        let mut rules = Vec::new();
        stylesheet(".card { color: #ff0000; padding: 12px }", &mut rules, None);
        let style = style(card, &Style::default(), &[html, body], &rules);
        assert_eq!(style.color, egui::Color32::RED);
        assert_eq!(style.padding, 12.0);
        assert!(!format!("{root:?}").contains("alert('no')"));
    }
}
