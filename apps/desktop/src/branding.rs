//! Original NetLab mark supplied by CardBoard Rockets, cropped for each surface.
use eframe::{egui, icon_data};

const HEADER: &[u8] = include_bytes!("../assets/netlab-header.png");
const ICON: &[u8] = include_bytes!("../assets/netlab-icon.png");

pub(super) fn window_icon() -> egui::IconData {
    icon_data::from_png_bytes(ICON).expect("embedded NetLab icon must be valid PNG")
}

pub(super) fn header(ctx: &egui::Context) -> egui::TextureHandle {
    let decoded =
        icon_data::from_png_bytes(HEADER).expect("embedded NetLab header must be valid PNG");
    ctx.load_texture(
        "netlab-brand-header",
        egui::ColorImage::from_rgba_unmultiplied(
            [decoded.width as usize, decoded.height as usize],
            &decoded.rgba,
        ),
        egui::TextureOptions::LINEAR,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_brand_assets_decode_and_keep_their_aspect_ratio() {
        let icon = window_icon();
        assert_eq!((icon.width, icon.height), (1024, 1024));
        assert_eq!(icon.rgba[3], 0);
        let logo = icon_data::from_png_bytes(HEADER).unwrap();
        assert_eq!((logo.width, logo.height), (480, 144));
        assert_eq!(logo.rgba[3], 0);
        assert_eq!(header(&egui::Context::default()).size(), [480, 144]);
    }
}
