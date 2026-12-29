//! Binary entry point for the Hopper native desktop API client.

use eframe::egui;
use hopper_ui::app::HopperApp;

const APP_ICON_PNG: &[u8] = include_bytes!("../../../assets/hopper.png");

fn load_app_icon() -> Option<egui::IconData> {
    eframe::icon_data::from_png_bytes(APP_ICON_PNG).ok()
}

fn main() -> eframe::Result {
    let mut viewport = egui::ViewportBuilder::default()
        .with_app_id("hopper")
        .with_title("Hopper — Native API Client")
        .with_inner_size([1360.0, 840.0])
        .with_min_inner_size([760.0, 480.0]);
    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "Hopper",
        options,
        Box::new(|cc| Ok(Box::new(HopperApp::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_app_icon_decodes_as_256x256_rgba() {
        // Arrange & Act
        let icon = load_app_icon().expect("embedded hopper.png must decode cleanly");

        // Assert
        assert_eq!(icon.width, 256);
        assert_eq!(icon.height, 256);
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
    }
}
