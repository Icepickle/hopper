//! Binary entry point for the Hopper native desktop API client.

use eframe::egui;
use hopper_ui::app::HopperApp;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Hopper — Native API Client")
            .with_inner_size([1360.0, 840.0])
            .with_min_inner_size([760.0, 480.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Hopper",
        options,
        Box::new(|cc| Ok(Box::new(HopperApp::new(cc)))),
    )
}
