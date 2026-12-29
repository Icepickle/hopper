//! Native desktop UI for Hopper built on `eframe`/`egui` and `egui_dock`.
//!
//! Architecture follows an MVVM-style split:
//! - [`state`] contains framework-agnostic workspace state, vault lifecycle,
//!   tree filtering, explicit dirty drafts, and secret masking rules.
//! - [`app`] and [`views`] render that state with `egui` and `egui_dock`.

pub mod app;
pub mod config;
pub mod state;
pub mod update;
pub mod views;
