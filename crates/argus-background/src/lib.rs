//! Local AI background task, port, startup, and Billion Context inventory,
//! on-demand Web UI launcher, managed shutdown, and compatible PortTray v1
//! local named pipe API.

pub mod inventory;
pub mod launch;
pub mod local_api;
pub mod model;
pub mod origins;
pub mod panel_launcher;
pub mod processes;
pub mod registrations;
pub mod shutdown;
pub mod sockets;
pub mod web_panels;

pub use inventory::{filter_rows, read_local};
pub use local_api::LocalApiServer;
pub use model::{Entry, Group, Inventory, Record, SocketRow, StatusKind, StopPlan};
