//! Local AI Background & Port Manager page (lossless merge of Port Tray).
//!
//! Reads `%LOCALAPPDATA%\PortTray\entries\*.json`, live dev processes, TCP/UDP
//! endpoints, startup origins (scheduled tasks, login startup, services), and
//! Billion Context instances on demand, with single-click Web UI opening /
//! on-demand panel startup, safe two-step managed shutdown, and direct jump to
//! Argus's Processes page.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use argus_background::{Entry, Group, Inventory, Record, StatusKind};
use gpui_kit::component::input::InputState;

use super::*;
use crate::frontend::widgets::{ButtonExt, ToastKind, Tone};

/// Inline UI state for the Background page, held inside [`Desktop`].
pub(in crate::frontend) struct BackgroundState {
    pub group: Group,
    pub search: Entity<InputState>,
    pub query: String,
    pub ports_extra: bool,
    pub starts_extra: bool,
    pub inventory: Option<Arc<Inventory>>,
    pub loading: bool,
    pub error: Option<String>,
    pub selected_key: Option<String>,
    pub starting: HashSet<String>,
    pub status_notice: Option<String>,
    pub cancel: Arc<AtomicBool>,
    pub table_scroll: ScrollHandle,
    pub detail_scroll: ScrollHandle,
    pub loaded_once: bool,
    pub stopping: bool,
}

impl BackgroundState {
    pub fn new(window: &mut Window, cx: &mut Context<Desktop>) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx));
        Self {
            group: Group::Registered,
            search,
            query: String::new(),
            ports_extra: false,
            starts_extra: false,
            inventory: None,
            loading: false,
            error: None,
            selected_key: None,
            starting: HashSet::new(),
            status_notice: None,
            cancel: Arc::new(AtomicBool::new(false)),
            table_scroll: ScrollHandle::new(),
            detail_scroll: ScrollHandle::new(),
            loaded_once: false,
            stopping: false,
        }
    }

    pub fn show_secondary(&self) -> bool {
        match self.group {
            Group::Ports => self.ports_extra,
            Group::Starts => self.starts_extra,
            _ => false,
        }
    }
}

impl Drop for BackgroundState {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

fn tabular() -> FontFeatures {
    FontFeatures(Arc::new(vec![("tnum".into(), 1)]))
}

fn group_label(group: Group) -> String {
    match group {
        Group::Registered => label("shell.background.panel.groupRegistered"),
        Group::Apps => label("shell.background.panel.groupApps"),
        Group::Ports => label("shell.background.panel.groupPorts"),
        Group::Starts => label("shell.background.panel.groupStarts"),
        Group::Billion => "Billion Context".to_owned(),
    }
}

impl Desktop {
    /// Loads the local background inventory on first visit to `Page::Background`.
    pub(in crate::frontend) fn poll_background(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.background.loaded_once && !self.background.loading {
            self.background.loaded_once = true;
            self.refresh_background(window, cx);
        }
    }

    pub(in crate::frontend) fn background_searching(&self, window: &Window, cx: &App) -> bool {
        self.background
            .search
            .read(cx)
            .focus_handle(cx)
            .is_focused(window)
    }

    pub(in crate::frontend) fn focus_background_search(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let search = self.background.search.clone();
        Self::focus_search_input(&search, window, cx);
        cx.notify();
    }

    pub(in crate::frontend) fn clear_background_search(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.background.query.clear();
        self.background
            .search
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.background.table_scroll.set_offset(point(px(0.), px(0.)));
        cx.notify();
    }

    pub(in crate::frontend) fn select_background_group(
        &mut self,
        group: Group,
        cx: &mut Context<Self>,
    ) {
        if self.background.group != group {
            self.background.group = group;
            self.background.table_scroll.set_offset(point(px(0.), px(0.)));
            self.background.detail_scroll.set_offset(point(px(0.), px(0.)));
            cx.notify();
        }
    }

    /// Runs `argus_background::read_local()` off the UI thread.
    pub(in crate::frontend) fn refresh_background(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.background.loading {
            return;
        }
        self.background.loading = true;
        self.background.error = None;
        self.background.status_notice = Some(label("shell.background.panel.loading"));
        cx.notify();

        let (tx, rx) = smol::channel::bounded::<Inventory>(1);
        std::thread::Builder::new()
            .name("argus-background-scan".into())
            .spawn(move || {
                let snap = argus_background::read_local();
                let _ = tx.send_blocking(snap);
            })
            .ok();

        cx.spawn(async move |this, cx| {
            let Ok(snap) = rx.recv().await else {
                let _ = this.update(cx, |this, cx| {
                    this.background.loading = false;
                    this.background.error = Some(label("shell.background.panel.scanFailed"));
                    cx.notify();
                });
                return;
            };
            let _ = this.update(cx, |this, cx| {
                this.background.loading = false;
                this.background.status_notice = None;
                this.background.inventory = Some(Arc::new(snap));
                cx.notify();
            });
        })
        .detach();
    }

    fn background_visible_rows(&self) -> Vec<Entry> {
        let Some(inv) = self.background.inventory.as_ref() else {
            return Vec::new();
        };
        argus_background::filter_rows(
            &inv.rows,
            self.background.group,
            &self.background.query,
            self.background.show_secondary(),
        )
        .into_iter()
        .cloned()
        .collect()
    }

    fn background_selected_entry(&self, visible: &[Entry]) -> Option<Entry> {
        if let Some(key) = self.background.selected_key.as_deref()
            && let Some(found) = visible.iter().find(|e| e.row_key() == key)
        {
            return Some(found.clone());
        }
        visible.first().cloned()
    }

    /// Opens the selected row's Web UI panel when pressing Enter on `Page::Background`.
    pub(in crate::frontend) fn activate_background_selected(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let visible = self.background_visible_rows();
        if let Some(entry) = self.background_selected_entry(&visible)
            && entry.has_panel()
        {
            self.open_background_panel(entry, window, cx);
        }
    }

    fn find_record_by_id(&self, id: &str) -> Option<Record> {
        let inv = self.background.inventory.as_ref()?;
        inv.rows
            .iter()
            .find(|r| r.group == Group::Registered.as_str() && r.id.as_deref() == Some(id))
            .and_then(|r| r.registration.clone())
    }

    fn open_background_panel(
        &mut self,
        entry: Entry,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !entry.has_panel() {
            return;
        }
        if let Some(start_id) = entry.start_panel_id.clone() {
            if !self.background.starting.insert(start_id.clone()) {
                return;
            }
            let Some(record) = self.find_record_by_id(&start_id) else {
                self.background.starting.remove(&start_id);
                self.background.status_notice =
                    Some(label("shell.background.panel.missingRecord"));
                cx.notify();
                return;
            };
            self.background.status_notice =
                Some(tr!("shell.background.panel.preparing", name = record.name));
            cx.notify();

            let cancel = Arc::clone(&self.background.cancel);
            let (tx, rx) = smol::channel::bounded::<Result<String, String>>(1);
            std::thread::Builder::new()
                .name("argus-panel-launcher".into())
                .spawn(move || {
                    let res = argus_background::panel_launcher::ready(&record, &cancel);
                    let _ = tx.send_blocking(res);
                })
                .ok();

            let main_window = self.main_window;
            cx.spawn(async move |this, cx| {
                let outcome = rx.recv().await;
                let _ = main_window.update(cx, |_, window, cx| {
                    let _ = this.update(cx, |this, cx| {
                        this.background.starting.remove(&start_id);
                        match outcome {
                            Ok(Ok(url)) => {
                                this.background.status_notice = None;
                                if let Err(err) = crate::shell::open_url(&url) {
                                    this.notify_toast(
                                        ToastKind::Error,
                                        tr!("shell.background.panel.openFailed", error = err),
                                    );
                                }
                                this.refresh_background(window, cx);
                            }
                            Ok(Err(err)) => {
                                this.background.status_notice = Some(tr!(
                                    "shell.background.panel.openFailed",
                                    error = err.clone()
                                ));
                                this.notify_toast(ToastKind::Error, err);
                            }
                            Err(_) => {
                                let msg = label("shell.background.panel.scanFailed");
                                this.background.status_notice = Some(msg.clone());
                                this.notify_toast(ToastKind::Error, msg);
                            }
                        }
                        cx.notify();
                    });
                });
            })
            .detach();
            return;
        }

        if let Some(url) = entry.url.as_deref()
            && let Err(err) = crate::shell::open_url(url)
        {
            let msg = tr!("shell.background.panel.openFailed", error = err);
            self.background.status_notice = Some(msg.clone());
            self.notify_toast(ToastKind::Error, msg);
            cx.notify();
        }
        let _ = window;
    }

    fn request_background_stop(
        &mut self,
        entry: Entry,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(id) = entry.id.clone() else {
            return;
        };
        if self.background.stopping {
            return;
        }
        self.background.stopping = true;
        cx.notify();

        let name = entry.name.clone();
        let id_bg = id.clone();
        let (tx, rx) = smol::channel::bounded(1);
        std::thread::Builder::new()
            .name("argus-background-stop-prep".into())
            .spawn(move || {
                let res = argus_background::shutdown::run(&id_bg, None);
                let _ = tx.send_blocking(res);
            })
            .ok();

        let main_window = self.main_window;
        cx.spawn(async move |this, cx| {
            let outcome = rx.recv().await;
            let _ = main_window.update(cx, |_, window, cx| {
                let _ = this.update(cx, |this, cx| {
                    this.background.stopping = false;
                    match outcome {
                        Ok(Ok(plan)) => {
                            let plan_id = plan.id.clone();
                            let plan_target = plan.target.clone();
                            this.ask(
                                tr!("shell.background.panel.stopTitle", name = name.clone()),
                                plan.description,
                                label("shell.background.panel.stopConfirm"),
                                true,
                                move |this, window, cx| {
                                    this.execute_background_stop(
                                        plan_id.clone(),
                                        plan_target.clone(),
                                        window,
                                        cx,
                                    );
                                },
                                window,
                                cx,
                            );
                        }
                        Ok(Err(err)) => {
                            this.notify_toast(
                                ToastKind::Error,
                                tr!("shell.background.panel.stopFailed", error = err),
                            );
                        }
                        Err(_) => {
                            this.notify_toast(
                                ToastKind::Error,
                                label("shell.background.panel.scanFailed"),
                            );
                        }
                    }
                    cx.notify();
                });
            });
        })
        .detach();
    }

    fn execute_background_stop(
        &mut self,
        id: String,
        target: String,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.background.stopping {
            return;
        }
        self.background.stopping = true;
        self.background.status_notice = Some(label("shell.background.panel.stopping"));
        cx.notify();

        let (tx, rx) = smol::channel::bounded(1);
        std::thread::Builder::new()
            .name("argus-background-stop-exec".into())
            .spawn(move || {
                let res = argus_background::shutdown::run(&id, Some(&target));
                let _ = tx.send_blocking(res);
            })
            .ok();

        let main_window = self.main_window;
        cx.spawn(async move |this, cx| {
            let outcome = rx.recv().await;
            let _ = main_window.update(cx, |_, window, cx| {
                let _ = this.update(cx, |this, cx| {
                    this.background.stopping = false;
                    this.background.status_notice = None;
                    match outcome {
                        Ok(Ok(_)) => {
                            this.notify_toast(
                                ToastKind::Success,
                                label("shell.background.panel.stopped"),
                            );
                            this.refresh_background(window, cx);
                        }
                        Ok(Err(err)) => {
                            this.notify_toast(
                                ToastKind::Error,
                                tr!("shell.background.panel.stopFailed", error = err),
                            );
                        }
                        Err(_) => {
                            this.notify_toast(
                                ToastKind::Error,
                                label("shell.background.panel.scanFailed"),
                            );
                        }
                    }
                    cx.notify();
                });
            });
        })
        .detach();
    }

    fn reveal_background_pid(
        &mut self,
        pid: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if pid == 0 {
            return;
        }
        self.reveal_process_payload(json!({ "pid": pid }), window, cx);
    }

    fn show_background_warnings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let warnings = self
            .background
            .inventory
            .as_ref()
            .map(|inv| inv.warnings.clone())
            .unwrap_or_default();
        if warnings.is_empty() {
            return;
        }
        self.ask(
            label("shell.background.panel.warningsTitle"),
            warnings.join("\n"),
            label("common.close"),
            false,
            |_, _, _| {},
            window,
            cx,
        );
    }

    pub(in crate::frontend) fn background_view(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let p = self.nav.palette;
        let group = self.background.group;
        let inv = self.background.inventory.clone();
        let visible = self.background_visible_rows();
        let selected = self.background_selected_entry(&visible);
        let selected_key = selected.as_ref().map(Entry::row_key);

        let count_for = |g: Group| -> usize {
            inv.as_ref().map_or(0, |snap| {
                snap.rows
                    .iter()
                    .filter(|r| {
                        r.group == g.as_str()
                            && match g {
                                Group::Ports if !self.background.ports_extra => !r.secondary,
                                Group::Starts if !self.background.starts_extra => !r.secondary,
                                _ => true,
                            }
                    })
                    .count()
            })
        };

        let group_choices: Vec<(String, Option<&str>, FrontendAction, bool)> = Group::ALL
            .into_iter()
            .map(|g| {
                let base = group_label(g);
                let label_text = if inv.is_some() {
                    format!("{base} ({})", count_for(g))
                } else {
                    base
                };
                (label_text, None, FrontendAction::BackgroundGroup(g), g == group)
            })
            .collect();

        let search_state = self.background.search.clone();
        let search_input = widgets::input(&search_state).appearance(false);
        let search_box = div().w(px(240.)).child(self.text_field(
            &search_state,
            search_input,
            label("shell.background.panel.search").into(),
            true,
            window,
            cx,
        ));

        let extra_toggle = match group {
            Group::Ports | Group::Starts => {
                let checked = self.background.show_secondary();
                let text = if group == Group::Ports {
                    label("shell.background.panel.portsExtra")
                } else {
                    label("shell.background.panel.startsExtra")
                };
                Some(
                    self.btn(
                        "bg-extra-toggle",
                        text,
                        checked.then_some("CheckIcon"),
                        if checked { Tone::Accent } else { Tone::Plain },
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        match this.background.group {
                            Group::Ports => {
                                this.background.ports_extra = !this.background.ports_extra;
                            }
                            Group::Starts => {
                                this.background.starts_extra = !this.background.starts_extra;
                            }
                            _ => {}
                        }
                        this.background.table_scroll.set_offset(point(px(0.), px(0.)));
                        cx.notify();
                    })),
                )
            }
            _ => None,
        };

        let refresh_btn = self
            .btn(
                "bg-refresh",
                if self.background.loading {
                    label("shell.background.panel.refreshing")
                } else {
                    label("shell.background.panel.refresh")
                },
                Some("RefreshIcon"),
                Tone::Plain,
            )
            .inert(self.background.loading)
            .on_click(cx.listener(|this, _, window, cx| this.refresh_background(window, cx)));

        let toolbar = div()
            .flex_shrink_0()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .child(self.segments("bg-groups", group_choices, cx))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .children(extra_toggle)
                    .child(search_box)
                    .child(refresh_btn),
            );

        let col3_title = match group {
            Group::Starts => label("shell.background.panel.colStartKind"),
            Group::Ports => label("shell.background.panel.colEndpoint"),
            Group::Registered => label("shell.background.panel.colPortOrKind"),
            _ => label("shell.background.panel.colPort"),
        };
        let col5_title = match group {
            Group::Starts => label("shell.background.panel.colStartTarget"),
            Group::Billion => label("shell.background.panel.colEntry"),
            Group::Registered => label("shell.background.panel.colPurpose"),
            _ => label("shell.background.panel.colOrigin"),
        };

        let table_header = div()
            .flex_shrink_0()
            .h(px(32.))
            .px(px(12.))
            .border_b_1()
            .border_color(p.stroke)
            .bg(p.layer_strong)
            .flex()
            .items_center()
            .gap(px(10.))
            .text_size(theme::font(12.))
            .font_weight(theme::LABEL_WEIGHT)
            .text_color(p.muted)
            .child(
                div()
                    .w(relative(0.27))
                    .truncate()
                    .child(label("shell.background.panel.colName")),
            )
            .child(div().w(relative(0.08)).truncate().child("PID"))
            .child(div().w(relative(0.24)).truncate().child(col3_title))
            .child(
                div()
                    .w(relative(0.11))
                    .truncate()
                    .child(label("shell.background.panel.colStatus")),
            )
            .child(div().flex_1().min_w_0().truncate().child(col5_title));

        let starting_set = &self.background.starting;
        let rows_content: AnyElement = if visible.is_empty() {
            let empty_msg = if self.background.loading {
                label("shell.background.panel.loading")
            } else if let Some(err) = self.background.error.as_deref() {
                err.to_owned()
            } else {
                label("shell.background.panel.empty")
            };
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(theme::font(13.))
                .text_color(p.muted)
                .child(empty_msg)
                .into_any_element()
        } else {
            let row_elements: Vec<AnyElement> = visible
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let key = item.row_key();
                    let is_selected = selected_key.as_deref() == Some(key.as_str());
                    let is_waiting = item
                        .start_panel_id
                        .as_deref()
                        .is_some_and(|id| starting_set.contains(id));
                    let status_text = if is_waiting {
                        label("shell.background.panel.waitingReady")
                    } else {
                        item.status.clone()
                    };
                    let status_color = if is_waiting {
                        p.accent
                    } else {
                        match item.status_kind() {
                            StatusKind::Active => p.battery,
                            StatusKind::Warning => p.temperature,
                            StatusKind::Inactive => p.muted,
                        }
                    };
                    let pid_text = if item.pid > 0 {
                        item.pid.to_string()
                    } else {
                        "—".to_owned()
                    };
                    let has_panel = item.has_panel();
                    let row_bg = if is_selected {
                        p.accent.opacity(theme::SELECTED_TINT)
                    } else {
                        transparent_black()
                    };
                    let hover_bg = if is_selected {
                        p.accent.opacity(theme::SELECTED_TINT)
                    } else {
                        p.hover
                    };

                    let key_for_click = key.clone();
                    let entry_for_link = item.clone();
                    let entry_for_dbl = item.clone();

                    let name_cell: AnyElement = if has_panel {
                        div()
                            .id(("bg-link", idx))
                            .w(relative(0.27))
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .cursor_pointer()
                            .text_color(p.accent)
                            .underline()
                            .on_click(cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.background.selected_key = Some(entry_for_link.row_key());
                                this.open_background_panel(entry_for_link.clone(), window, cx);
                            }))
                            .child(div().truncate().child(item.name.clone()))
                            .into_any_element()
                    } else {
                        div()
                            .w(relative(0.27))
                            .min_w_0()
                            .truncate()
                            .text_color(p.ink)
                            .child(item.name.clone())
                            .into_any_element()
                    };

                    div()
                        .id(("bg-row", idx))
                        .h(px(32.))
                        .px(px(12.))
                        .border_b_1()
                        .border_color(p.stroke.opacity(0.5))
                        .bg(row_bg)
                        .hover(move |s| s.bg(hover_bg))
                        .flex()
                        .items_center()
                        .gap(px(10.))
                        .text_size(theme::font(13.))
                        .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                            this.background.selected_key = Some(key_for_click.clone());
                            this.background
                                .detail_scroll
                                .set_offset(point(px(0.), px(0.)));
                            if event.click_count() >= 2 && entry_for_dbl.has_panel() {
                                this.open_background_panel(entry_for_dbl.clone(), window, cx);
                            } else {
                                cx.notify();
                            }
                        }))
                        .child(name_cell)
                        .child(
                            div()
                                .w(relative(0.08))
                                .truncate()
                                .font_features(tabular())
                                .text_color(if item.pid > 0 { p.ink } else { p.muted })
                                .child(pid_text),
                        )
                        .child(
                            div()
                                .w(relative(0.24))
                                .truncate()
                                .font_features(tabular())
                                .text_color(p.ink)
                                .child(item.value.clone()),
                        )
                        .child(
                            div()
                                .w(relative(0.11))
                                .truncate()
                                .flex()
                                .items_center()
                                .gap(px(6.))
                                .child(div().size(px(6.)).rounded_full().bg(status_color))
                                .child(div().truncate().text_color(status_color).child(status_text)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_color(p.muted)
                                .child(item.source.clone()),
                        )
                        .into_any_element()
                })
                .collect();

            div()
                .id("background-table-body")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .track_scroll(&self.background.table_scroll)
                .flex()
                .flex_col()
                .children(row_elements)
                .into_any_element()
        };

        let detail_pane = {
            let title_text = selected
                .as_ref()
                .map(|e| e.name.clone())
                .unwrap_or_else(|| {
                    if inv.is_none() {
                        String::new()
                    } else {
                        label("shell.background.panel.empty")
                    }
                });

            let detail_text = selected
                .as_ref()
                .map(|e| e.detail.clone())
                .unwrap_or_default();

            let jump_pid = selected.as_ref().and_then(|e| {
                if e.pid > 0 {
                    Some(e.pid)
                } else {
                    e.matched_pids.as_ref().and_then(|v| v.first().copied())
                }
            });

            let locate_btn = jump_pid.map(|pid| {
                self.btn(
                    "bg-locate-pid",
                    tr!("shell.background.panel.locateProcess", pid = pid),
                    Some("CrosshairIcon"),
                    Tone::Plain,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.reveal_background_pid(pid, window, cx);
                }))
            });

            let open_btn = selected.as_ref().filter(|e| e.has_panel()).map(|e| {
                let waiting = e
                    .start_panel_id
                    .as_deref()
                    .is_some_and(|id| self.background.starting.contains(id));
                let btn_label = if waiting {
                    label("shell.background.panel.waitingReadyEllipsis")
                } else if e.url.is_none() && e.start_panel_id.is_some() {
                    label("shell.background.panel.startAndOpen")
                } else {
                    label("shell.background.panel.openPanel")
                };
                let entry_clone = e.clone();
                self.btn("bg-open-panel", btn_label, Some("ExternalLinkIcon"), Tone::Accent)
                    .inert(waiting)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.open_background_panel(entry_clone.clone(), window, cx);
                    }))
            });

            let stop_btn = selected.as_ref().filter(|e| e.can_stop()).map(|e| {
                let enabled = e.is_running() && !self.background.stopping;
                let entry_clone = e.clone();
                self.btn(
                    "bg-stop-entry",
                    label("shell.background.panel.stop"),
                    Some("StopIcon"),
                    Tone::Danger,
                )
                .inert(!enabled)
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.request_background_stop(entry_clone.clone(), window, cx);
                }))
            });

            div()
                .flex_shrink_0()
                .h(px(176.))
                .border_t_1()
                .border_color(p.stroke)
                .bg(p.layer_strong)
                .flex()
                .flex_col()
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(12.))
                        .py(px(8.))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .min_w_0()
                                .flex_1()
                                .truncate()
                                .text_size(theme::font(13.))
                                .font_weight(theme::LABEL_WEIGHT)
                                .text_color(p.ink)
                                .child(title_text),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .gap(px(6.))
                                .children(locate_btn)
                                .children(open_btn)
                                .children(stop_btn),
                        ),
                )
                .child(
                    div()
                        .id("background-detail-body")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .track_scroll(&self.background.detail_scroll)
                        .px(px(12.))
                        .pb(px(10.))
                        .text_size(theme::font(12.))
                        .text_color(p.ink)
                        .child(detail_text),
                )
        };

        let warn_count = inv.as_ref().map_or(0, |s| s.warnings.len());
        let left_status = if let Some(notice) = self.background.status_notice.as_deref() {
            notice.to_owned()
        } else if let Some(snap) = inv.as_ref() {
            tr!(
                "shell.background.panel.summary",
                count = visible.len(),
                time = snap.time_hms
            )
        } else {
            label("shell.background.panel.ready")
        };

        let right_footer: AnyElement = if warn_count > 0 {
            div()
                .id("bg-warnings")
                .cursor_pointer()
                .text_color(p.temperature)
                .underline()
                .on_click(cx.listener(|this, _, window, cx| {
                    this.show_background_warnings(window, cx);
                }))
                .child(tr!("shell.background.panel.warningsHint", count = warn_count))
                .into_any_element()
        } else {
            div()
                .truncate()
                .text_color(p.muted)
                .child(label("shell.background.panel.footerNote"))
                .into_any_element()
        };

        let footer = div()
            .flex_shrink_0()
            .px_3()
            .py_1p5()
            .border_t_1()
            .border_color(p.stroke)
            .flex()
            .justify_between()
            .items_center()
            .gap_3()
            .text_size(theme::font(12.))
            .text_color(p.muted)
            .child(left_status)
            .child(right_footer);

        div()
            .flex_1()
            .min_h_0()
            .mx(px(12.))
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(toolbar)
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .border_1()
                    .border_color(p.stroke)
                    .rounded(px(8.))
                    .overflow_hidden()
                    .bg(p.layer)
                    .child(table_header)
                    .child(rows_content)
                    .child(detail_pane)
                    .child(footer),
            )
            .into_any_element()
    }
}
