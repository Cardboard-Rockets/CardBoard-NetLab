use super::{Locale, Text, Workspace};
use crate::egui::{self, Button, DragValue, Ui};
use netlab_topology::{CustomLayout, Error, NodeId, Profile};

pub(super) struct Catalog {
    profile: Profile,
    layout: CustomLayout,
}

impl Default for Catalog {
    fn default() -> Self {
        Self {
            profile: Profile::Router,
            layout: CustomLayout {
                copper: 2,
                fast_ethernet: 0,
                uplink: 1,
            },
        }
    }
}

impl Catalog {
    pub(super) fn show(&mut self, ui: &mut Ui, locale: Locale) -> Option<(Profile, CustomLayout)> {
        let tr = |key| locale.get(key);
        ui.collapsing(tr(Text::CustomChassis), |ui| {
            egui::ComboBox::from_id_salt("custom-chassis-role")
                .selected_text(tr(role(self.profile)))
                .show_ui(ui, |ui| {
                    for profile in [Profile::Router, Profile::Switch] {
                        ui.selectable_value(&mut self.profile, profile, tr(role(profile)));
                    }
                });
            if self.profile == Profile::Router {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .small_button("2 × Fa")
                        .on_hover_text("FastEthernet (100 Mbps)")
                        .clicked()
                    {
                        self.layout.copper = 0;
                        self.layout.fast_ethernet = 2;
                    }
                    if ui
                        .small_button("2 × Gi")
                        .on_hover_text("GigabitEthernet (1000 Mbps)")
                        .clicked()
                    {
                        self.layout.copper = 2;
                        self.layout.fast_ethernet = 0;
                    }
                });
            }
            counts(ui, locale, self.profile, &mut self.layout);
            if !self.layout.valid_for(self.profile) {
                ui.weak(tr(Text::CustomInvalid));
            }
            ui.add_enabled(
                self.layout.valid_for(self.profile),
                Button::new(tr(Text::CustomAdd)),
            )
            .clicked()
            .then_some((self.profile, self.layout))
        })
        .body_returned
        .flatten()
    }
}

#[derive(Default)]
pub(super) struct Resize {
    draft: Option<(NodeId, u64, CustomLayout)>,
}

impl Resize {
    pub(super) fn show(
        &mut self,
        ui: &mut Ui,
        locale: Locale,
        workspace: &mut Workspace,
        id: NodeId,
    ) -> Option<Result<(), Error>> {
        let node = workspace.topology.node(id)?;
        let current = node.custom_layout()?;
        let profile = node.profile;
        let powered = workspace.topology.powered(id).unwrap_or_default();
        let revision = workspace.revision;
        if !self
            .draft
            .is_some_and(|(node, rev, _)| node == id && rev == revision)
        {
            self.draft = Some((id, revision, current));
        }
        let (_, _, layout) = self.draft.as_mut()?;
        let tr = |key| locale.get(key);
        ui.collapsing(tr(Text::CustomChassis), |ui| {
            ui.add_enabled_ui(!powered, |ui| counts(ui, locale, profile, layout));
            if powered {
                ui.weak(tr(Text::CustomPowerOff));
            } else if !layout.valid_for(profile) {
                ui.weak(tr(Text::CustomInvalid));
            }
            if ui
                .add_enabled(
                    !powered && *layout != current && layout.valid_for(profile),
                    Button::new(tr(Text::CustomApply)),
                )
                .clicked()
            {
                Some(workspace.resize_equipment(id, *layout))
            } else {
                None
            }
        })
        .body_returned
        .flatten()
    }
}

fn role(profile: Profile) -> Text {
    match profile {
        Profile::Router => Text::CustomRouter,
        _ => Text::CustomSwitch,
    }
}

fn counts(ui: &mut Ui, locale: Locale, profile: Profile, layout: &mut CustomLayout) {
    for (key, value, max) in [
        (
            "GigabitEthernet",
            &mut layout.copper,
            CustomLayout::MAX_COPPER,
        ),
        (
            "FastEthernet",
            &mut layout.fast_ethernet,
            CustomLayout::MAX_FAST,
        ),
        (
            if profile == Profile::Router {
                locale.get(Text::CustomSerial)
            } else {
                locale.get(Text::CustomFiber)
            },
            &mut layout.uplink,
            CustomLayout::MAX_UPLINK,
        ),
    ] {
        ui.label(key);
        ui.horizontal(|ui| {
            ui.add(DragValue::new(value).range(0..=max));
            if key == "GigabitEthernet" {
                ui.weak("1000 Mb/s");
            } else if key == "FastEthernet" {
                ui.weak("100 Mb/s");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::Medium;
    use std::io::Cursor;

    #[test]
    fn narrow_forms_keep_drafts_separate_and_reset_when_the_workspace_changes() {
        let mut ws = Workspace::new();
        let initial = CustomLayout {
            copper: 4,
            fast_ethernet: 0,
            uplink: 2,
        };
        assert!(ws.add_custom(Profile::Switch, initial));
        let id = ws.selected.unwrap();
        let mut catalog = Catalog::default();
        let mut resize = Resize::default();
        let ctx = egui::Context::default();
        let input = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(178.0, 360.0),
            )),
            ..Default::default()
        };
        for locale in [Locale::Ru, Locale::En] {
            let output = ctx.run(input(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let mut sample = initial;
                    counts(ui, locale, Profile::Switch, &mut sample);
                    assert!(catalog.show(ui, locale).is_none());
                    assert!(resize.show(ui, locale, &mut ws, id).is_none());
                });
            });
            assert!(!output.shapes.is_empty());
            assert_eq!(ws.topology.node(id).unwrap().custom_layout(), Some(initial));
        }

        let edited = CustomLayout {
            copper: 2,
            fast_ethernet: 0,
            uplink: 1,
        };
        resize.draft.as_mut().unwrap().2 = edited;
        let old_rev = ws.revision;
        assert_eq!(
            ws.resize_equipment(id, edited),
            Err(Error::CustomLayoutRequiresPowerOff)
        );
        assert_eq!(ws.revision, old_rev);
        let previous = ws.topology.clone();
        ws.topology.set_power(id, false).unwrap();
        ws.record_if_changed(previous);
        let _ = ctx.run(input(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                assert!(resize.show(ui, Locale::Ru, &mut ws, id).is_none());
            });
        });
        assert_eq!(resize.draft.unwrap(), (id, ws.revision, initial));
        let previous_rev = ws.revision;
        ws.resize_equipment(id, edited).unwrap();
        assert_eq!(ws.revision, previous_rev + 1);
        assert!(ws.history(false));
        assert_eq!(ws.topology.node(id).unwrap().custom_layout(), Some(initial));
        assert_eq!(ws.topology.powered(id), Some(false));
        assert!(ws.history(true));

        let archive =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let reopened = netlab_project_format::read_from(archive).unwrap().project;
        let node = reopened.node(id).unwrap();
        assert_eq!(node.custom_layout(), Some(edited));
        let fiber = node.port(CustomLayout::FIRST_UPLINK).unwrap();
        assert_eq!(fiber.medium, Medium::Fiber);
        assert_eq!(
            super::super::port_label(true, CustomLayout::FIRST_UPLINK, fiber),
            "Fiber0/1"
        );
        assert!(node.port(CustomLayout::FIRST_UPLINK + 1).is_none());
    }
}
