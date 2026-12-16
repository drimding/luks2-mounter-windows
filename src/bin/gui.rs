// GUI front-end for the LUKS2 WinFsp mount. Talks to the already-registered
// WinFsp launcher service and never touches the LUKS2/ext4 code or the raw disk
// itself. The passphrase goes from this process's memory through the launcher's
// named pipe to the standard input of the mounting service, never to a command line.
#![windows_subsystem = "windows"]

use eframe::egui;
use std::process::Command;

#[path = "../language.rs"]
mod language;
#[path = "../launcher.rs"]
mod launcher;
#[path = "../system.rs"]
mod system;

use language::Language;

const SERVICE_CLASS: &str = "Luks2Winfsp";
const INSTANCE: &str = "usbdrive";
/// Only a build without the `write` feature mounts read-only.
const WRITABLE: bool = cfg!(feature = "write");
const CLEAN_UNMOUNT: &str = "Unmounted cleanly.";

struct UsbDisk {
    number: u32,
    friendly_name: String,
    size_bytes: u64,
}

struct App {
    language: Language,
    disks: Vec<UsbDisk>,
    selected: Option<usize>,
    mountpoint: String,
    passphrase: String,
    show_passphrase: bool,
    status: String,
    is_error: bool,
    mounted: bool,
}

impl Default for App {
    fn default() -> Self {
        let disks = list_usb_disks();
        // The mount lives in the WinFsp service, so it survives this window closing.
        let running = running_mount();
        App {
            language: Language::detect(),
            selected: match &running {
                Some(m) => m.disk_number.and_then(|n| disks.iter().position(|d| d.number == n)),
                None => only_disk(&disks),
            },
            disks,
            mounted: running.is_some(),
            mountpoint: running.and_then(|m| m.mountpoint).unwrap_or_else(|| "Z:".to_string()),
            passphrase: String::new(),
            show_passphrase: false,
            status: String::new(),
            is_error: false,
        }
    }
}

fn list_usb_disks() -> Vec<UsbDisk> {
    let script = "Get-Disk | Where-Object BusType -eq 'USB' | \
                  ForEach-Object { \"$($_.Number)|$($_.FriendlyName)|$($_.Size)\" }";
    let Ok(output) = Command::new("powershell.exe").args(["-NoProfile", "-Command", script]).output() else {
        return vec![];
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.trim().splitn(3, '|').collect();
            if parts.len() != 3 {
                return None;
            }
            Some(UsbDisk {
                number: parts[0].parse().ok()?,
                friendly_name: parts[1].to_string(),
                size_bytes: parts[2].parse().ok()?,
            })
        })
        .collect()
}

/// Runs a WinFsp launcher command on our instance.
fn launchctl(command: &str) -> Result<std::process::Output, String> {
    let program = system::winfsp_file("launchctl-x64.exe").ok_or("WinFsp is not installed")?;
    Command::new(program).args([command, SERVICE_CLASS, INSTANCE]).output().map_err(|e| e.to_string())
}

// launchctl always exits 0 — success/failure is only reported as "OK"/"KO ..."
// text on stdout, so that's what must be checked, not the process exit code.
fn check_launchctl_output(output: &std::process::Output) -> Result<(), String> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stdout.trim_start().starts_with("OK") {
        Ok(())
    } else {
        Err(format!("{stdout}{stderr}").trim().to_string())
    }
}

/// Whether `{mountpoint}\` is actually accessible right now — used to double-check
/// after a reported failure, since Argon2id + real disk reads during mount can take
/// longer than the launcher's own wait, producing a spurious ERROR_TIMEOUT (1460) on a
/// mount that in fact completed moments later.
fn mountpoint_is_live(mountpoint: &str) -> bool {
    std::path::Path::new(&format!(r"{mountpoint}\")).exists()
}

/// The service has no other way to say what went wrong.
fn last_log_line() -> String {
    let log = std::fs::read(system::service_log()).unwrap_or_default();
    String::from_utf8_lossy(&log).lines().last().unwrap_or_default().to_string()
}

/// What the service wrote to its log, in the user's language where it is something
/// the user can act on.
fn explain(log_line: &str, language: Language) -> String {
    let reason = log_line.strip_prefix("ERROR: ").unwrap_or(log_line);
    let ukrainian = match reason {
        "wrong passphrase" => "неправильний пароль",
        "the disk has errors, run e2fsck in Linux first" => "на диску є помилки, спершу запустіть e2fsck у Linux",
        "writing is supported only with a single data segment" => "запис на диск із такою розміткою LUKS не підтримується",
        _ => reason,
    };
    language.pick(reason, ukrainian).to_string()
}

fn mount(disk_number: u32, mountpoint: &str, passphrase: &str, language: Language) -> Result<(), String> {
    let target = if WRITABLE { format!("{mountpoint},rw") } else { mountpoint.to_string() };
    let device_path = format!(r"\\.\PHYSICALDRIVE{disk_number}");
    match launcher::start_with_secret(SERVICE_CLASS, INSTANCE, &[&device_path, &target], passphrase) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Give a slow mount a moment to finish, then trust reality over the launcher.
            std::thread::sleep(std::time::Duration::from_secs(2));
            if mountpoint_is_live(mountpoint) {
                Ok(())
            } else {
                let reason = last_log_line();
                Err(if reason.contains("ERROR") { explain(&reason, language) } else { e })
            }
        }
    }
}

/// Our instance as the launcher service reports it. The details are optional:
/// they come from its command line, the only place the service exposes them.
#[derive(Debug, PartialEq)]
struct RunningMount {
    disk_number: Option<u32>,
    mountpoint: Option<String>,
}

fn running_mount() -> Option<RunningMount> {
    let output = launchctl("info").ok()?;
    check_launchctl_output(&output).ok()?;
    Some(parse_running_mount(&String::from_utf8_lossy(&output.stdout)))
}

fn parse_running_mount(info: &str) -> RunningMount {
    let mut words = info.split_whitespace().map(|w| w.trim_matches('"'));
    let mut mount = RunningMount { disk_number: None, mountpoint: None };
    while let Some(word) = words.next() {
        if let Some(number) = word.to_ascii_uppercase().strip_prefix(r"\\.\PHYSICALDRIVE") {
            mount.disk_number = number.parse().ok();
        } else if word == "--mountpoint" {
            let target = words.next().unwrap_or_default();
            let letter = target.strip_suffix(",rw").unwrap_or(target);
            mount.mountpoint = Some(letter.to_string()).filter(|m| !m.is_empty());
        }
    }
    mount
}

/// Typing in the wrong keyboard layout is easy to miss behind the dots. Only worth
/// a warning: such a passphrase can be the right one.
fn has_unusual_letters(passphrase: &str) -> bool {
    !passphrase.is_ascii()
}

/// Preselects the disk when there is nothing to choose between.
fn only_disk(disks: &[UsbDisk]) -> Option<usize> {
    (disks.len() == 1).then_some(0)
}

fn size_label(d: &UsbDisk, language: Language) -> String {
    format!("{:.0} {}", d.size_bytes as f64 / 1e9, language.pick("GB", "ГБ"))
}

fn disk_label(d: &UsbDisk, language: Language) -> String {
    format!("{}, {} ({} {})", d.friendly_name, size_label(d, language), language.pick("disk", "диск"), d.number)
}

fn unmount() -> Result<(), String> {
    let output = launchctl("stop")?;
    check_launchctl_output(&output)
}

/// Waits until a writable disk is safe to unplug: the service goes on writing
/// after it has accepted the request to stop.
fn wait_for_clean_unmount(language: Language) -> Result<(), String> {
    for _ in 0..60 {
        if running_mount().is_none() {
            let last = last_log_line();
            if last == CLEAN_UNMOUNT {
                return Ok(());
            }
            let warning =
                language.pick("the latest changes may not have been saved", "останні зміни могли не зберегтися");
            return Err(format!("{warning}. {}", explain(&last, language)));
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let warning = language
        .pick("the service is still running, do not unplug the disk", "служба ще працює, не витягуйте диск");
    Err(warning.to_string())
}

impl App {
    fn mount_selected(&mut self) {
        let Some(disk) = self.selected.and_then(|i| self.disks.get(i)) else {
            return;
        };
        let result = mount(disk.number, &self.mountpoint, &self.passphrase, self.language);
        self.passphrase.clear();
        self.show_passphrase = false;
        self.is_error = result.is_err();
        self.status = match result {
            Ok(()) => {
                self.mounted = true;
                String::new()
            }
            Err(e) => format!("{}: {e}", self.language.pick("Mount failed", "Не вдалося підключити")),
        };
    }

    fn unmount_current(&mut self) {
        let result = unmount();
        let result = if WRITABLE { result.and_then(|()| wait_for_clean_unmount(self.language)) } else { result };
        self.is_error = result.is_err();
        self.status = match result {
            Ok(()) => {
                self.mounted = false;
                self.language.pick("Unmounted.", "Диск відʼєднано.").to_string()
            }
            Err(e) => format!("{}: {e}", self.language.pick("Unmount failed", "Не вдалося відʼєднати")),
        };
    }

    fn open_in_explorer(&mut self) {
        if let Err(e) = Command::new("explorer.exe").arg(format!(r"{}\", self.mountpoint)).spawn() {
            self.is_error = true;
            self.status = format!("{}: {e}", self.language.pick("Could not open Explorer", "Не вдалося відкрити Провідник"));
        }
    }

    fn contents(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing = egui::vec2(12.0, 6.0);
        ui.spacing_mut().interact_size.y = CONTROL_HEIGHT;
        if self.mounted {
            self.mounted_view(ui);
        } else {
            self.mount_form(ui);
        }
        if !self.status.is_empty() {
            ui.add_space(6.0);
            let color = if self.is_error { error_color(ui) } else { success_color(ui) };
            ui.colored_label(color, &self.status);
        }
    }

    /// Offers the other language, by its own name.
    fn language_switch(&mut self, ui: &mut egui::Ui) {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let other = self.language.other();
            if ui.link(egui::RichText::new(other.name()).size(11.0)).clicked() {
                self.language = other;
                self.language.save();
                // It was composed in the previous language.
                self.status.clear();
            }
        });
    }

    fn mount_form(&mut self, ui: &mut egui::Ui) {
        let letter_width = 88.0;
        let disk_width = ui.available_width() - letter_width - ui.spacing().item_spacing.x;
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(disk_width);
                ui.weak(self.language.pick("USB disk", "USB-диск"));
                self.disk_picker(ui, disk_width);
            });
            ui.vertical(|ui| {
                ui.weak(self.language.pick("Letter", "Літера"));
                ui.add_sized([letter_width, CONTROL_HEIGHT], text_field(&mut self.mountpoint));
            });
        });
        ui.add_space(8.0);

        ui.weak(self.language.pick("LUKS passphrase", "Пароль LUKS"));
        let full_width = [ui.available_width(), CONTROL_HEIGHT];
        let password = ui
            .horizontal(|ui| {
                let field = text_field(&mut self.passphrase).password(!self.show_passphrase);
                let field = ui.add_sized([disk_width, CONTROL_HEIGHT], field);
                let label = if self.show_passphrase {
                    self.language.pick("Hide", "Сховати")
                } else {
                    self.language.pick("Show", "Показати")
                };
                if ui.add_sized([letter_width, CONTROL_HEIGHT], egui::Button::new(label).corner_radius(6)).clicked() {
                    self.show_passphrase = !self.show_passphrase;
                }
                field
            })
            .inner;
        if has_unusual_letters(&self.passphrase) {
            let color = warning_color(ui);
            let warning = self.language.pick(
                "Contains non-English characters. Check the keyboard layout.",
                "Є неанглійські символи. Перевірте розкладку клавіатури.",
            );
            ui.colored_label(color, warning);
        }
        ui.add_space(8.0);

        let can_mount = self.selected.is_some() && !self.passphrase.is_empty();
        let submitted = password.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let label = self.language.pick("Mount", "Підключити");
        let clicked = ui
            .add_enabled_ui(can_mount, |ui| ui.add_sized(full_width, primary_button(label)).clicked())
            .inner;
        if can_mount && (clicked || submitted) {
            self.mount_selected();
        }
    }

    fn disk_picker(&mut self, ui: &mut egui::Ui, width: f32) {
        let language = self.language;
        let selected_text = match self.selected.and_then(|i| self.disks.get(i)) {
            Some(d) => disk_label(d, language),
            None if self.disks.is_empty() => language.pick("No USB disks found", "USB-дисків не знайдено").to_string(),
            None => language.pick("Select a disk", "Виберіть диск").to_string(),
        };
        let mut refresh = false;
        egui::ComboBox::from_id_salt("disk_combo").width(width).truncate().selected_text(selected_text).show_ui(
            ui,
            |ui| {
                for (i, d) in self.disks.iter().enumerate() {
                    ui.selectable_value(&mut self.selected, Some(i), disk_label(d, language));
                }
                refresh = ui.selectable_label(false, language.pick("Refresh list", "Оновити список")).clicked();
            },
        );
        if refresh {
            self.disks = list_usb_disks();
            self.selected = only_disk(&self.disks);
        }
    }

    fn mounted_view(&mut self, ui: &mut egui::Ui) {
        let language = self.language;
        let disk = self.selected.and_then(|i| self.disks.get(i));
        let name = disk.map_or(language.pick("LUKS2 disk", "Диск LUKS2"), |d| d.friendly_name.as_str());
        let access = if WRITABLE {
            language.pick("read and write", "читання і запис")
        } else {
            language.pick("read-only", "лише читання")
        };
        let details = match disk {
            Some(d) => format!("{}, {access}", size_label(d, language)),
            None => format!("{}: {access}", language.pick("Mode", "Режим")),
        };
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            drive_icon(ui);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.heading(format!("{name} {} {}", language.pick("on", "на"), self.mountpoint));
                ui.weak(details);
            });
        });
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().interact_size.y = 20.0;
            let color = success_color(ui);
            check_icon(ui, color);
            ui.label(semibold(language.pick("Disk is ready to use", "Диск готовий до роботи")).color(color));
        });
        ui.add_space(8.0);

        let full_width = [ui.available_width(), CONTROL_HEIGHT];
        if ui.add_sized(full_width, primary_button(language.pick("Open in Explorer", "Відкрити в Провіднику"))).clicked() {
            self.open_in_explorer();
        }
        ui.add_space(6.0);
        let label = language.pick("Unmount", "Відʼєднати");
        if ui.add_sized(full_width, egui::Button::new(semibold(label)).corner_radius(6)).clicked() {
            self.unmount_current();
        }
    }
}

const NOTICES: [(&str, &[(&str, &str)]); 2] = [
    (
        "LUKS2 Mounter for Windows by Serhii Viontsek, GPL-3.0",
        &[("GitHub", "https://github.com/drimding/luks2-mounter-windows")],
    ),
    (
        "WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos",
        &[("GitHub", "https://github.com/winfsp/winfsp")],
    ),
];
const CONTROL_HEIGHT: f32 = 40.0;
const ACCENT: egui::Color32 = egui::Color32::from_rgb(0, 95, 184);
const SEMIBOLD: &str = "semibold";

fn semibold(text: &str) -> egui::RichText {
    egui::RichText::new(text).family(egui::FontFamily::Name(SEMIBOLD.into()))
}

fn primary_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(semibold(text).color(egui::Color32::WHITE)).fill(ACCENT).corner_radius(6)
}

fn text_field(value: &mut String) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(value).margin(egui::Margin::symmetric(10, 6)).vertical_align(egui::Align::Center)
}

fn success_color(ui: &egui::Ui) -> egui::Color32 {
    if ui.visuals().dark_mode {
        egui::Color32::from_rgb(120, 220, 150)
    } else {
        egui::Color32::from_rgb(23, 107, 54)
    }
}

fn warning_color(ui: &egui::Ui) -> egui::Color32 {
    if ui.visuals().dark_mode {
        egui::Color32::from_rgb(255, 200, 100)
    } else {
        egui::Color32::from_rgb(140, 80, 0)
    }
}

fn error_color(ui: &egui::Ui) -> egui::Color32 {
    if ui.visuals().dark_mode {
        egui::Color32::from_rgb(255, 130, 130)
    } else {
        egui::Color32::from_rgb(180, 30, 30)
    }
}

fn drive_icon(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(44.0, 44.0), egui::Sense::hover());
    let color = if ui.visuals().dark_mode { egui::Color32::from_rgb(108, 182, 255) } else { ACCENT };
    let stroke = egui::Stroke::new(3.0, color);
    let body = egui::Rect::from_center_size(rect.center(), egui::vec2(36.0, 25.0));
    let painter = ui.painter();
    painter.rect_stroke(body, 5, stroke, egui::StrokeKind::Inside);
    painter.hline(body.x_range(), body.center().y + 1.0, stroke);
    painter.circle_filled(body.left_bottom() + egui::vec2(9.0, -6.5), 1.6, color);
    painter.hline(body.left() + 14.0..=body.left() + 21.0, body.bottom() - 6.5, egui::Stroke::new(2.5, color));
}

fn check_icon(ui: &mut egui::Ui, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(16.0, 20.0), egui::Sense::hover());
    let c = rect.center();
    let points = vec![c + egui::vec2(-6.0, 0.5), c + egui::vec2(-2.0, 4.5), c + egui::vec2(6.5, -4.5)];
    ui.painter().add(egui::Shape::line(points, egui::Stroke::new(2.0, color)));
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // eframe hands over a Ui with no background: without a panel the light
        // theme's dark text lands on a black window.
        let frame = egui::Frame::central_panel(ui.style()).inner_margin(24);
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            egui::Panel::bottom("notice").show_separator_line(false).frame(egui::Frame::NONE).show(ui, |ui| {
                // Both licences ask for these notices: see NOTICE.
                ui.spacing_mut().item_spacing = egui::vec2(4.0, 2.0);
                ui.spacing_mut().interact_size.y = 0.0;
                for (row, (notice, links)) in NOTICES.into_iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.weak(egui::RichText::new(notice).size(11.0));
                        for (name, url) in links {
                            ui.hyperlink_to(egui::RichText::new(*name).size(11.0), *url);
                        }
                        if row == 0 {
                            self.language_switch(ui);
                        }
                    });
                }
            });
            egui::ScrollArea::vertical().show(ui, |ui| self.contents(ui));
        });
    }
}

/// Uses the fonts of Windows: egui's own are left out, because the licence of one
/// of them is not a free one.
fn apply_fonts(ctx: &egui::Context) {
    let dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let mut fonts = egui::FontDefinitions::empty();
    let families = [
        (egui::FontFamily::Proportional, ["segoeui.ttf", "arial.ttf", "tahoma.ttf"]),
        (egui::FontFamily::Monospace, ["consola.ttf", "cour.ttf", "segoeui.ttf"]),
        (egui::FontFamily::Name(SEMIBOLD.into()), ["seguisb.ttf", "segoeui.ttf", "arial.ttf"]),
    ];
    for (family, files) in families {
        let mut names = vec![];
        for file in files {
            if let Ok(bytes) = std::fs::read(format!(r"{dir}\Fonts\{file}")) {
                fonts.font_data.insert(file.to_string(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
                names.push(file.to_string());
            }
        }
        fonts.families.insert(family, names);
    }
    ctx.set_fonts(fonts);
}

/// Larger text and stronger contrast than egui's defaults, in both themes.
fn apply_style(ctx: &egui::Context) {
    use egui::{FontFamily, FontId, TextStyle};
    ctx.all_styles_mut(|style| {
        style.text_styles.insert(TextStyle::Heading, FontId::new(22.0, FontFamily::Name(SEMIBOLD.into())));
        style.text_styles.insert(TextStyle::Body, FontId::new(15.0, FontFamily::Proportional));
        style.text_styles.insert(TextStyle::Button, FontId::new(15.0, FontFamily::Proportional));
        let gray = egui::Color32::from_gray;
        let visuals = &mut style.visuals;
        let (text, weak, border, field) = if visuals.dark_mode {
            (gray(240), gray(180), gray(100), gray(38))
        } else {
            (gray(27), gray(88), gray(196), gray(255))
        };
        visuals.weak_text_color = Some(weak);
        visuals.text_edit_bg_color = Some(field);
        visuals.widgets.noninteractive.fg_stroke.color = text;
        for widget in [&mut visuals.widgets.inactive, &mut visuals.widgets.hovered, &mut visuals.widgets.open] {
            widget.fg_stroke.color = text;
            widget.corner_radius = 6.into();
        }
        visuals.widgets.inactive.weak_bg_fill = field;
        visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, border);
    });
}

fn main() -> eframe::Result<()> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../../assets/icon.png")).expect("a valid icon");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([480.0, 370.0])
            .with_resizable(false)
            .with_icon(icon),
        ..Default::default()
    };
    eframe::run_native(
        "LUKS2 Mounter for Windows",
        options,
        Box::new(|cc| {
            apply_fonts(&cc.egui_ctx);
            apply_style(&cc.egui_ctx);
            Ok(Box::new(App::default()))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_disk_and_letter_from_service_command_line() {
        let info = r#"OK
Luks2Winfsp usbdrive
1234
"C:\x\luks2-winfsp.exe" mount-service "\\.\PHYSICALDRIVE1" --mountpoint "Z:""#;
        let expected = RunningMount { disk_number: Some(1), mountpoint: Some("Z:".to_string()) };
        assert_eq!(parse_running_mount(info), expected);
        assert_eq!(parse_running_mount(&info.replace("Z:", "Z:,rw")), expected);
    }

    #[test]
    fn explains_failures_in_the_chosen_language() {
        let line = "ERROR: wrong passphrase";
        assert_eq!(explain(line, Language::English), "wrong passphrase");
        assert_eq!(explain(line, Language::Ukrainian), "неправильний пароль");
        assert_eq!(explain("ERROR: something new", Language::Ukrainian), "something new");
    }

    #[test]
    fn warns_about_a_passphrase_in_another_layout() {
        assert!(has_unusual_letters("Зфыыцщкв1"));
        assert!(!has_unusual_letters(r#"Pass word1!"\~"#));
        assert!(!has_unusual_letters(""));
    }

    /// Starts mounting the image `LUKS_IMAGE` on V: through the installed service.
    /// `installer/ci-test.ps1` checks the outcome.
    #[test]
    #[ignore]
    fn launcher_starts_the_service() {
        // Its answer is that nothing is mounted, but the program must be found.
        assert!(!launchctl("info").unwrap().stdout.is_empty());
        let image = std::env::var("LUKS_IMAGE").unwrap();
        launcher::start_with_secret(SERVICE_CLASS, "ci", &[&image, "V:,rw"], "test").unwrap();
    }

    #[test]
    fn missing_command_line_leaves_details_unknown() {
        let expected = RunningMount { disk_number: None, mountpoint: None };
        assert_eq!(parse_running_mount("OK\nLuks2Winfsp usbdrive\n1234"), expected);
    }
}
