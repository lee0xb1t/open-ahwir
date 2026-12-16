//! 测试 tab：驱动 EPT hook 自检（detour/hide/跨页 + 失效/状态切换）。

use eframe::egui;

use crate::{MyApp, command};

fn test_names(mask: u32) -> String {
    let mut names = Vec::new();

    if mask & command::EPT_TEST_DETOUR_1PAGE != 0 {
        names.push("单页 Detour");
    }
    if mask & command::EPT_TEST_HIDE_1PAGE != 0 {
        names.push("单页 Hide");
    }
    if mask & command::EPT_TEST_DETOUR_CROSS_PAGE != 0 {
        names.push("跨页 Detour");
    }

    if names.is_empty() {
        String::from("-")
    } else {
        names.join(" + ")
    }
}

pub fn show(app: &mut MyApp, ui: &mut egui::Ui) {
    ui.heading("EPT Hook 自检");
    ui.add_space(2.0);

    ui.label(
        "驱动分配一块受控的可执行测试页，在目标函数上交替执行取指与同页数据访问，\
         验证 EPT leaf 状态切换、INVEPT 失效和跨页 detour。需要 Hypervisor 正在运行。",
    );

    ui.horizontal(|ui| {
        ui.label("每 CPU 循环次数:");
        ui.text_edit_singleline(&mut app.ept_test_iterations);
        ui.label(format!(
            "（0 = 默认 {}，最大 {}）",
            command::EPT_TEST_DEFAULT_ITERATIONS,
            command::EPT_TEST_MAX_ITERATIONS
        ));
    });

    ui.horizontal_wrapped(|ui| {
        if ui.button("运行全部 EPT 测试").clicked() {
            app.status = app.run_ept_tests(command::EPT_TEST_ALL);
        }

        if ui.button("仅单页 Detour").clicked() {
            app.status = app.run_ept_tests(command::EPT_TEST_DETOUR_1PAGE);
        }

        if ui.button("仅单页 Hide").clicked() {
            app.status = app.run_ept_tests(command::EPT_TEST_HIDE_1PAGE);
        }

        if ui.button("仅跨页 Detour").clicked() {
            app.status = app.run_ept_tests(command::EPT_TEST_DETOUR_CROSS_PAGE);
        }
    });

    ui.separator();

    if app.ept_test_status.is_empty() {
        ui.label("尚未运行测试");
    } else {
        ui.monospace(&app.ept_test_status);
    }

    ui.separator();
    ui.label("测试覆盖:");
    ui.label(format!(
        " {}: 单页 detour 后交替调用目标函数和读取目标页字节",
        test_names(command::EPT_TEST_DETOUR_1PAGE)
    ));
    ui.label(format!(
        " {}: 单页 hide 后读取目标页应返回 0，调用目标函数应返回原结果",
        test_names(command::EPT_TEST_HIDE_1PAGE)
    ));
    ui.label(format!(
        " {}: 函数入口位于页尾，覆盖两个 4 KiB 页的取指/数据切换",
        test_names(command::EPT_TEST_DETOUR_CROSS_PAGE)
    ));
}
