// MacLocker - open BitLocker drives on macOS.
// SPDX-License-Identifier: GPL-2.0-or-later

import AppKit
import SwiftUI

@main
struct MacLockerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var model = AppModel.shared

    var body: some Scene {
        Window("MacLocker", id: "main") {
            MainWindow()
                .environment(model)
                .frame(minWidth: 640, minHeight: 420)
                .onAppear { WindowPolicy.windowDidShow() }
                .onDisappear { WindowPolicy.windowDidHide() }
        }
        .defaultSize(width: 760, height: 500)
        .windowResizability(.contentMinSize)

        MenuBarExtra {
            MenuBarContent()
                .environment(model)
        } label: {
            Image(systemName: model.mountedCount > 0 ? "lock.open.fill" : "lock.fill")
                .accessibilityLabel("MacLocker")
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView()
                .environment(model)
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Unit tests run inside the app; they must never touch real drives.
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
            || NSClassFromString("XCTestCase") != nil {
            return
        }
        AppModel.shared.start()
    }

    /// Mounted volumes keep working after the app quits (each is served by
    /// its own engine process), so quitting needs no confirmation.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }
}

/// MacLocker lives in the menu bar; it shows a Dock icon only while its
/// window is open, like other menu bar utilities.
@MainActor
enum WindowPolicy {
    static func windowDidShow() {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate()
    }

    /// Opening a window from the menu bar panel can leave it behind other
    /// apps' windows (or ordered out); make sure it ends up in front.
    static func bringMainWindowForward() {
        DispatchQueue.main.async {
            for window in NSApp.windows where window.identifier?.rawValue.hasPrefix("main") == true
                || window.title == "MacLocker" {
                window.makeKeyAndOrderFront(nil)
            }
            NSApp.activate()
        }
    }

    static func windowDidHide() {
        NSApp.setActivationPolicy(.accessory)
    }
}
