// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import SwiftUI

/// yamabiko on a phone, as a VPN: one screen, with the configuration, the
/// switch that turns the tunnel on, and what the tunnel says of itself.
@main
struct YamabikoApp: App {
  @StateObject private var model = TunnelModel()

  var body: some Scene {
    WindowGroup {
      ContentView()
        .environmentObject(model)
        .task { await model.load() }
    }
  }
}
