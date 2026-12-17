// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import Foundation

/// What the application and its tunnel extension agree on.
enum Shared {
  /// Keys of the VPN configuration's providerConfiguration: yamabiko's
  /// configuration as text, and the keys derived from its passwords
  /// (MobileDeriveKeys), which the extension must not derive itself.
  static let configKey = "config"
  static let keysKey = "keys"

  /// What the Go runtime in the extension is told to keep within, in
  /// megabytes. The system stops a packet tunnel extension that passes its
  /// allowance, which developers report as about 50 MB; this figure is a
  /// guess some way under that and has not been tried on a device.
  static let memoryLimitMB = 36
}

/// What the application asks its extension (handleAppMessage), as JSON.
/// "control" is a request to yamabiko's control plane, answered in the
/// extension's own process; "logs" asks for what the core has logged since it
/// was last asked.
struct TunnelRequest: Codable {
  var op: String
  var method: String = "GET"
  var target: String = ""
  var body: String = ""
}

/// The answer to a "control" request: the status code and the body, as the
/// control plane gave them.
struct TunnelAnswer: Codable {
  var status: Int
  var body: String
}
