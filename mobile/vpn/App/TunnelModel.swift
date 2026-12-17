// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import Foundation
import NetworkExtension
import Yamabiko

/// A lane, as the core reports it: a name for a choice of exit.
struct Lane: Identifiable, Equatable {
  let name: String
  let exit: String  // the node it is set to
  let on: String  // the node that has its new connections; empty: closed
  let closed: Bool
  var id: String { name }
}

/// The VPN configuration the system keeps for this application, the
/// configuration text behind it, and what the running tunnel says of itself.
/// The tunnel runs in the extension's process: it is asked through provider
/// messages, which reach nobody but this application's own extension.
@MainActor
final class TunnelModel: ObservableObject {
  @Published var config: String = ""
  @Published private(set) var status: NEVPNStatus = .invalid
  @Published private(set) var busy = false
  @Published var problem: String?
  @Published private(set) var active = ""
  @Published private(set) var exits: [String] = []
  @Published private(set) var lanes: [Lane] = []
  @Published private(set) var bytesUp: Int64 = 0
  @Published private(set) var bytesDown: Int64 = 0
  @Published private(set) var log: [String] = []

  private var manager: NETunnelProviderManager?
  private var observer: NSObjectProtocol?
  private var poll: Task<Void, Never>?

  var version: String { MobileVersion() }
  var connected: Bool { status == .connected }

  // MARK: the configuration text

  private var configFile: URL? {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
      .appendingPathComponent("yamabiko.toml")
  }

  /// Keeps the configuration text for the next launch, in a file only this
  /// application can read, and not while the phone is locked.
  func save() {
    guard let file = configFile else { return }
    do {
      try FileManager.default.createDirectory(
        at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
      try config.data(using: .utf8)?.write(to: file, options: [.atomic, .completeFileProtection])
    } catch {
      problem = error.localizedDescription
    }
  }

  // MARK: the VPN configuration

  /// Reads what was kept, and the VPN configuration if the system has one.
  func load() async {
    if let file = configFile, let text = try? String(contentsOf: file, encoding: .utf8) {
      config = text
    }
    do {
      let all = try await NETunnelProviderManager.loadAllFromPreferences()
      manager = all.first
      if let manager { follow(manager) }
    } catch {
      problem = error.localizedDescription
    }
  }

  private func follow(_ manager: NETunnelProviderManager) {
    status = manager.connection.status
    if let observer { NotificationCenter.default.removeObserver(observer) }
    observer = NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange, object: manager.connection, queue: .main
    ) { [weak self] _ in
      Task { @MainActor in self?.statusChanged() }
    }
    statusChanged()
  }

  private func statusChanged() {
    guard let manager else { return }
    status = manager.connection.status
    poll?.cancel()
    poll = nil
    if status == .connected {
      poll = Task { [weak self] in
        while !Task.isCancelled {
          await self?.refresh()
          try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
      }
    } else if status == .disconnected || status == .invalid {
      active = ""
      exits = []
      lanes = []
    }
  }

  /// Turns the tunnel on with the configuration as it stands. The keys of its
  /// passwords are derived here: a derivation takes 64 MiB, which this
  /// process has and the extension has not. The system asks the person, the
  /// first time, whether this application may add a VPN configuration.
  func connect() async {
    guard !busy else { return }
    busy = true
    defer { busy = false }
    problem = nil
    save()
    let text = config
    let derived = await Task.detached(priority: .userInitiated) { () -> (String, String?) in
      var error: NSError?
      let keys = MobileDeriveKeys(text, &error)
      return (keys, error?.localizedDescription)
    }.value
    if let failed = derived.1 {
      problem = failed
      return
    }
    do {
      let manager = self.manager ?? NETunnelProviderManager()
      let proto = NETunnelProviderProtocol()
      proto.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
      proto.serverAddress = "yamabiko"  // shown in Settings; the servers are in the configuration
      proto.providerConfiguration = [Shared.configKey: text, Shared.keysKey: derived.0]
      manager.protocolConfiguration = proto
      manager.localizedDescription = "yamabiko"
      manager.isEnabled = true
      try await manager.saveToPreferences()
      try await manager.loadFromPreferences()  // the system's copy is the one that can be started
      self.manager = manager
      follow(manager)
      try manager.connection.startVPNTunnel()
    } catch {
      problem = error.localizedDescription
    }
  }

  func disconnect() {
    manager?.connection.stopVPNTunnel()
  }

  // MARK: asking the tunnel

  private func send(_ request: TunnelRequest) async -> Data? {
    guard let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(request)
    else { return nil }
    return await withCheckedContinuation { continuation in
      do {
        try session.sendProviderMessage(data) { continuation.resume(returning: $0) }
      } catch {
        continuation.resume(returning: nil)
      }
    }
  }

  /// A request to the core's control plane: the status code and the body.
  private func control(_ method: String, _ target: String) async -> TunnelAnswer? {
    guard let data = await send(TunnelRequest(op: "control", method: method, target: target))
    else { return nil }
    return try? JSONDecoder().decode(TunnelAnswer.self, from: data)
  }

  /// Reads the tunnel's status and what it has logged since last time.
  func refresh() async {
    if let answer = await control("GET", "/status"), answer.status == 200 {
      take(status: answer.body)
    }
    if let data = await send(TunnelRequest(op: "logs")),
      let text = String(data: data, encoding: .utf8), !text.isEmpty
    {
      log.append(contentsOf: text.split(separator: "\n").map(String.init))
      if log.count > 400 { log.removeFirst(log.count - 400) }
    }
  }

  private func take(status body: String) {
    guard let data = body.data(using: .utf8),
      let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else { return }
    active = json["active"] as? String ?? ""
    exits = json["exits"] as? [String] ?? []
    let stats = json["stats"] as? [String: Any] ?? [:]
    bytesUp = (stats["bytes_up"] as? NSNumber)?.int64Value ?? 0
    bytesDown = (stats["bytes_down"] as? NSNumber)?.int64Value ?? 0
    lanes = (json["lanes"] as? [[String: Any]] ?? []).map {
      Lane(
        name: $0["name"] as? String ?? "", exit: $0["exit"] as? String ?? "",
        on: $0["on"] as? String ?? "", closed: $0["closed"] as? Bool ?? false)
    }
  }

  /// Moves to another exit or node, or sets a lane to one, without a restart:
  /// the connections under way finish where they are.
  func move(to exit: String, lane: String? = nil) async {
    guard !busy else { return }
    busy = true
    defer { busy = false }
    var target = "/switch?exit=" + escaped(exit)
    if let lane { target += "&lane=" + escaped(lane) }
    guard let answer = await control("POST", target) else {
      problem = "the tunnel did not answer"
      return
    }
    if answer.status == 200 {
      take(status: answer.body)
    } else {
      problem = answer.body.trimmingCharacters(in: .whitespacesAndNewlines)
    }
  }

  private func escaped(_ text: String) -> String {
    var allowed = CharacterSet.urlQueryAllowed
    allowed.remove(charactersIn: "&=+#?")
    return text.addingPercentEncoding(withAllowedCharacters: allowed) ?? text
  }
}
