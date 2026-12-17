// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import Foundation
import NetworkExtension
import Yamabiko
import os

/// The system's VPN service for yamabiko. The system owns the adapter: this
/// class tells it what the adapter is to have, hands the Go core (package
/// mobile, bound by gomobile as Yamabiko) every packet the system reads from
/// the adapter, and writes to the adapter every packet the core gives it. The
/// tunnel, the names, the streams and the lanes are the core's, the same code
/// the yamabiko command runs with an adapter of its own.
final class PacketTunnelProvider: NEPacketTunnelProvider {
  private let log = Logger(subsystem: "yamabiko", category: "tunnel")
  private let adapter = Adapter()
  private var watch: DispatchSourceTimer?
  private var reading = false

  override func startTunnel(
    options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void
  ) {
    guard
      let proto = protocolConfiguration as? NETunnelProviderProtocol,
      let conf = proto.providerConfiguration,
      let config = conf[Shared.configKey] as? String
    else {
      completionHandler(problem("the VPN configuration carries no yamabiko configuration"))
      return
    }
    MobileSetMemoryLimit(Shared.memoryLimitMB)
    // The keys the application derived: deriving one here would take 64 MiB,
    // more than this process is allowed.
    if let keys = conf[Shared.keysKey] as? String, !keys.isEmpty {
      var error: NSError?
      if !MobilePrimeKeys(keys, &error) {
        log.error("the keys from the application were not taken: \(error?.localizedDescription ?? "?", privacy: .public)")
      }
    }
    adapter.flow = packetFlow
    let state = stateDirectory()

    // StartTunnel waits for the tunnel to come up, twenty seconds at most.
    DispatchQueue.global(qos: .userInitiated).async {
      var error: NSError?
      let settings = MobileStartTunnel(config, state, self.adapter, &error)
      if let error {
        completionHandler(self.problem(error.localizedDescription))
        return
      }
      guard let wanted = Wanted(json: settings) else {
        MobileStopTunnel()
        completionHandler(self.problem("the core said nothing of what the adapter is to have"))
        return
      }
      self.apply(wanted, outside: wanted.outside) { error in
        if let error {
          MobileStopTunnel()
          completionHandler(error)
          return
        }
        self.reading = true
        self.read()
        self.watchCore()
        completionHandler(nil)
      }
    }
  }

  override func stopTunnel(
    with reason: NEProviderStopReason, completionHandler: @escaping () -> Void
  ) {
    reading = false
    watch?.cancel()
    watch = nil
    DispatchQueue.global(qos: .userInitiated).async {
      MobileStopTunnel()
      completionHandler()
    }
  }

  /// The application's questions: about the tunnel, through the core's
  /// control plane in this process (no port is opened), and for the log.
  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    guard let request = try? JSONDecoder().decode(TunnelRequest.self, from: messageData) else {
      completionHandler?(nil)
      return
    }
    DispatchQueue.global(qos: .userInitiated).async {
      switch request.op {
      case "control":
        completionHandler?(
          MobileTunnelControl(request.method, request.target, request.body).data(using: .utf8))
      case "logs":
        completionHandler?(MobileLogs().data(using: .utf8))
      default:
        completionHandler?(nil)
      }
    }
  }

  // MARK: the adapter's settings

  /// Gives the adapter its address, routes and resolvers. The networks to
  /// keep outside are the servers and, unless the configuration sends
  /// everything in, the direct networks -- some thousands. Should the system
  /// refuse a list that long, it is tried again with the servers alone: the
  /// core sends out by itself what arrives for a direct network.
  private func apply(_ wanted: Wanted, outside: [String], done: @escaping (Error?) -> Void) {
    let servers = wanted.outside.filter { $0.hasSuffix("/32") }
    let remote = servers.first.map { String($0.dropLast(3)) } ?? "127.0.0.1"
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remote)

    let v4 = NEIPv4Settings(addresses: [wanted.address], subnetMasks: [mask(wanted.prefix)])
    v4.includedRoutes = [NEIPv4Route.default()]
    v4.excludedRoutes = outside.compactMap(route)
    settings.ipv4Settings = v4

    if wanted.ipv6 {
      // IPv6 comes into the adapter too, where the core refuses it, so that
      // nothing goes beside the tunnel and applications fall back to IPv4.
      let v6 = NEIPv6Settings(addresses: ["fd79:616d:6162::2"], networkPrefixLengths: [64])
      v6.includedRoutes = [NEIPv6Route.default()]
      settings.ipv6Settings = v6
    }
    if !wanted.dns.isEmpty {
      let dns = NEDNSSettings(servers: wanted.dns)
      dns.matchDomains = [""]  // every name is asked of these, by way of the adapter
      settings.dnsSettings = dns
    }
    settings.mtu = NSNumber(value: wanted.mtu)

    setTunnelNetworkSettings(settings) { error in
      if let error, outside.count > servers.count {
        self.log.error(
          "the system did not take \(outside.count, privacy: .public) networks to keep outside (\(error.localizedDescription, privacy: .public)): trying with the servers alone")
        self.apply(wanted, outside: servers, done: done)
        return
      }
      done(error)
    }
  }

  private func mask(_ prefix: Int) -> String {
    let bits: UInt32 = prefix <= 0 ? 0 : (prefix >= 32 ? ~0 : ~UInt32(0) << UInt32(32 - prefix))
    return "\(bits >> 24).\((bits >> 16) & 0xff).\((bits >> 8) & 0xff).\(bits & 0xff)"
  }

  /// "198.51.100.0/24" as a route.
  private func route(_ network: String) -> NEIPv4Route? {
    let parts = network.split(separator: "/")
    guard parts.count == 2, let prefix = Int(parts[1]), (0...32).contains(prefix) else {
      return nil
    }
    return NEIPv4Route(destinationAddress: String(parts[0]), subnetMask: mask(prefix))
  }

  // MARK: packets

  /// Reads the adapter for as long as the tunnel runs: each packet goes to
  /// the core.
  private func read() {
    packetFlow.readPackets { [weak self] packets, _ in
      guard let self, self.reading else { return }
      for packet in packets {
        MobileInputPacket(packet)
      }
      self.read()
    }
  }

  /// A core that has ended by itself takes the VPN down with it, with the
  /// reason it gave.
  private func watchCore() {
    let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    timer.schedule(deadline: .now() + 2, repeating: 2)
    timer.setEventHandler { [weak self] in
      guard let self, self.reading, !MobileTunnelRunning() else { return }
      self.reading = false
      let why = MobileTunnelLastError()
      self.cancelTunnelWithError(self.problem(why.isEmpty ? "the tunnel ended" : why))
    }
    timer.resume()
    watch = timer
  }

  // MARK: small things

  /// Where the core keeps what its probes found, between runs.
  private func stateDirectory() -> String {
    guard
      let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
        .first
    else { return "" }
    let dir = base.appendingPathComponent("yamabiko", isDirectory: true)
    do {
      try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    } catch {
      return ""
    }
    return dir.path
  }

  private func problem(_ text: String) -> NSError {
    log.error("\(text, privacy: .public)")
    return NSError(domain: "yamabiko", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
  }
}

/// What the core says the adapter is to be given (yamabiko.TunnelSettings).
private struct Wanted: Decodable {
  let address: String
  let prefix: Int
  let mtu: Int
  let dns: [String]
  let outside: [String]
  let ipv6: Bool

  init?(json: String) {
    guard let data = json.data(using: .utf8),
      let wanted = try? JSONDecoder().decode(Wanted.self, from: data)
    else { return nil }
    self = wanted
  }
}

/// The adapter, as the core writes to it.
private final class Adapter: NSObject, MobilePacketFlowProtocol {
  weak var flow: NEPacketTunnelFlow?

  func writePacket(_ packet: Data?) {
    guard let packet, !packet.isEmpty, let flow else { return }
    // The bytes are the core's and valid during this call alone: copied.
    let copy = packet.withUnsafeBytes { Data(bytes: $0.baseAddress!, count: $0.count) }
    let family = (copy[copy.startIndex] >> 4) == 6 ? AF_INET6 : AF_INET
    flow.writePackets([copy], withProtocols: [NSNumber(value: family)])
  }
}
