// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import NetworkExtension
import SwiftUI

struct ContentView: View {
  @EnvironmentObject private var model: TunnelModel
  @State private var editing = false

  var body: some View {
    NavigationStack {
      Form {
        Section {
          Toggle(isOn: Binding(get: { on }, set: { turn($0) })) {
            VStack(alignment: .leading, spacing: 2) {
              Text("Tunnel")
              Text(statusText).font(.footnote).foregroundStyle(.secondary)
            }
          }
          .disabled(model.busy || model.config.isEmpty || changing)
          if let problem = model.problem {
            Text(problem).font(.footnote).foregroundStyle(.red)
          }
        }

        if model.connected {
          Section("Exit") {
            if model.exits.count > 1 {
              Picker("In use", selection: Binding(get: { model.active }, set: { move(to: $0) })) {
                ForEach(model.exits, id: \.self) { Text($0).tag($0) }
              }
              .disabled(model.busy)
            } else {
              LabeledContent("In use", value: model.active)
            }
            LabeledContent("Sent", value: bytes(model.bytesUp))
            LabeledContent("Received", value: bytes(model.bytesDown))
          }
          if !model.lanes.isEmpty {
            Section("Lanes") {
              ForEach(model.lanes) { lane in
                Picker(
                  selection: Binding(get: { lane.exit }, set: { move(to: $0, lane: lane.name) })
                ) {
                  ForEach(choices(for: lane), id: \.self) { Text($0).tag($0) }
                } label: {
                  VStack(alignment: .leading, spacing: 2) {
                    Text(lane.name)
                    if lane.closed {
                      Text("Closed: its node has not answered")
                        .font(.footnote).foregroundStyle(.red)
                    }
                  }
                }
                .disabled(model.busy)
              }
            }
          }
        }

        Section {
          Button("Edit the configuration") { editing = true }
          Button("Paste a configuration") {
            if let text = UIPasteboard.general.string, !text.isEmpty {
              model.config = text
              model.save()
            }
          }
        } header: {
          Text("Configuration")
        } footer: {
          Text(
            "yamabiko's own configuration, for the adapter mode: tun-addr and no socks-listen. A change takes effect the next time the tunnel is turned on."
          )
        }

        if !model.log.isEmpty {
          Section("Log") {
            Text(model.log.suffix(60).joined(separator: "\n"))
              .font(.system(.caption2, design: .monospaced))
              .textSelection(.enabled)
            Button("Copy the log") {
              UIPasteboard.general.string = model.log.joined(separator: "\n")
            }
          }
        }

        Section {
          Text(model.version).font(.footnote).foregroundStyle(.secondary)
        }
      }
      .navigationTitle("yamabiko")
      .sheet(isPresented: $editing) { editor }
    }
  }

  private var editor: some View {
    NavigationStack {
      TextEditor(text: $model.config)
        .font(.system(.footnote, design: .monospaced))
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
        .padding(.horizontal, 8)
        .navigationTitle("Configuration")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
          ToolbarItem(placement: .confirmationAction) {
            Button("Done") {
              model.save()
              editing = false
            }
          }
        }
    }
  }

  private var on: Bool {
    switch model.status {
    case .connected, .connecting, .reasserting: return true
    default: return false
    }
  }

  private var changing: Bool {
    model.status == .connecting || model.status == .disconnecting
  }

  private var statusText: LocalizedStringKey {
    switch model.status {
    case .connected: return "On"
    case .connecting: return "Reaching the exit …"
    case .reasserting: return "Coming back …"
    case .disconnecting: return "Stopping …"
    default: return "Off"
    }
  }

  private func turn(_ on: Bool) {
    if on {
      Task { await model.connect() }
    } else {
      model.disconnect()
    }
  }

  private func move(to exit: String, lane: String? = nil) {
    Task { await model.move(to: exit, lane: lane) }
  }

  /// The nodes a lane can be set to: the configuration's, and the one it is
  /// set to even when the configuration no longer has it.
  private func choices(for lane: Lane) -> [String] {
    model.exits.contains(lane.exit) ? model.exits : model.exits + [lane.exit]
  }

  private func bytes(_ n: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: n, countStyle: .binary)
  }
}
