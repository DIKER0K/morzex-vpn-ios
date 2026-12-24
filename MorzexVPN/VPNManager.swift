import Foundation
import NetworkExtension
import Combine

/// Управление системным VPN-профилем (NETunnelProviderManager) с нашим расширением.
@MainActor
final class VPNManager: NSObject, ObservableObject {
    static let extensionBundleId = "online.morzex.vpn.tunnel"

    @Published var status: NEVPNStatus = .disconnected
    @Published var lastError: String?

    private var manager: NETunnelProviderManager?

    override init() {
        super.init()
        NotificationCenter.default.addObserver(
            self, selector: #selector(statusChanged),
            name: .NEVPNStatusDidChange, object: nil)
    }

    @objc private func statusChanged() {
        DispatchQueue.main.async { [weak self] in
            self?.status = self?.manager?.connection.status ?? .disconnected
        }
    }

    func load() async {
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = all.first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.extensionBundleId
            } ?? all.first
            status = manager?.connection.status ?? .disconnected
        } catch {
            lastError = error.localizedDescription
        }
    }

    func start(specs: String, secret: String, cookies: String) async throws {
        try await start(config: [
            "mode": "openflux",
            "specs": specs,
            "secret": secret,
            "cookies": cookies,
        ])
    }

    func start(config: [String: String]) async throws {
        if manager == nil { await load() }
        let m = manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.extensionBundleId
        proto.serverAddress = "Morzex VPN"
        proto.providerConfiguration = config
        m.protocolConfiguration = proto
        m.localizedDescription = "Morzex VPN"
        m.isEnabled = true
        try await m.saveToPreferences()
        try await m.loadFromPreferences()
        manager = m
        try m.connection.startVPNTunnel()
    }

    func stop() {
        manager?.connection.stopVPNTunnel()
    }
}
