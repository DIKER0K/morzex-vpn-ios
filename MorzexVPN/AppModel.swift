import Foundation
import SwiftUI
import NetworkExtension
import Combine

@MainActor
final class AppModel: ObservableObject {
    @AppStorage("control_url") var controlURL: String = "https://vpn.morzex.online/ctl"
    @AppStorage("sub_token") var token: String = ""

    @Published var status: NEVPNStatus = .disconnected
    @Published var profileTitle: String = "—"
    @Published var delayMs: Int? = nil
    @Published var publicIP: String? = nil
    @Published var errorText: String? = nil
    @Published var busy = false
    @Published var showSettings = false

    private let manager = VPNManager()
    private var cancellables = Set<AnyCancellable>()

    init() {
        manager.$status
            .receive(on: RunLoop.main)
            .sink { [weak self] s in
                guard let self else { return }
                self.status = s
                if s == .connected { self.measure() }
                if s == .disconnected { self.delayMs = nil; self.publicIP = nil }
            }
            .store(in: &cancellables)
        Task {
            await manager.load()
            self.status = manager.status
        }
    }

    var connected: Bool { status == .connected }

    var statusText: String {
        switch status {
        case .connected: return "Подключено"
        case .connecting: return "Подключение…"
        case .disconnecting: return "Отключение…"
        case .reasserting: return "Переподключение…"
        default: return "Отключено"
        }
    }

    var delayText: String { delayMs.map { "\($0) ms" } ?? "—" }
    var ipText: String { publicIP ?? "—" }

    func toggle() {
        if connected || status == .connecting {
            manager.stop()
        } else {
            Task { await connect() }
        }
    }

    func connect() async {
        errorText = nil
        busy = true
        defer { busy = false }
        do {
            let cfg = try await fetchConfig()
            // Приоритет: наш быстрый транспорт hermes-tunnel (через вход RU-1 → выход NL),
            // OpenFlux — резерв (обход белых списков).
            if let hp = cfg.profiles.first(where: { $0.type == "hermes-tunnel" && ($0.enabled ?? true) && $0.address != nil && $0.port != nil }) {
                profileTitle = hp.title ?? hp.id
                let path = (hp.path?.isEmpty == false ? hp.path! : "/tunnel")
                let ws = "wss://\(hp.address!):\(hp.port!)\(path)"
                try await manager.start(config: [
                    "mode": "hermes",
                    "ws_url": ws,
                    "sni": hp.sni ?? "",
                    "token": token.trimmingCharacters(in: .whitespaces),
                ])
                return
            }
            guard let p = cfg.profiles.first(where: { $0.type == "openflux" && ($0.enabled ?? true) && $0.openflux != nil }) else {
                errorText = "В конфиге нет профиля hermes-tunnel или openflux"
                return
            }
            let oc = p.openflux!
            profileTitle = p.title ?? p.id
            let transport = (oc.transport?.isEmpty == false ? oc.transport! : "vyandex")
            let specs = "[{\"name\":\"\(transport)\",\"type\":\"\(transport)\",\"url\":\"\(oc.url)\",\"priority\":100}]"
            let cookies = CookieUtil.header(fromNetscape: oc.cookies ?? "")
            try await manager.start(specs: specs, secret: oc.key, cookies: cookies)
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func fetchConfig() async throws -> RemoteConfig {
        guard !token.trimmingCharacters(in: .whitespaces).isEmpty else {
            throw NSError(domain: "MorzexVPN", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "Укажите токен в настройках"])
        }
        let base = controlURL.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        guard let url = URL(string: base + "/client/config") else { throw URLError(.badURL) }
        var req = URLRequest(url: url)
        req.setValue("Bearer \(token.trimmingCharacters(in: .whitespaces))", forHTTPHeaderField: "Authorization")
        req.timeoutInterval = 15
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
            throw NSError(domain: "MorzexVPN", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "Контрол вернул ошибку"])
        }
        return try JSONDecoder().decode(RemoteConfig.self, from: data)
    }

    /// Задержка и внешний IP — запрос через поднятый туннель.
    private func measure() {
        Task {
            let t0 = Date()
            do {
                var req = URLRequest(url: URL(string: "https://api.ipify.org?format=json")!)
                req.timeoutInterval = 20
                let (data, _) = try await URLSession.shared.data(for: req)
                let ms = Int(Date().timeIntervalSince(t0) * 1000)
                if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   let ip = obj["ip"] as? String {
                    self.publicIP = ip
                    self.delayMs = ms
                }
            } catch {
                self.publicIP = nil
                self.delayMs = nil
            }
        }
    }
}
