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
    private var reporter: Reporter?
    private var reporterKey = ""

    private func rep() -> Reporter {
        let key = controlURL + "|" + token
        if reporter == nil || reporterKey != key {
            reporter = Reporter(controlURL: controlURL, token: token)
            reporterKey = key
        }
        return reporter!
    }

    init() {
        manager.$status
            .receive(on: RunLoop.main)
            .sink { [weak self] s in
                guard let self else { return }
                self.status = s
                if s == .connected { self.measure() }
                if s == .disconnected { self.delayMs = nil; self.publicIP = nil }
                self.rep().log("vpn status -> \(s.rawValue)")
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
            let rep = self.rep()
            rep.start()
            rep.log("connect: profile=\(profileTitle) control=\(controlURL)")
            let cfg = try await fetchConfig()
            // Приоритет: наш быстрый транспорт hermes-tunnel (через вход RU-1 → выход NL),
            // OpenFlux — резерв (обход белых списков).
            if let hp = cfg.profiles.first(where: { $0.type == "hermes-tunnel" && ($0.enabled ?? true) && $0.address != nil && $0.port != nil }) {
                profileTitle = hp.title ?? hp.id
                let path = (hp.path?.isEmpty == false ? hp.path! : "/tunnel")
                let ws = "wss://\(hp.address!):\(hp.port!)\(path)"
                rep.event("ios_connect", ["profile": hp.id, "mode": "hermes", "ws_url": ws])
                try await manager.start(config: [
                    "mode": "hermes",
                    "ws_url": ws,
                    "sni": hp.sni ?? "",
                    "token": token.trimmingCharacters(in: .whitespaces),
                    "control": controlURL,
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
            rep.event("ios_connect", ["profile": p.id, "mode": "openflux", "transport": transport])
            try await manager.start(config: [
                "mode": "openflux",
                "specs": specs,
                "secret": oc.key,
                "cookies": cookies,
                "token": token.trimmingCharacters(in: .whitespaces),
                "control": controlURL,
            ])
        } catch {
            errorText = error.localizedDescription
            rep().log("connect error: \(error.localizedDescription)")
            rep().event("ios_error", ["error": error.localizedDescription])
            rep().flush()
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
                    self.rep().event("ios_measure", ["ip": ip, "ms": ms, "profile": self.profileTitle])
                    self.rep().log("measure: ip=\(ip) ms=\(ms)")
                }
            } catch {
                self.publicIP = nil
                self.delayMs = nil
                self.rep().log("measure failed: \(error.localizedDescription)")
            }
        }
    }
}
