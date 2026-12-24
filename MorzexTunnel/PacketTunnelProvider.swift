import NetworkExtension

/// Системный VPN (Network Extension). Мост между пакетами устройства и
/// ядром транспорта внутри этого процесса:
///  - mode=hermes   — наш hermes-tunnel (Rust, libhermes_ios.a) + netstack smoltcp
///  - mode=openflux — Go-ядро OpenFlux (liboflux.a), обход белых списков
class PacketTunnelProvider: NEPacketTunnelProvider {

    /// Сети, которые НЕ должны идти в туннель: бэкенд транспорта (Яндекс) и
    /// DoT-резолверы, иначе собственный трафик ядра зацикливается.
    static let bypassRoutes: [NEIPv4Route] = {
        let cidrs: [(String, String)] = [
            ("5.45.192.0", "255.255.192.0"),
            ("5.255.192.0", "255.255.192.0"),
            ("37.9.64.0", "255.255.192.0"),
            ("37.140.128.0", "255.255.192.0"),
            ("77.88.0.0", "255.255.192.0"),
            ("84.201.128.0", "255.255.192.0"),
            ("87.250.224.0", "255.255.224.0"),
            ("90.156.176.0", "255.255.252.0"),
            ("93.158.128.0", "255.255.192.0"),
            ("95.108.128.0", "255.255.128.0"),
            ("100.43.64.0", "255.255.224.0"),
            ("178.154.128.0", "255.255.128.0"),
            ("213.180.192.0", "255.255.224.0"),
            ("8.8.8.8", "255.255.255.255"),
            ("1.1.1.1", "255.255.255.255"),
        ]
        return cidrs.map { NEIPv4Route(destinationAddress: $0.0, subnetMask: $0.1) }
    }()

    private var mode: String = "openflux"
    private var stopped = false
    private var reporter: Reporter?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let conf = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        mode = (conf["mode"] as? String) ?? "openflux"
        let rep = Reporter(controlURL: (conf["control"] as? String) ?? "",
                           token: (conf["token"] as? String) ?? "")
        reporter = rep
        rep.start()
        rep.log("startTunnel mode=\(mode) ws=\((conf["ws_url"] as? String) ?? "-")")
        rep.event("tunnel_start", ["mode": mode, "platform": "ios"])

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.10.10.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        var excluded = Self.bypassRoutes
        if mode == "hermes" {
            // адрес входа RU-1 (наш websocket) не забираем в туннель
            if let ws = conf["ws_url"] as? String,
               let host = URL(string: ws)?.host, !host.isEmpty,
               host.rangeOfCharacter(from: CharacterSet(charactersIn: "0123456789.").inverted) == nil {
                excluded.append(NEIPv4Route(destinationAddress: host, subnetMask: "255.255.255.255"))
            }
        }
        ipv4.excludedRoutes = excluded
        settings.ipv4Settings = ipv4
        settings.mtu = 1500
        let dns = NEDNSSettings(servers: ["198.18.0.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                completionHandler(error)
                return
            }
            if self.mode == "hermes" {
                let ws = (conf["ws_url"] as? String) ?? ""
                let sni = (conf["sni"] as? String) ?? ""
                let token = (conf["token"] as? String) ?? ""
                let rc = hmt_start(ws, sni, token, 18080)
                if rc != 0 {
                    var buf = [CChar](repeating: 0, count: 320)
                    let n = hmt_last_error(&buf, Int32(buf.count))
                    let msg = n > 0 ? String(cString: buf) : "код \(rc)"
                    rep.log("hmt_start failed rc=\(rc) err=\(msg)")
                    rep.event("tunnel_error", ["mode": "hermes", "error": msg])
                    rep.flush()
                    completionHandler(NSError(domain: "MorzexVPN", code: Int(rc),
                        userInfo: [NSLocalizedDescriptionKey: "Не удалось запустить hermes-tunnel: \(msg)"]))
                    return
                }
                self.stopped = false
                self.startHermesReadLoop()
                self.startHermesWriteLoop()
                completionHandler(nil)
                return
            }
            let specs = (conf["specs"] as? String) ?? ""
            let secret = (conf["secret"] as? String) ?? ""
            let cookies = (conf["cookies"] as? String) ?? ""
            OpenFluxSetDebugLevel(2)
            if !cookies.isEmpty {
                cookies.withCString { c in
                    OpenFluxSetInitialCookies(UnsafeMutablePointer(mutating: c))
                }
            }
            let rc = specs.withCString { s in
                secret.withCString { k in
                    OpenFluxStartSessionPacketTunnel(
                        UnsafeMutablePointer(mutating: s),
                        UnsafeMutablePointer(mutating: k))
                }
            }
            if rc != 0 {
                rep.log("openflux start failed rc=\(rc)")
                rep.event("tunnel_error", ["mode": "openflux", "error": "rc=\(rc)"])
                rep.flush()
                completionHandler(NSError(domain: "MorzexVPN", code: Int(rc),
                    userInfo: [NSLocalizedDescriptionKey: "Не удалось запустить туннель (код \(rc))"]))
                return
            }
            self.startReadLoop()
            self.startWriteLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stopped = true
        hmt_stop()
        OpenFluxStopPacketTunnel()
        reporter?.log("stopTunnel reason=\(reason.rawValue)")
        reporter?.event("tunnel_stop", ["mode": mode, "reason": reason.rawValue])
        reporter?.flush()
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.4) {
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        if let s = String(data: messageData, encoding: .utf8), s == "status" {
            let v = (mode == "hermes") ? hmt_connected() : OpenFluxPacketTunnelConnected()
            completionHandler?(Data("\(v)".utf8))
            return
        }
        completionHandler?(nil)
    }

    // ── hermes-tunnel ──────────────────────────────────────────────

    /// Устройство -> netstack (hermes-tunnel).
    private func startHermesReadLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self, !self.stopped else { return }
            for p in packets {
                p.withUnsafeBytes { raw in
                    if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                        hmt_write_packet(base, Int32(p.count))
                    }
                }
            }
            self.startHermesReadLoop()
        }
    }

    /// netstack -> устройство (hermes-tunnel).
    private func startHermesWriteLoop() {
        DispatchQueue.global(qos: .userInitiated).async {
            let maxLen: Int32 = 4096
            let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: Int(maxLen))
            defer { buf.deallocate() }
            while !self.stopped {
                let n = hmt_read_packet(buf, maxLen)
                if n <= 0 { continue }
                let data = Data(bytes: buf, count: Int(n))
                self.packetFlow.writePackets([data], withProtocols: [NSNumber(value: AF_INET)])
            }
        }
    }

    // ── OpenFlux ───────────────────────────────────────────────────

    /// Устройство -> Go-стек.
    private func startReadLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self else { return }
            for p in packets {
                p.withUnsafeBytes { raw in
                    if let base = raw.bindMemory(to: CChar.self).baseAddress {
                        OpenFluxTunWritePacket(UnsafeMutablePointer(mutating: base), Int32(p.count))
                    }
                }
            }
            self.startReadLoop()
        }
    }

    /// Go-стек -> устройство.
    private func startWriteLoop() {
        DispatchQueue.global(qos: .userInitiated).async {
            let maxLen: Int32 = 4096
            let buf = UnsafeMutablePointer<CChar>.allocate(capacity: Int(maxLen))
            defer { buf.deallocate() }
            while true {
                let n = OpenFluxTunReadPacket(buf, maxLen)
                if n <= 0 { break }
                let data = Data(bytes: buf, count: Int(n))
                self.packetFlow.writePackets([data], withProtocols: [NSNumber(value: AF_INET)])
            }
        }
    }
}
