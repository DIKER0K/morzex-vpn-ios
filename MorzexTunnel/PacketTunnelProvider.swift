import NetworkExtension

/// Системный VPN (Network Extension). Мост между пакетами устройства и
/// Go-ядром OpenFlux (liboflux.a) внутри этого процесса.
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

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let conf = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        let specs = (conf["specs"] as? String) ?? ""
        let secret = (conf["secret"] as? String) ?? ""
        let cookies = (conf["cookies"] as? String) ?? ""

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.10.10.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        ipv4.excludedRoutes = Self.bypassRoutes
        settings.ipv4Settings = ipv4
        settings.mtu = 1500
        let dns = NEDNSSettings(servers: ["198.18.0.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { error in
            if let error = error {
                completionHandler(error)
                return
            }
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
        OpenFluxStopPacketTunnel()
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        if let s = String(data: messageData, encoding: .utf8), s == "status" {
            completionHandler?(Data("\(OpenFluxPacketTunnelConnected())".utf8))
            return
        }
        completionHandler?(nil)
    }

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
