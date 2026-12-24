import Foundation

struct RemoteConfig: Decodable {
    let profiles: [Profile]
}

struct Profile: Decodable {
    let id: String
    let title: String?
    let priority: Int?
    let type: String
    let enabled: Bool?
    let address: String?
    let port: Int?
    let sni: String?
    let path: String?
    let openflux: OpenfluxCfg?
}

struct OpenfluxCfg: Decodable {
    let transport: String?
    let url: String
    let key: String
    let cookies: String?
}

enum CookieUtil {
    /// Netscape cookies.txt -> заголовок "a=1; b=2" для ядра OpenFlux.
    static func header(fromNetscape text: String) -> String {
        var parts: [String] = []
        for line in text.split(whereSeparator: \.isNewline) {
            let l = String(line).trimmingCharacters(in: .whitespaces)
            if l.isEmpty || l.hasPrefix("#") { continue }
            let f = l.split(separator: "\t", omittingEmptySubsequences: false)
            if f.count >= 7 {
                let name = String(f[5])
                let value = String(f[6])
                if !name.isEmpty { parts.append("\(name)=\(value)") }
            }
        }
        return parts.joined(separator: "; ")
    }
}
