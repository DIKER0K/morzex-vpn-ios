import Foundation

/// Логи и события с iPhone на контрол: POST /client/log и /client/telemetry.
final class Reporter {
    private let controlURL: String
    private let token: String
    private let queue = DispatchQueue(label: "online.morzex.reporter")
    private var buffer: [String] = []
    private var timer: DispatchSourceTimer?

    init(controlURL: String, token: String) {
        self.controlURL = controlURL.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        self.token = token.trimmingCharacters(in: .whitespaces)
    }

    var enabled: Bool { !token.isEmpty && !controlURL.isEmpty }

    func log(_ line: String) {
        let ts = ISO8601DateFormatter().string(from: Date())
        queue.async { self.buffer.append("[\(ts)] \(line)") }
    }

    func start() {
        guard enabled, timer == nil else { return }
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 3, repeating: 5)
        t.setEventHandler { [weak self] in self?.flushLocked() }
        t.resume()
        timer = t
    }

    func flush() { queue.async { self.flushLocked() } }

    private func flushLocked() {
        guard !buffer.isEmpty else { return }
        let lines = Array(buffer.prefix(200))
        buffer.removeFirst(lines.count)
        post(path: "/client/log", body: ["lines": lines])
    }

    func event(_ name: String, _ extra: [String: Any] = [:]) {
        var b: [String: Any] = ["event": name]
        for (k, v) in extra { b[k] = v }
        post(path: "/client/telemetry", body: b)
    }

    private func post(path: String, body: [String: Any]) {
        guard enabled, let url = URL(string: controlURL + path) else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.timeoutInterval = 10
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        URLSession.shared.dataTask(with: req).resume()
    }
}
