import SwiftUI

extension Color {
    init(hex: UInt32) {
        self.init(.sRGB,
                  red: Double((hex >> 16) & 0xff) / 255.0,
                  green: Double((hex >> 8) & 0xff) / 255.0,
                  blue: Double(hex & 0xff) / 255.0,
                  opacity: 1.0)
    }
    static let mzBg = Color(hex: 0x0d0f15)
    static let mzCard = Color(hex: 0x161922)
    static let mzCardHi = Color(hex: 0x1f2431)
    static let mzText = Color(hex: 0xe8ecf4)
    static let mzMuted = Color(hex: 0x8a92a3)
    static let mzAccent = Color(hex: 0x5498ff)
    static let mzGreen = Color(hex: 0x46c382)
    static let mzRed = Color(hex: 0xe15050)
}
