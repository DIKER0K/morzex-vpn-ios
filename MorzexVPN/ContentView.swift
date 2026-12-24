import SwiftUI

struct ContentView: View {
    @StateObject private var model = AppModel()

    var body: some View {
        ZStack {
            Color.mzBg.ignoresSafeArea()
            VStack(spacing: 14) {
                // ── главная карточка
                VStack(spacing: 10) {
                    Button(action: { model.toggle() }) {
                        ZStack {
                            Circle()
                                .fill((model.connected ? Color.mzRed : Color.mzGreen).opacity(0.13))
                                .frame(width: 150, height: 150)
                            Circle()
                                .stroke((model.connected ? Color.mzRed : Color.mzGreen).opacity(0.45), lineWidth: 1.5)
                                .frame(width: 150, height: 150)
                            Circle()
                                .fill(model.connected ? Color.mzRed : Color.mzGreen)
                                .frame(width: 118, height: 118)
                            Image(systemName: "power")
                                .font(.system(size: 46, weight: .medium))
                                .foregroundColor(.white)
                        }
                    }
                    .buttonStyle(.plain)
                    .disabled(model.busy)

                    Text(model.statusText)
                        .font(.system(size: 20, weight: .semibold))
                        .foregroundColor(model.connected ? .mzGreen : .mzMuted)

                    Text(model.profileTitle)
                        .font(.system(size: 12))
                        .foregroundColor(.mzMuted)

                    if let err = model.errorText {
                        Text(err)
                            .font(.system(size: 12))
                            .foregroundColor(.mzRed)
                            .multilineTextAlignment(.center)
                    }

                    HStack(spacing: 10) {
                        chip("ЗАДЕРЖКА", model.delayText)
                        chip("ВНЕШНИЙ IP", model.ipText)
                    }
                    .padding(.top, 6)
                }
                .padding(18)
                .frame(maxWidth: .infinity)
                .background(Color.mzCard)
                .cornerRadius(18)

                Spacer()

                // ── нижняя панель
                HStack {
                    Button("Настройки") { model.showSettings = true }
                        .font(.system(size: 14))
                        .foregroundColor(.mzMuted)
                    Spacer()
                    Text("v1.0.0")
                        .font(.system(size: 11))
                        .foregroundColor(.mzMuted)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 14)
                .background(Color.mzCard)
                .cornerRadius(18)
            }
            .padding(18)
        }
        .sheet(isPresented: $model.showSettings) {
            SettingsView(model: model)
        }
    }

    private func chip(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.system(size: 10, weight: .semibold))
                .foregroundColor(.mzMuted)
            Text(value)
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(.mzText)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.mzCardHi)
        .cornerRadius(10)
    }
}

struct SettingsView: View {
    @ObservedObject var model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        ZStack {
            Color.mzBg.ignoresSafeArea()
            VStack(alignment: .leading, spacing: 14) {
                Text("Настройки")
                    .font(.system(size: 22, weight: .semibold))
                    .foregroundColor(.mzText)

                VStack(alignment: .leading, spacing: 6) {
                    Text("ТОКЕН ПОДПИСКИ")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(.mzMuted)
                    TextField("sub_id", text: $model.token)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(size: 14))
                        .foregroundColor(.mzText)
                        .padding(12)
                        .background(Color.mzCardHi)
                        .cornerRadius(10)
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("АДРЕС КОНТРОЛ-ПЛОСКОСТИ")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(.mzMuted)
                    TextField("https://vpn.morzex.online/ctl", text: $model.controlURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .font(.system(size: 14))
                        .foregroundColor(.mzText)
                        .padding(12)
                        .background(Color.mzCardHi)
                        .cornerRadius(10)
                }

                Spacer()

                Button {
                    dismiss()
                } label: {
                    Text("Сохранить")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(Color.mzAccent)
                        .cornerRadius(12)
                }
            }
            .padding(20)
        }
        .preferredColorScheme(.dark)
    }
}
