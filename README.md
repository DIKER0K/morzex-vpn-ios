# Morzex VPN для iOS

Свой клиент Morzex VPN: SwiftUI-интерфейс + `PacketTunnelProvider` (Network Extension) + Go-ядро OpenFlux (`liboflux.a`) внутри расширения.

- Профиль берётся с контрол-плоскости: `GET /client/config` (Bearer-токен подписки) → профиль `type: "openflux"` (`transport`, `url`, `key`, `cookies`).
- Транспорт — `vyandex` (Яндекс Волга), выход — exit-нода OpenFlux.
- Сборка — GitHub Actions (macOS): Go-ядро собирается из `p1neappleXpress/OpenFlux` (`build_ios.sh`), затем `xcodebuild` без подписи, ad-hoc подпись с entitlements и упаковка `morzex-vpn-ios.ipa`.

## Установка (джейлбрейк / TrollStore Lite)

1. Скачать артефакт `morzex-vpn-ios` из Actions.
2. Открыть `.ipa` в TrollStore Lite (или установить через AppSync Unified / Filza).
3. В приложении: «Настройки» → вставить токен подписки (`sub_id`) → «Сохранить».
4. Нажать кнопку питания → разрешить VPN → подключено.

## Локальная сборка (macOS)

```bash
git clone https://github.com/p1neappleXpress/OpenFlux.git ../OpenFlux
(cd ../OpenFlux && ./build_ios.sh && cp output/ios/liboflux.* ../../morzex-vpn-ios/Lib/)
brew install xcodegen && xcodegen generate
xcodebuild -project MorzexVPN.xcodeproj -scheme MorzexVPN -configuration Release -sdk iphoneos CODE_SIGNING_ALLOWED=NO build
```
