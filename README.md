# AntiLimitRU Protocol (ALRU)

[Русский](#русский) · [English](#english)

## Русский
Открытый self-hosted VPN-протокол на Rust. **Ранняя разработка: VPN пока не работает и ничего не шифрует.** Есть формат пакетов ALWP, настройка TLS 1.3 с взаимной аутентификацией и тесты.

Проект не делает зарубежный трафик «российским» и не гарантирует освобождение от тарификации провайдера.

Запуск тестов (Rust 1.85+): `cargo test --workspace`

Документация: [ALWP](docs/ru/ALWP.md), [архитектура](docs/ru/ARCHITECTURE.md), [план](ROADMAP.md).

## English
Open-source, self-hosted VPN protocol in Rust. **Early development: there is no working VPN and no encrypted tunnel yet.** ALWP framing, a mutual TLS 1.3 setup and tests exist.

The project does not make foreign traffic domestic and does not guarantee any exemption from ISP billing.

Run tests (Rust 1.85+): `cargo test --workspace`

Docs: [ALWP](docs/en/ALWP.md), [architecture](docs/en/ARCHITECTURE.md), [roadmap](ROADMAP.md).

License: Apache-2.0.
