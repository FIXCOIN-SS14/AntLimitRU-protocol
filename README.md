# AntiLimitRU Protocol (ALRU)

[Русский](#русский) · [English](#english)

## Русский
Открытый self-hosted VPN-протокол на Rust. **Ранняя разработка: VPN пока не работает и ничего не шифрует.** Сервер и клиент обмениваются данными по TCP + TLS 1.3 (сервер только возвращает их обратно).

Проект не делает зарубежный трафик «российским» и не гарантирует освобождение от тарификации провайдера.

Запуск тестов (Rust 1.85+): `cargo test --workspace`

Документация: [ALWP](docs/ru/ALWP.md), [архитектура](docs/ru/ARCHITECTURE.md), [план](ROADMAP.md).

## English
Open-source, self-hosted VPN protocol in Rust. **Early development: there is no working VPN and no encrypted tunnel yet.** A node and client talk over TCP + mutual TLS 1.3 (the node only echoes data).

The project does not make foreign traffic domestic and does not guarantee any exemption from ISP billing.

Run tests (Rust 1.85+): `cargo test --workspace`

Docs: [ALWP](docs/en/ALWP.md), [architecture](docs/en/ARCHITECTURE.md), [roadmap](ROADMAP.md).

## Quick start / Быстрый старт
```bash
cargo run -p alru-node -- keygen keys
cargo run -p alru-node -- serve 127.0.0.1:7443 keys
# second terminal / второй терминал
cargo run -p alru-node -- ping 127.0.0.1:7443 keys hello
```

License: Apache-2.0.
