# AntiLimitRU Protocol (ALRU)

[Русский](#русский) · [English](#english)

## Русский
Открытый self-hosted VPN-протокол на Rust. **Ранняя разработка: VPN пока не работает и ничего не шифрует.** Сервер и клиент обмениваются данными по TCP + TLS 1.3 (сервер только возвращает их обратно).

Проект не делает зарубежный трафик «российским» и не гарантирует освобождение от тарификации провайдера.

Запуск тестов (Rust 1.88+): `cargo test --workspace`

Документация: [ALWP](docs/ru/ALWP.md), [архитектура](docs/ru/ARCHITECTURE.md), [план](ROADMAP.md).

## English
Open-source, self-hosted VPN protocol in Rust. **Early development: there is no working VPN and no encrypted tunnel yet.** A node and client talk over TCP + mutual TLS 1.3 (the node only echoes data).

The project does not make foreign traffic domestic and does not guarantee any exemption from ISP billing.

Run tests (Rust 1.88+): `cargo test --workspace`

Docs: [ALWP](docs/en/ALWP.md), [architecture](docs/en/ARCHITECTURE.md), [roadmap](ROADMAP.md).

## Tunnel / Туннель (experimental / экспериментально)
Needs administrator rights. On Windows put `wintun.dll` (from https://www.wintun.net) next to `alru-node.exe`. Without `--all` only `10.77.0.1` and `10.77.0.2` are reachable. With `--all` all IPv4 traffic goes through the node (run `sudo sh scripts/server-nat.sh on eth0` on the server). **IPv6 and DNS to your local router still bypass the tunnel.** Tested on Linux only (`scripts/tun-test.sh`).

Нужны права администратора. На Windows положите `wintun.dll` (с https://www.wintun.net) рядом с `alru-node.exe`. Без `--all` доступны только `10.77.0.1` и `10.77.0.2`. С `--all` весь IPv4-трафик идёт через сервер (на сервере выполните `sudo sh scripts/server-nat.sh on eth0`). **IPv6 и DNS-запросы к домашнему роутеру идут мимо туннеля.** Проверено только на Linux.

```bash
alru-node tunnel-serve 0.0.0.0:7443 keys          # server / сервер
alru-node tunnel-connect SERVER_IP:7443 keys --all   # client / клиент
```

## Quick start / Быстрый старт
```bash
cargo run -p alru-node -- keygen keys
cargo run -p alru-node -- serve 127.0.0.1:7443 keys
# second terminal / второй терминал
cargo run -p alru-node -- ping 127.0.0.1:7443 keys hello
```

License: Apache-2.0.
