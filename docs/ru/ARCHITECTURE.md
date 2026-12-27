# Архитектура
`core`: protocol (формат пакетов), security, transport, routing, monitor, core (сессии). `server`: node, control. `clients`: desktop (Tauri), android (VpnService), ios (Network Extension).
`alru-protocol` не выполняет ввод-вывод. Управляющий сервер не участвует в передаче данных; клиенты сохраняют последнюю рабочую конфигурацию.
