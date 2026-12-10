# tgproxy — архитектура

Статус: черновик v1 (2026-10-26), итог консилиума architect / security / devops / api.

## 1. Назначение и контекст

Один Go-бинарник `tgproxy` с режимами `server` и `agent`.

- **server** — стоит в контуре, где `api.telegram.org` недоступен/нестабилен. Drop-in замена base URL для ботов. Балансирует запросы по агентам, ставит/обновляет агентов по SSH, веб-UI для 2–3 админов, Prometheus, алерты в Telegram.
- **agent** — стоит там, где Telegram доступен. Получает запросы сервера по mTLS (входящее соединение от сервера или собственное исходящее, если агент за NAT) и проксирует в `api.telegram.org`. Свои Prometheus-метрики, статус для сервера. UI нет.

Принятые решения (пользователь):
| Вопрос | Решение |
|---|---|
| Канал server↔agent | **оба режима**, задаётся на агента: `dial` — сервер ходит к агенту (агент слушает `:8443`); `reverse` — агент сам дозванивается до сервера (агент за NAT / без входящих портов) |
| Хранилище | встроенное (SQLite pure-Go) по умолчанию + опциональный Redis |
| Дистрибуция | GitHub Releases (deb); агенты обновляются по команде сервера, пакет проверяется подписью на самом агенте |

## 2. Компоненты

```
cmd/tgproxy                     cobra: server | agent (csr, enroll) | hashpw | pki | totp | access | ban | agents | hostkeys | update apply | deploy-helper | version | config validate
internal/config                 YAML + env (TGPROXY_*) + *_file секреты; users_database.yml (формат Authelia)
internal/server/proxy           вход /bot<token>/<method>, /file/bot<token>/<path>, те же пути с префиксом /k/<key>
internal/server/access          правила доступа: сети (CIDR) и/или скрытый ключ, rate-limit; причина каждого отказа (Reason)
internal/server/ban             встроенный fail2ban: бан-лист (кэш), автобан скользящим окном, защита от самоблокировки, пачки алертов
internal/geoip                  страна по IP из локальной mmdb (DB-IP Lite), emoji-флаг
internal/server/router          классификация методов, синхронные ретраи, бюджет, 429-окна
internal/server/balancer        P2C по (inflight+1)×EWMA(latency), circuit breaker
internal/server/agents          реестр, poller /_agent/status (5s), drain
internal/server/installer       SSH/SFTP: install / upgrade / rollback / uninstall, TOFU host keys
internal/server/updater         загрузка релизов (GitHub | proxy | через агента | ручной upload), minisign
internal/server/notify          outbox алертов, дедуп, лимиты, доставка через собственный пул агентов
internal/server/history         samples_10s (24h) + samples_5m (30d)
internal/server/web             templ + htmx + uPlot (embed), сессии, TOTP, CSRF, JSON API /api/v1
internal/agent                  ReverseProxy → api.telegram.org, /_agent/*, upstream TLS-проба; listener (dial) или connector (reverse), enroll, self-update
internal/transport              AgentTransport: dial (h2-клиент → agent:8443) | reverse (h2 поверх входящего от агента соединения), разметка фаз ошибок
internal/server/gateway         agent_gateway :8444 — приём reverse-соединений агентов, /enroll, раздача пакетов агентам
internal/pki                    встроенный CA (ECDSA P-256), CSR-флоу, denylist серийников
internal/store                  Store: sqlite | redis (только эфемерное)
internal/tgapi                  таблица методов safe/semi/unsafe, парсинг {ok,error_code,parameters}
internal/metrics                раздельные реестры server/agent
internal/redact                 маскирование токенов везде
```

Ключевые интерфейсы: `Balancer.Pick(ctx, key, exclude) (Agent, release, error)`, `AgentTransport.RoundTrip/Status`, `Store{Agents,Sessions,Outbox,RateState,History}`, `RetryBuffer.Wrap(req) Replayable`, `Notifier.Fire/Resolve`, `Installer.Install/Upgrade/Rollback`.

## 3. Публичный прокси-контракт

| Путь | Поведение |
|---|---|
| `/bot<token>/<method>` (GET/POST) | сквозная передача, клиент меняет только base URL; json / urlencoded / multipart как есть; лимит 51 МБ → 413 в формате Telegram |
| `/file/bot<token>/<path>` (GET/HEAD) | стримом, ретрай только до первого отданного байта |
| `/k/<key>/bot<token>/...`, `/k/<key>/file/bot<token>/...` | то же, со скрытым ключом в base URL — для клиентов вне доверенных сетей |
| заголовок `X-Proxy-Key` | необязательная альтернатива ключу в пути |
| `setWebhook` | по умолчанию 403 `tgproxy: webhooks unsupported, use getUpdates` (`webhook_policy: deny|passthrough`) |
| нет здоровых агентов | ждём до дедлайна (30s) → 502 `{"ok":false,"error_code":502,"description":"tgproxy: no healthy agents"}` |

**Доступ — правила, а не учёт ботов.** Токены и `bot_id` клиентов сервер не хранит и не проверяет: запрос уходит в `api.telegram.org` как есть. Правило доступа = имя + сети (CIDR, опц.) + скрытый ключ (опц., в БД — SHA-256) + лимит rps. Запрос пропускается, если подходит хотя бы одно правило:

| Правило | Как клиент обращается | Условие |
|---|---|---|
| только сеть | `{base}/bot<token>/sendMessage` | `RemoteAddr` ∈ CIDR |
| только ключ | `{base}/k/<key>/bot<token>/sendMessage` | ключ совпал |
| сеть + ключ | `{base}/k/<key>/bot<token>/sendMessage` | оба условия |

Правило без сети и без ключа запрещено валидацией: это открытый relay к Bot API → бан IP агентов. `X-Forwarded-For` учитывается только от `trusted_proxies`. Нет подходящего правила → 403 в формате Telegram (тело одинаково для всех причин, наружу причина не раскрывается). Upstream жёстко `api.telegram.org`.

**Причины отказа** (`access.Reason`, `Check` возвращает `*DeniedError`; в значении нет ключей и хешей): `no_rule` — ни одно правило не подошло по сети; `key_required` — сеть подошла, но правило требует ключ, а его нет (правило «сеть + ключ» — это **И**: клиент из своей сети без ключа получает 403); `bad_key` — ключ передан, но не подошёл (верный ключ из чужой сети — `no_rule`); `rate_limited` — исчерпан rps правила (429); `banned` — IP в бане. Для каждого отказа: лог `request` с `client_ip` (с учётом `trusted_proxies`), `reason`, `country`; метрика `tgp_denied_total{reason}`; серия «Отказы» на графике «Обзор» (разбивка по причинам в тултипе); запись в «Ошибках» (фаза `access`, IP с флагом, причина). Запросы забаненных (`banned`) в журнал ошибок и лог Info не пишутся (флуд): они видны в метрике, графике и счётчике попаданий бана, лог — уровня Debug.

**Бан (встроенный fail2ban, `internal/server/ban`).** Порядок обработки: бан → разбор пути → `access.Check` → роутер/агенты. Забаненный IP получает дешёвый 403 до разбора пути и без обращения к БД (кэш в памяти, перечитывается по версии таблицы `bans`, поэтому бан из CLI/другого процесса вступает в силу за ~2 с). Префикс бана: IPv4 — /32, IPv6 — /64. Автобан (`ban:` в server.yaml): `threshold` отказов `no_rule|key_required|bad_key` за скользящее окно `window` (`rate_limited` и `banned` не считаются) → бан на `duration`; повторные баны того же префикса эскалируют: `duration` → `escalation[0]` → `escalation[1]` … (по умолчанию 1ч → 24ч → 7д), уровень хранится в строке бана и обнуляется после `reset_after` (30д) без активности. Окно — в памяти, кольцо из `threshold` меток времени на IP, LRU с потолком `max_tracked`. **Никогда не банятся** (и ручной бан такого адреса отклоняется с понятной ошибкой): `trusted_proxies`, адреса агентов (хост из url; имена резолвятся), сети действующих правил доступа (сети `/0` защитой не считаются), loopback и приватные/служебные адреса (за прокси-цепочкой без `trusted_proxies` клиентом выглядит адрес прокси — бан отрезал бы всех). Ручное управление: UI «Баны» (+ иконка бана у IP в «Ошибках»), `GET|POST /api/v1/bans`, `DELETE /api/v1/bans/{id}` (Protect+RequireAuth, CSRF как у остальных, аудит `ban.create|ban.delete`; автобан — `ban.auto`, actor `auto`), `tgproxy ban add|list|delete`. Алерт `ip_autoban` агрегируется: автобаны за минуту уходят одним сообщением. Хранилище банов — только SQLite (таблица `bans`, миграция 0008; Redis её не затрагивает).

**GeoIP.** `internal/geoip` читает локальную mmdb (`geoip.file`, по умолчанию `/usr/share/tgproxy/geoip/dbip-country-lite.mmdb`, кладётся deb-пакетом; `maxminddb-golang/v2`); приватные/зарезервированные адреса → пусто; нет файла → флаги просто не показываются. База — DB-IP «IP to Country Lite» (CC BY 4.0), скачивается при сборке релиза `scripts/geoip/fetch.sh` (в runtime — никаких сетевых запросов, в git mmdb не хранится). Флаг — emoji из ISO-кода (regional indicators) с `title` страны; атрибуция «IP Geolocation by DB-IP» — на экранах «Ошибки» и «Баны» и в README.

Заголовки: вычищаются hop-by-hop, `X-Forwarded-*`, `Forwarded`, `Via`, `Cookie`, `Authorization`; в ответ добавляется `X-Request-ID`.

### 3.0 Порты (дефолты конфига; шаблоны deb в `packaging/etc/` переопределяют `listen.proxy` на `:8443`)

| Процесс | Порт | Назначение |
|---|---|---|
| server | `:8080` | прокси для ботов, TLS по `tls.mode` (§3.1) |
| server | `127.0.0.1:8090` | Web-UI + `/api/v1` + `/healthz` + `/readyz` (отдельный листенер) |
| server | `:9090` | `/metrics` (не-loopback — только с bearer) |
| server | `:8444` | `agent_gateway`: reverse-соединения агентов (mTLS), `/enroll`, раздача пакетов |
| server | `mtproto.listen`: `shared` (порт `listen.proxy`) или `host:port`; `mtproto.extra_listen` — дополнительные `host:port` | MTProto-прокси для клиентов Telegram, FakeTLS (§15); только при `mtproto.enabled` |
| agent | `:8443` | mTLS: `/tg/*`, `/_agent/*` (в т.ч. `POST /_agent/mtproto/dc/{dc}`) |
| agent | `:9443` | `/metrics` (не-loopback — только с bearer) |

### 3.1 TLS на входе сервера

Один механизм для обоих листенеров (прокси ботов и админка), `tls.mode`:

| Режим | Как работает |
|---|---|
| `acme` | сервер сам получает и продлевает сертификат (`golang.org/x/crypto/acme/autocert`, TLS-ALPN-01 / HTTP-01; кеш в `/var/lib/tgproxy/acme`, 0700). Нужен входящий доступ из интернета к `:443` (или `:80`) и исходящий к ACME CA. Если контур не выпускает наружу — ACME-клиент ходит через `/_agent/egress` (хост CA в allowlist). |
| `files` | администратор кладёт купленный сертификат: `cert_file` (цепочка PEM) + `key_file` (0600/0640 `root:tgproxy`). Горячая перезагрузка без рестарта: fsnotify + `SIGHUP` + проверка mtime раз в минуту; новый сертификат подменяется атомарно через `tls.Config.GetCertificate`. Перед подменой — валидация: ключ соответствует сертификату, срок не истёк, цепочка собирается; при ошибке остаётся старый сертификат + алерт `ingress_cert_invalid`. |
| `off` | TLS терминирует внешний reverse proxy; `trusted_proxies` обязателен. |

Для любого режима: алерт `ingress_cert_expiring` (< 14 дней), метрика `tgp_ingress_cert_not_after_seconds`, карточка в UI «Система → Сертификат входа» (источник, CN/SAN, издатель, срок, последняя перезагрузка/продление, кнопка «Перечитать файлы» для `files`). Ключ сертификата входа не загружается и не показывается через UI.

## 4. Server ↔ agent

HTTP/2 reverse proxy поверх mTLS 1.3 (не gRPC — multipart и файлы идут байт-в-байт стримом, без перекодирования).

| Эндпоинт агента (порт 8443) | Назначение |
|---|---|
| `ANY /tg/{rest}` | прозрачно в `https://api.telegram.org/{rest}` (`FlushInterval:-1`) |
| `GET /_agent/healthz` | 200/503 + кэш TLS-пробы до Telegram (10s) |
| `GET /_agent/status` | version, commit, uptime, inflight, rps, ошибки по фазам, upstream_rtt, draining, cert_not_after |
| `POST /_agent/drain` | не принимать новые запросы (перед обновлением) |
| `POST /_agent/csr` → `PUT /_agent/cert` | ротация сертификата: агент генерирует ключ+CSR, сервер подписывает |
| `GET /_agent/egress?url=<https-url>` | fetch-канал обновлений «через агента» (только mTLS от сервера, см. ниже) |
| `PUT /_agent/config` | смена режима связи, адреса сервера, весов/лимитов агента |
| `POST /_agent/update {version}` | агент сам скачивает и ставит подписанный пакет (см. §12) |
| `GET /metrics` (отдельный порт, bearer) | Prometheus агента; сервер федерирует как `/api/v1/agents/{id}/metrics` |

**`/_agent/egress` (канал обновлений через агента).** Не универсальный прокси, а узкий fetch для `update.source=agent`: принимается только `GET`, `url` — только `https://` порт 443, без userinfo, хост — точное совпадение с allowlist (`github.com`, `api.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` — актуальный CDN вложений релизов); IP-литералы, прочие хосты и схемы → `403`. Редиректы (≤5) разрешены только внутри того же allowlist, иначе `403`; агент не использует системный прокси и не соединяется с loopback/private/link-local адресами. Лимит ответа 200 МБ (`Content-Length` больше лимита → `413`, превышение на потоке → обрыв соединения, чтобы усечённый ответ не принимался за целый), общий таймаут 10 мин, пробрасывается только `Accept`. Статус и тело upstream передаются как есть (в т.ч. `404`), недоступность upstream → `502`. Подлинность содержимого от канала не зависит: сервер проверяет minisign и sha256 (§12).

Запрос: `X-Request-ID` (ULID), `X-TGP-Timeout-Ms`, `X-TGP-Attempt`, `X-TGP-Bot-ID`.
Ответ: `X-TGP-Source: telegram|agent`, `X-TGP-Error-Phase: dial|tls|pre-send|write|read|timeout`, `X-TGP-Upstream-Ms`.

### 4.1 Режимы связи server ↔ agent

Над обоими режимами — один интерфейс `AgentTransport`; балансировщик, ретраи, опрос статуса и метрики не знают, как агент подключён. Внутри канала — тот же HTTP/2 и те же эндпоинты `/tg/*`, `/_agent/*`.

| | `dial` (по умолчанию) | `reverse` (агент за NAT) |
|---|---|---|
| Кто открывает TCP | сервер → `agent:8443` | агент → `server:8444` (`agent_gateway`) |
| Роли TLS | агент — TLS-сервер, сервер — клиент с сертификатом `tgproxy-server` | сервер — TLS-сервер, агент — клиент с сертификатом `agent/<id>`; оба проверяют CA проекта |
| HTTP/2 поверх соединения | сервер — h2-клиент | **роли разворачиваются**: агент запускает `http2.Server.ServeConn(conn)`, сервер делает `http2.Transport.NewClientConn(conn)` (`golang.org/x/net/http2`) и шлёт запросы в агента |
| Сколько соединений | пул `http.Transport` | агент держит 2 параллельных соединения (отказоустойчивость), переподключение с экспоненциальным backoff + jitter (1s…60s), h2 PING каждые 15s, разрыв = агент `down` через 2 пропущенных PING |
| Что открыть в сети | входящий `:8443` на агенте | входящий `:8444` на сервере (из сетей агентов); на агенте ничего |
| Идентификация | SAN агента сверяется с записью в БД | то же; повторное подключение с тем же id вытесняет старое только после проверки сертификата |

Режим можно переключить у существующего агента (UI → «Связь»): сервер выдаёт агенту новый конфиг через `/_agent/config`, агент переподключается.

**Подключение агента за NAT (enrollment).** SSH с сервера до такого агента обычно недоступен, поэтому есть второй способ установки:
1. В UI «Добавить агента → Агент за NAT» (или `tgproxy agents enroll-token`) сервер создаёт одноразовый токен (32 байта, в БД — SHA-256, TTL 1 ч, одно использование) и показывает команду для чистого хоста — подоболочка `( set -eu; … )` (копируется целиком): `S=; [ "$(id -u)" -eq 0 ] || S=sudo` (root — без sudo) → `dpkg --print-architecture` = amd64 → при отсутствии curl `$S apt-get install curl ca-certificates` → `mktemp -d` + `trap rm` → CA сервера во временный файл → `printf 'Authorization: Bearer %s\n' '<t>' | curl -fsS --proto =https --tlsv1.3 --cacert $T/ca.pem -H @- -o $T/<deb> https://<server>:8444/enroll/package/<deb>` → `echo '<sha256>  <deb>' | sha256sum -c -` → `$S apt-get install -y $T/<deb>` → `printf %s '<t>' | $S tgproxy agent enroll --token-stdin --server https://<server>:8444 --ca-fingerprint SHA256:<…>` → `$S systemctl enable tgproxy-agent` → `$S systemctl restart tgproxy-agent`. Токен через stdin (builtin `printf` + `curl -H @-`), а не argv — не виден в `ps`. Вторая, короткая команда (только `printf … | sudo tgproxy agent enroll …`) — для хоста, где tgproxy уже стоит. Если проверенного пакета текущей версии в кэше нет, токен не выдаётся: «загрузите релиз X в Система → Обновления».
2. Агент проверяет сертификат `agent_gateway` по отпечатку CA из команды (pinning без TOFU), генерирует ключ, шлёт CSR + токен на `POST /enroll`.
3. Сервер гасит токен, подписывает сертификат, агент сохраняет его и стартует в режиме `reverse`.

`/enroll` и `/enroll/package/<deb>` — единственные эндпоинты `agent_gateway` без клиентского сертификата, аудит + алерт админам о новом агенте.
- `POST /enroll`: rate-limit 5/мин на IP, отказ без валидного токена, токен гасится.
- **Отзыв токена**: неиспользованный токен удаляется из `enrollments` (`EnrollmentRepo.Delete`: `ErrNotFound`, если записи нет или токен уже использован), поэтому `Consume`, `ListPending`, `/enroll` и `/enroll/package/*` видят его как неизвестный (`401`, причина неразличима). Отдельной колонки `revoked_at` нет: факт отзыва фиксирует аудит `enrollment.revoke` (actor, IP, id токена; сам токен в аудит не попадает). Интерфейсы: `GET /api/v1/enrollments` (ожидающие: id, name, weight, created_by, created_at, expires_at — без хешей), `DELETE /api/v1/enrollments/{id}?confirm=yes` (RequireAuth + Protect/CSRF), UI «Агенты → Агент за NAT» (иконка + модалка), CLI `agents enroll-token --list | --revoke <id|имя>`.
- **Перевыпуск токена для существующего агента** (переустановка хоста, перенос сервера, сломанный конфиг — без удаления агента, вес и история сохраняются): UI «Агенты → ⋯ → Новый токен подключения» (для dial/both модалка предупреждает о переводе в reverse), `POST /api/v1/agents/{id}/enroll-token` (`{ttl_minutes}`, RequireAuth + Protect/CSRF; ответ как у `POST /api/v1/enrollments`), CLI `agents enroll-token --agent <id> [--ttl] [--installed]`. Токен — обычная запись `enrollments` с `agent_id` (миграция 0011), имя = id агента, вес — текущий; для несуществующего агента не выпускается. `/enroll` по такому токену агента **не создаёт**: подписывает CSR на тот же agentID, затем отзывает все ранее выпущенные сертификаты агента (denylist, причина `reenroll`; новый ключ создан на хосте, старый мог утечь), переводит агента в `reverse` (dial-URL очищается), рвёт его живые reverse-соединения (Bot API и MTProto) и пишет аудит `agent.reenroll` (алерт `agent_enrolled` не шлётся). Если агент удалён между выпуском и погашением, `/enroll` отвечает `410 Gone`; токен при этом остаётся погашенным (гашение атомарное и одноразовое, подписывать некому — админ выпускает новый). Порядок «подпись → отзыв старых»: при сбое подписи старые сертификаты остаются в силе. Статус «подключился» для такого токена — первое успешное наблюдение агента ПОСЛЕ погашения (старое соединение не засчитывается).
- **Удаление агента**: drain → ожидание inflight → (best-effort) `POST /_agent/uninstall` по текущему каналу → отзыв сертификатов (denylist) → удаление записи. Агент не может снести себя сам (юнит без привилегий), поэтому эндпоинт кладёт `request` с `action=uninstall` в `updates/staged`; root-oneshot `tgproxy-update-agent.service` выполняет `dpkg --purge tgproxy` (postrm чистит данные, конфиги и учётку `tgproxy-deploy`). Команда отправляется **до** отзыва: после отзыва сервер уже не примет сертификат агента. Недоступный агент или старая версия (404) удаление записи не блокируют — результат виден в UI/API (`remote_uninstall_*`) и аудите. **Предохранитель**: если на хосте включена серверная роль (юнит `tgproxy-server.service` в `/etc/systemd/system`, его drop-in или wants-симлинк), агент отвечает `409` и команду не ставит, а root-апплаер повторяет ту же проверку перед `dpkg --purge`; причина отказа доезжает до UI и аудита. Пакет один на две роли, и purge на серверном хосте сносит сервер вместе с БД и KEK.
- **Конфиг reverse-агента**: `agent enroll` пишет минимальный `agent.yaml` без `listen.api` — reverse-агент входящих не принимает. `listen.api` обязателен для `dial`/`both`: при загрузке для них пустой адрес заменяется на `:8443`, для `reverse` остаётся пустым и не валидируется (заданный проверяется). `PUT /_agent/config` в `dial`/`both` на агенте без `listen.api` отвечает `422` («режим … требует listen.api в agent.yaml»), файл и режим не меняются.
- **`GET /enroll/package/<deb>`** (контракт установки пакета): `Authorization: Bearer <enrollment-токен>`; токен должен быть валиден (не истёк, не использован, не отозван), но **не расходуется** (его же потом использует `/enroll`). Любая проблема с токеном или заголовком — `401 unauthorized` без деталей; rate-limit 10/мин на IP (отдельный счётчик, `429`+`Retry-After`). Имя строго `tgproxy_<semver>_<arch>.deb` (иначе `400`), отдаётся только пакет версии сервера из кэша загрузок (`<downloads>/<версия>/…`, arch amd64; остальное — `404`). Перед каждой выдачей проверяются minisign-подпись `checksums.txt` ключами сервера (`update.pubkeys` / вшитые), `min_version` и sha256 deb по открытому дескриптору (Lstat + `SameFile`, симлинки не отдаются); непроверенный пакет не отдаётся (`404`). Ответ `application/octet-stream`, `Cache-Control: no-store`, поддержка `Range`. Токен нигде не логируется.
- TLS при скачивании: клиент доверяет только CA сервера (PEM зашит в команду), проверка по имени хоста gateway — оно добавляется в SAN серверного сертификата (`pki.Options.ServerHosts`, из `server.agent_gateway_url` / `public_base_url`); сам серверный сертификат живёт только в памяти и перевыпускается при рестарте, поэтому SPKI-пин листа не используется (он ломался бы при каждом рестарте и не проходит стандартную проверку curl без `-k`). Если имя/адрес gateway меняется, SAN обновится после рестарта сервера; выданные ранее команды содержат CA, а не лист, и остаются валидными до конца TTL токена.

Отчётность агента — **pull**: сервер опрашивает `/_agent/status` каждые 5s + пассивный health по реальному трафику. Канал данных **не умеет исполнять код**: команда `/_agent/update` передаёт только версию; агент сам скачивает пакет и ставит его, только если подпись minisign сошлась с ключами, вшитыми в бинарь (см. §12).

Таймауты: входной сервер `ReadHeaderTimeout=10s`, `WriteTimeout=0`; дедлайн `getUpdates` = `timeout+15s` (≤65s), long-poll не учитывается в EWMA.

## 5. Балансировка

- Power-of-two-choices, score = `(inflight+1) × EWMA(latency, α=0.3)`, вес агента из UI.
- Peak-EWMA: оценка простаивающего агента затухает к нулю (τ=5s), первое наблюдение сглаживается с дефолтом 100ms — один медленный ответ (TLS-рукопожатие) не выключает агента из ротации.
- Кандидаты: health=up, не draining, circuit breaker закрыт (5 подряд транспортных ошибок → open 30s → half-open).
- Без sticky: лимиты Telegram на бота/чат, не на IP.
- 429: сервер запоминает `retry_after` по `(sha256(token), chat_id)` в памяти и до истечения окна отвечает 429 сам, не нагружая агентов. На health агента не влияет.

## 6. Ретраи и «кеш» сообщений

**Ретраи только синхронные, внутри жизни запроса бота.** Асинхронная доотправка после ответа боту запрещена: бот повторит сам → гарантированный дубль.

| Класс | Методы | dial / tls / pre-send | write / read / timeout | 5xx Telegram | 429 |
|---|---|---|---|---|---|
| safe | `get*`, `getUpdates`, `/file/*`, `set*`≠setWebhook, `delete*`, `pin/unpin`, `ban/restrict/promote` | ретрай | ретрай | ретрай (backoff 0.5/1/2s) | passthrough |
| semi | `edit*`, `answerCallbackQuery`, `answerInlineQuery`, `stopPoll`, `sendChatAction` | ретрай | ретрай (`not modified` = успех) | ретрай | passthrough |
| unsafe | `send*`, `forward*`, `copy*`, `sendMediaGroup`, `create*`, `refund*` | **ретрай** | **нет** → 502 `delivery unknown` | нет | passthrough |

Бюджет: ≤3 попыток, ≤25s, агенты прошлых попыток исключаются.

Буфер тела («кеш») на время запроса: ≤1 МиБ — RAM; multipart ≤10 МиБ — tmp-файл (удаляется по завершении); больше — без буфера, ретрай только если агент прочитал 0 байт. На диске — шифрование AES-256-GCM одноразовым ключом запроса, который живёт только в памяти процесса (KEK не нужен: после падения файл нечитаем и удаляется при старте). Тела в SQLite/Redis не персистятся. В UI видны только метаданные in-flight.

## 7. Хранилище

| Данные | SQLite (всегда) | Redis (опц.) |
|---|---|---|
| агенты, host-key fingerprints, сертификаты, denylist | ✓ | — |
| история метрик (10s/24h, 5m/30d) | ✓ | — |
| outbox алертов, аудит-лог админов | ✓ | — |
| баны IP (`bans`) | ✓ | — |
| сессии, rate-limit/429-окна | ✓ по умолчанию | ✓ (для нескольких инстансов) |

SQLite: `modernc.org/sqlite`, WAL, миграции goose. Redis — только `rediss://` + ACL, иначе отказ старта.

## 8. Безопасность

- **PKI**: встроенный CA (ECDSA P-256), ключ CA зашифрован KEK (`/etc/tgproxy/kek`, 0400). Ключ агента генерируется на агенте, сервер подписывает CSR. Сертификаты 90 дней, ротация на 2/3 срока по mTLS. SAN `spiffe://tgproxy/agent/<id>` сверяется с БД; агент принимает только клиента с SAN `tgproxy-server`. Отзыв — denylist серийников + короткий TTL.
- **SSH**: первичная установка — креды админа (ключ/пароль) только в памяти задачи. На агенте создаётся `tgproxy-deploy` с серверным ed25519-ключом; sudoers разрешает ровно одну строку: `tgproxy-deploy ALL=(root) NOPASSWD: /usr/bin/tgproxy deploy-helper *` (без шаблонов на dpkg/systemctl и без deny-списков — подстановка `*` в аргументах sudoers совпадает с пробелами и `/`, это путь к root). Хелпер `tgproxy deploy-helper` (только root, нет оболочки) сам валидирует ввод: `install <semver>` — `dpkg -i` фиксированного `/var/cache/tgproxy/packages/<v>/tgproxy_<v>_<arch>.deb` после ПОВТОРНОЙ проверки (обычный файл, не симлинк, владелец root, не writable group/other, minisign-подпись `checksums.txt` вшитыми ключами, sha256 deb из подписанного списка, версия не ниже установленной); `stage <tmpfile> <v>` — перенос релиза из `/var/lib/tgproxy-incoming` (0730 root:tgproxy-deploy; вне `/var/lib/tgproxy` 0750, чтобы deploy мог туда дойти) в доверенный кэш: рядом с deb лежат `<tmpfile>.checksums` и `<tmpfile>.minisig`; хелпер проверяет подпись/версию/sha256 САМ (O_NOFOLLOW, хэшируется то, что записывается), кладёт `<v>/{checksums.txt,checksums.txt.minisig,deb}` (deb последним, атомарный rename); `unit start|stop|restart|status|is-active|enable|disable` — только `tgproxy-agent`. Любой иной ввод — код 2. Первичную установку (хелпера ещё нет) выполняет админ напрямую: `dpkg -i` загруженного во временный файл пакета — после проверки подписи НА СЕРВЕРЕ (`internal/release/verify`); сразу после установки админ кладёт копию релиза в incoming и вызывает `deploy-helper stage`, так что доверенный кэш хоста заполнен для будущих откатов. Host key — TOFU с подтверждением fingerprint в UI, далее `FixedHostKey`; несовпадение → отказ + алерт.
- **Web-auth**: users_database.yml (Authelia), argon2id (параметры из хеша, constant-time), `__Host-sid` HttpOnly/Secure/SameSite=Strict, idle 30m / abs 12h, CSRF через `http.CrossOriginProtection`, 5 попыток/мин на IP+user, lockout 15m по паре (user, подсеть /24 IPv4 или /64 IPv6) после 10 неудач и глобально по user после 30 неудач из любых подсетей (+ алерт `login_lockout`), фиктивный хеш для несуществующих юзеров, перечитывание файла по fsnotify/SIGHUP. **TOTP обязателен** (секрет в том же файле, шифрован KEK).
- **Риск lockout-DoS и смягчение**: lockout по имени пользователя позволяет постороннему заблокировать админа, подбирая неверные пароли. Смягчение: (1) счётчик ведётся по паре (user, подсеть), поэтому чужой хост блокирует вход только своей подсети (порог 10), вход админа из другой подсети работает; (2) лимит 5/мин на IP+user срабатывает раньше lockout и замедляет перебор с одного адреса (10 неудач с одного IP занимают ≥2 минуты); (3) глобальный lockout по user (порог 30, 15 мин) достижим только распределённым перебором из многих подсетей — он осознанно сохранён как защита от подбора и является остаточным риском DoS; (4) каждый lockout пишется в аудит и уходит алертом админам (`login_lockout`), блокировка сама снимается через 15 минут; сброс вручную — перезапуск сервера не нужен, достаточно TTL. Админ-листенер по умолчанию на `127.0.0.1`, наружу — через reverse proxy/VPN, что сужает круг источников.
- **Секреты**: `redact` для токенов в логах/UI/ошибках (виден только `bot_id` — часть до `:`), в метриках ботов нет вовсе; фаззеры (`make fuzz`, nightly в CI: `tgapi.ParsePath/ParseEnvelope`, `redact`, PHC argon2id, chat_id-экстрактор, `selfupdate.ParseRequest`, аргументы `deploy-helper`) и сквозной тест `internal/app/tokenleak_e2e_test.go` (токен не находится в логах сервера/агентов, метриках, дампе SQLite и сырых файлах БД, ответах админки, SSE установки, алертах). Токен enrollment не передаётся в argv: команда UI — `printf %s '<токен>' | sudo tgproxy agent enroll --token-stdin …` (`printf` — встроенная команда sh/bash, отдельного процесса с токеном в `ps` нет; в истории шелла строка остаётся — начинайте её с пробела при `HISTCONTROL=ignorespace` или используйте `read -rs T && printf %s "$T" | sudo tgproxy agent enroll --token-stdin …`); `$TGP_ENROLL_TOKEN` оставлен для автоматизации, `--token` виден в `ps`. `gosec ./...` в CI: исключения только `// #nosec Gxxx -- причина`.
- **Обновления**: `checksums.txt` подписан minisign (ed25519), 2 публичных ключа вшиты в бинарь (ротация). Даунгрейд ниже `min_version` запрещён.
- **systemd hardening**: `ProtectSystem=strict`, `NoNewPrivileges`, пустой `CapabilityBoundingSet`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `MemoryDenyWriteExecute`, `UMask=0077`, цель `systemd-analyze security` ≤ 2.0.

## 9. Уведомления

- Отдельный notifier-бот-токен; `sendMessage` идёт через тот же Router/Balancer с меткой `internal` (сервер сам Telegram не видит).
- Получатели — `telegram_id` из users_database.yml.
- Типы: `agent_down`, `agent_degraded` (err>5%/5m), `overload` (inflight выше порога), `cert_expiring`, `ingress_cert_expiring`, `ingress_cert_invalid`, `version_mismatch`, `login_lockout`, `hostkey_mismatch`, `agent_enrolled`, `all_agents_down`, `rollout_failed`, `ip_autoban` (пачкой, не чаще раза в минуту).
- Outbox в SQLite, дедуп по `(agent_id,type)`, повтор firing ≤1/ч, resolved — один раз, глобально ≤20/мин со склейкой. Нет агентов → копится в outbox + метрика `tgp_alerts_undeliverable_total`.

## 10. Метрики (`tgp_`)

Server (отдельный порт, bearer, constant-time): `requests_total{rule,method,code}`, `request_duration_seconds{method_class,agent}`, `upstream_attempts_total{agent,result}`, `retries_total{class,reason}`, `telegram_429_total{rule}`, `agent_up{agent,mode}`, `agent_inflight{agent}`, `agent_reverse_conns{agent}`, `enroll_attempts_total{result}`, `no_healthy_agents_total`, `inflight_buffered_bytes`, `longpoll_active`, `webhook_blocked_total`, `denied_total{reason}` (no_rule|key_required|bad_key|rate_limited|banned), `install_jobs_total{result}`, `admin_logins_total{result}`, `alerts_undeliverable_total`, `build_info`.
Agent: `agent_requests_total{code_class,error_phase}`, `agent_upstream_duration_seconds`, `agent_inflight`, `agent_upstream_bytes_total{direction}`, `agent_dial_errors_total{kind}`, `build_info` + go/process.
MTProto (при включении): server `mtproto_*` (клиенты, итоги соединений, fallthrough, стримы и RTT/up по (agent, dc), ошибки открытия стримов, байты, длительность сессий), agent `agent_mtproto_{streams,dial_errors_total,bytes_total}`; полный список и метки — `docs/mtproto.md` §13. WEB-прокси (при `mtproto.web_proxy.enabled`): server `webproxy_*` (сессии, сессии по секрету, стримы, байты релея, отказы по причинам, шейпинг квоты полосы, WebSocket-каналы, длительность сессий) — `docs/mtproto.md` §13.
Кардинальность: `method` ~150+`other`, `code` из фиксированного набора, `rule` = число правил доступа. `bot_id` в метки не попадает (ботов никто не регистрирует — множество неограниченно); «топ ботов» для UI — in-memory top-K по `bot_id` за окно, плюс фильтр по `bot_id` в журнале ошибок.

## 11. Admin API и UI

UI: **templ + htmx 2 + uPlot**, всё через `go:embed`, без CDN и node-тулчейна. Тот же сервисный слой отдаёт JSON `/api/v1`:

`auth/{login,logout,me,totp}` · `agents` CRUD, `agents/{id}/{drain,update,rollback,metrics,config}`, `enrollments` (создать/отозвать токен) · `ssh/hostkey` (TOFU) · `install-jobs` + SSE `install-jobs/{id}/events` · `stats/{summary,timeseries}` (точка ряда: `denied_rps`, `denied_by{reason}`) · `errors` (курсор; фильтры `phase=access`, `reason`, `client_ip`) · `inflight` · `access-rules` CRUD · `bans` (GET, POST `{ip, duration|permanent, comment}`, DELETE `{id}`) · `notifications` + `test` · `system/{version,releases,update,upload}` · `audit`.

## 12. Поставка и обновление

- **Пакет**: один deb `tgproxy` (goreleaser v2 + nfpm), `CGO_ENABLED=0`, linux/amd64 deb + tar.gz, darwin/{arm64,amd64} tar.gz. Юниты `tgproxy-server.service`, `tgproxy-agent.service`, `tgproxy-update-{server,agent}.{path,service}`. Конфиги `/etc/tgproxy/*.yaml` (`config|noreplace`), данные `/var/lib/tgproxy`, логи — journald (slog JSON).
- **Maintainer-скрипты**: preinst — системный юзер; postinst — daemon-reload, при upgrade `try-restart` активных юнитов; prerm(remove) — stop+disable; postrm(purge) — удалить данные и юзера.
- **Самообновление сервера**: процесс (непривилегированный) скачивает deb + checksums + minisig (GitHub → `update.http_proxy` → **через egress агента** → ручной upload в UI), проверяет, кладёт в `updates/staged` и создаёт `request`. `tgproxy-update-server.path` запускает root-oneshot `tgproxy update apply`: повторная проверка подписи → копия релиза в `/var/cache/tgproxy/packages` → бэкап текущего deb (`prev.deb`, оттуда же) → `dpkg -i` → рестарт → `/healthz` 30s → при провале откат.
- **Каталоги пакетов и кто пишет** (граница доверия: `/var/lib/tgproxy` принадлежит `tgproxy`, и сервис мог бы подменить в нём любой каталог, поэтому доверенный кэш лежит вне него):

  | Каталог | Владелец / режим | Кто пишет | Что внутри |
  |---|---|---|---|
  | `/var/lib/tgproxy/updates/downloads/<v>/` (`update.downloads_dir`; dev — `dev/data/packages`) | tgproxy, 0750 | updater сервера (и только он) после проверки подписи | `tgproxy_<v>_<arch>.deb`, `checksums.txt`, `checksums.txt.minisig` — источник для installer и раскатки агентов |
  | `/var/lib/tgproxy/updates/staged/` (+`request`) | tgproxy | updater / агент | пакет на применение; `request` = `{"version","component"}` |
  | `/var/lib/tgproxy-incoming` | root:tgproxy-deploy 0730 | admin при установке агента, tgproxy-deploy | вход для `deploy-helper stage` (deb + `.checksums` + `.minisig`) |
  | `/var/cache/tgproxy/packages/<v>/` + `prev.deb` | root:root 0755 | ТОЛЬКО root после собственной проверки minisign встроенными ключами: `tgproxy update apply`, `deploy-helper stage` | то же, что в downloads; `prev.deb` — копия установленного пакета для отката |
  | `/run/tgproxy-update` | root 0700 | `update apply` | проверенная root-копия deb, из которой идёт `dpkg -i` |

- **Юниты самообновления — по одному на компонент** (у сервера и агента разные `data_dir`): `tgproxy-update-server.{path,service}` смотрит `/var/lib/tgproxy/updates/staged/request` (`--data-dir /var/lib/tgproxy --component server`), `tgproxy-update-agent.{path,service}` — `/var/lib/tgproxy/agent/updates/staged/request` (`--data-dir /var/lib/tgproxy/agent --component agent`); пути = дефолты `packaging/etc/{server,agent}.yaml`. `tgproxy-update-agent.path` включают установщик (шаг запуска, `deploy-helper unit enable-update`) и `tgproxy agent enroll` (если root). При нестандартных `update.staging_dir` / `data_dir` `tgproxy config validate` предупреждает: путь юнитов нужно переопределить drop-in'ом (`systemctl edit tgproxy-update-agent.path` — `PathExists=` сначала сбросить пустой строкой — и `.service`: `ConditionPathExists=`, `--data-dir`).
- **Health агента после apply**: за окно 60s агент должен непрерывно быть `active` ≥15s при неизменных `NRestarts`/`ActiveEnterTimestampMonotonic` (`systemctl show`) и, если `listen.metrics` на loopback, отвечать 200 на `GET /healthz`; иначе откат на `prev.deb`, каталог версии удаляется из доверенного кэша. После apply `updates/staged` очищается (остаётся `updates/result.json`).
- **URL gateway для загрузки релиза**: reverse/both-агент качает с СВОЕГО `server_url`; dial-агенту сервер передаёт `server.agent_gateway_url` (по умолчанию хост `public_base_url` + порт `listen.agent_gateway`; его же печатает команда enrollment). Сертификат gateway агент проверяет по CA и URI SAN `spiffe://tgproxy/server`, а не по имени хоста, поэтому любое имя хоста (в т.ч. `host.docker.internal`) подходит.
- **Конфиг обновлений** (`update:`): `source` (`github|proxy|agent|upload`), `repo`, `http_proxy`, `via_agent`, `pubkeys` (1–2 minisign-ключа, второй — ротационный; пусто — вшитые в бинарь), `min_version` (даунгрейд ниже — отказ), `check_interval`. Подписывается `checksums.txt` (`checksums.txt.minisig`, prehashed `minisign -S`), deb сверяется по sha256 из него; подпись проверяется до помещения deb в кэш загрузок `updates/downloads/` и в `updates/staged/` (каталог собирается во временном месте и появляется атомарным rename вместе с `request`).
- **Установка агентов**: `dial`-агент — по SSH (SFTP deb из кэша сервера → `dpkg -i` → конфиг + CSR-флоу → `enable --now` → проверка `/_agent/status`); `reverse`-агент — командой enrollment (§4.1), SSH не нужен.
- **Обновление агентов — единый путь для обоих режимов**: сервер шлёт `/_agent/update {version}` по уже открытому mTLS-каналу → агент скачивает deb + `checksums.txt` + `.minisig` с сервера (`GET /_agent_gw/packages/<v>` из кэша) или с GitHub → **сам проверяет подпись встроенными ключами** и `min_version` → кладёт в `updates/staged` → root-oneshot `tgproxy-update-agent.service` (после собственной проверки копирует релиз в доверенный кэш и ставит из root-копии) → health 60s → откат на `prev.deb` из доверенного кэша. Компрометация сервера не даёт RCE на агентах: поставить можно только официально подписанный релиз не ниже `min_version`. Раскатка: канарейка (1 агент) → батчи по N, drain перед рестартом. SSH для `dial`-агентов остаётся аварийным путём (переустановка, откат вручную).
- **macOS dev**: `make build | dev-certs | run-server | run-agent | redis-up | lint | test | vuln | snapshot`, конфиги `./dev/*.yaml`, агент на `127.0.0.1:8443`.
- **CI** (GitHub Actions): golangci-lint v2, `go test -race`, govulncheck, `templ generate` + проверка диффа, `goreleaser check`; release по тегу `v*` с minisign-ключом в защищённом environment, smoke-тест deb в `debian:12`. Actions закреплены по SHA, Dependabot.

## 13. Стек

Go ≥1.25 (net/http h2, httputil.ReverseProxy, slog, embed, CrossOriginProtection) · modernc.org/sqlite · pressly/goose/v3 · golang.org/x/crypto (ssh, knownhosts, argon2) · pkg/sftp · prometheus/client_golang · redis/go-redis/v9 · spf13/cobra · go.yaml.in/yaml/v3 · golang.org/x/time/rate · a-h/templ · pquerna/otp · htmx 2 · uPlot · goreleaser v2 / nfpm · minisign.

## 14. Отклонения от исходного ТЗ (обоснование)

1. **«Кешировать сообщения для переотправки»** → синхронный буфер на время запроса. Отложенная доотправка `send*` даёт дубли сообщений.
2. **Redis** → опционален и только для эфемерного состояния; при одном инстансе сервера не нужен.
3. **Обновление агентов — по команде сервера, но с проверкой подписи на агенте** (пересмотрено после добавления `reverse`: до агента за NAT нет SSH). Канал данных передаёт только номер версии, исполнить можно лишь подписанный релиз → компрометация сервера ≠ RCE на агентах.
6. **Два режима связи server↔agent** (`dial` / `reverse`) за одним интерфейсом `AgentTransport`.
4. **TOTP** добавлен к паролю — админка умеет SSH на произвольные хосты и выпуск сертификатов.
5. **Правила доступа** по сети и/или скрытому ключу обязательны, учёта ботов нет — открытый прокси к Bot API = бан IP агентов.

## 15. MTProto-прокси для клиентов Telegram

Дизайн — `docs/mtproto.md`, план — `docs/plan-mtproto.md` (вехи M9…M13), эксплуатация — `docs/operations.md` («MTProto»). Статус: beta. По умолчанию выключено (`mtproto.enabled: false`).

1. **Основа — `github.com/9seconds/mtg/v2` v2.3.0** (MIT), закреплённая версия за тонким адаптером `internal/mtproto` и контракт-тестами поведения mtg. Только FakeTLS-секреты (`ee`); ad-tag/middle-proxy нет.
2. **Топология**: клиент → FakeTLS → server (mtg: FakeTLS + obfuscated2 к клиенту и к DC) → mTLS h2-стрим `POST /_agent/mtproto/dc/{dc}` → agent → TCP 443 → DC. Агент — чистый TCP-релей: получает только номер DC (отрицательный, нулевой и неизвестный отвергает), IP берёт из вшитой таблицы (`internal/tgapi/dc.go`), dial-control разрешает только сети Telegram; секретов и ключей не знает.
3. **Разводка на входе**: muxListener (`internal/mtproto/mux`) читает первую TLS-запись, сверяет SNI = `fronting_domain` и HMAC по всем секретам (constant-time, окно `time_skew`); совпало → инстанс mtg этого секрета (по одному `mtglib.Proxy` на секрет, общий anti-replay), иначе — обычный TLS-обработчик с настоящим сертификатом. Невалидные соединения наружу не проксируются. При `mtproto.web_proxy.enabled` этот TLS-обработчик сначала обслуживает bridge-страницу `GET /?bridge=…` и API переноса `/api/v1/session|up|down` (режимы `https`/`https-lanes`) либо `GET /api/v1/ws` с подпротоколом `tproxy-v1|tproxy-lane-v1` (режимы `websocket`/`websocket-lanes`), а потоки релеит в тот же fronting-листенер mux с PROXY v2 (реальный IP клиента), затем — сайт `site_dir`/`404`; протокол и ограничения — `docs/mtproto.md` §18. `fronting_domain` обязан входить в SAN входного сертификата (проверка при старте). Порт по умолчанию — общий с прокси Bot API (`listen: shared`, требует `tls.mode ≠ off`); `listen: host:port` — dedicated (отдельный листенер; на fallthrough — сайт из `mtproto.site_dir` либо 404 с тем же сертификатом); рекомендованный прод — dedicated IP. `extra_listen` добавляет ещё листенеры (те же секреты и сертификат, fallthrough — сайт/404); лимиты mux общие на процесс, а не на порт. На shared-листенере сайт и bridge-страницу отдаёт обработчик Bot API: пути, разбираемые `tgapi.ParsePath`, уходят в Bot API, остальные — сначала bridge-странице, затем сайту (`sharedSiteFallthrough` в `internal/app/mtproto.go`).
4. **Транспорт отдельно от Bot API**: интерфейс `StreamTransport` рядом с `AgentTransport`; в `dial` — отдельный пул TCP на агента (`DialStream`), в `reverse` — отдельный класс соединений с ALPN `tgproxy-mtproto/1` (`ReverseStream`), размер пула динамический (`PUT /_agent/mtproto/pool`, границы агента `reverse_conns_min/max`, потолок сервера `agent_pool.max_reverse_conns`). Медиа не создаёт HOL для Bot API.
5. **Балансировка по ключу (agent, dc)**: `balancer.Keyed`, P2C, score = (стримы+1) × EWMA(connect к DC) / weight, breaker на ключ; EWMA засевается RTT пробы агента; DC down исключает агента только для этого DC; `Lease.Report/Release` на открытие/закрытие стрима. В пул входят только агенты с capability `mtproto/1` в `/_agent/status`; нет capable-агентов — валидные соединения тоже уходят в fallthrough.
6. **Секреты** — таблица `mtproto_secrets`, ключ зашифрован KEK (`aad "mtproto/<id>"`), без KEK MTProto не включается; наружу — только префикс (2 байта); ссылка `tg://proxy` — один раз при создании/ротации, повторно после свежего TOTP (UI/API) или через CLI на хосте, с аудитом `mtproto_secret.reveal`; отзыв, смена и окончание grace рвут активные соединения секрета ≤2 с (Manager сам закрывает conn до `Shutdown` инстанса). Ротация — с `grace`.
7. **Защита и приватность**: бан до чтения, лимиты рукопожатий/соединений на IP/секрет, replay → причина `mtproto_replay` (единственная MTProto-причина в автобане; `mtproto_conn_limit` не считается); содержимое трафика не логируется; журнал соединений (`mtproto_sessions`, 30 суток) — только метаданные, без агента и причины закрытия; метрики `tgp_mtproto_*` без IP и секретов; алерты `mtproto_dc_unreachable`, `mtproto_no_capable_agents`, `mtproto_overload`, `mtproto_webproxy_throttle`.
8. **Известное ограничение**: ServerHello FakeTLS у mtg отличается по отпечатку от `crypto/tls` (пассивный DPI различает, активный зонд — нет). Критерии перехода на собственную реализацию FakeTLS/obfuscated2 — `docs/mtproto.md` §15.
