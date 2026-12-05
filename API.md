# Локальный API SSHScope

Канонический origin каждого запуска имеет вид `http://sshscope-<32 hex>.localhost:8484`. HTTP слушает только `127.0.0.1:8484`. Актуальный адрес виден в браузере после `sshscope open`.

**Доступность.** Штатная служба регистрирует маршруты авторизации, UI-предпочтений, источников и Discovery. Для чтения предпочтений и источников, изменений и сканирования требуется действующая браузерная Bearer-сессия. [Проверка допуска REST API](REVIEW.md#приватный-запуск-и-допуск-rest-api)

## Маршруты

| Метод и путь | Назначение | Успешный статус в контракте | Штатная служба |
| --- | --- | --- | --- |
| `GET /api/v1/health` | Проверка доступности | 200 | Доступен |
| `POST /api/v1/auth/exchange` | Обмен Launch Token на Bearer-сессию | 200 | Доступен |
| `GET /api/v1/auth/session` | Проверка сессии | 200 | Доступен |
| `POST /api/v1/auth/logout` | Отзыв сессии | 204 | Доступен |
| `GET /api/v1/preferences` | Получение темы и языка интерфейса | 200 | Доступен с Bearer |
| `PATCH /api/v1/preferences` | Сохранение темы или языка | 200 | Доступен с Bearer |
| `GET /api/v1/sources` | Полный список регистраций | 200 | Доступен с Bearer |
| `POST /api/v1/sources` | Добавление регистрации | 201 | Доступен с Bearer |
| `PATCH /api/v1/sources/{id}` | Атомарное изменение полей регистрации | 200 | Доступен с Bearer |
| `DELETE /api/v1/sources/{id}` | Удаление регистрации | 200 | Доступен с Bearer |
| `POST /api/v1/scan` | Одно сканирование активных источников | 200 | Доступен с Bearer |

## Авторизация и CSRF

Канонический `Host` включает порт. При переданном Origin он должен совпадать с origin приложения. Заголовки прокси игнорируются. Защищённые GET требуют валидный `Authorization: Bearer <sessionToken>` и либо точный Origin, либо `Sec-Fetch-Site: same-origin`.

Для `POST`, `PATCH` и `DELETE` обязательны точный заголовок `Origin` текущего экземпляра, `X-SSHScope-Request: 1` и `Content-Type: application/json`. При наличии `Sec-Fetch-Site` ожидается `same-origin`. Тело должно быть ровно одним JSON-объектом размером до 16 КиБ. CORS отсутствует. Ответы приложения используют `Cache-Control: no-store`.

CLI передаёт браузеру путь к временному HTML, который перенаправляет на текущий origin с одноразовым токеном во fragment. Страница очищает fragment до обмена. Запрос обмена принимает JSON `{"launch":"<Launch Token>"}` и возвращает `{"sessionToken":"<Session Token>"}`. Только этот ответ содержит сессионный токен. Браузер хранит его в `sessionStorage` одной вкладки и передаёт в заголовке `Authorization: Bearer` запросов к текущему origin. Logout принимает `{}`, отзывает сессию и возвращает 204. Проверка сессии возвращает `{"authenticated":true}`. Health возвращает только `status`, `version`, `os` и `arch`, например `{"status":"ok","version":"dev","os":"linux","arch":"amd64"}`. Версия общая для CLI и HTTP.

## UI-предпочтения

`GET /api/v1/preferences` возвращает объект вида `{"theme":"medium","language":"ru"}`. Значения темы — `light`, `medium` (в интерфейсе отображается как Graphite), `dark`, `nord` и `sand`. Если тема не сохранена, возвращается `medium`. Сохранённое значение `medium` остаётся корректным в настройках, записанных предыдущими версиями. Язык принимает `ru` или `en`. При отсутствии выбора поле `language` пропускается, и интерфейс выбирает язык браузера.

`PATCH /api/v1/preferences` принимает одно или оба поля, например `{"theme":"dark"}`. Ответ содержит актуальные предпочтения и `durable`. Значение `false` означает, что изменение применено, а сохранность после аварийного отключения не подтверждена. Неуказанное поле сохраняет прежнее значение. При конкурентном изменении одного поля действует последняя применённая запись. Пустой объект, неизвестные или повторяющиеся поля, `null`, неверный тип или enum отклоняются. Предпочтения используют одну атомарную запись и синхронизацию с реестром. Регистрации источников при этом сохраняются.

Темы `nord` и `sand` записываются в файл настроек наравне с предыдущими. Версия 0.1.2 принимает только `light`, `medium` и `dark`: при сохранённой новой теме загрузка настроек завершается ошибкой `invalid settings: invalid UI preferences`, и служба v0.1.2 не запускается. Файл настроек при этом не изменяется автоматически. Для отката к 0.1.2 сбросьте тему в этом файле вручную — например, установите `ui.theme` в `medium` или удалите объект `ui`.

## Реестр источников

Пример тела `POST /api/v1/sources`:

```json
{"path":"/home/example/.ssh/lab","kind":"directory","purpose":"keys"}
```

Допустимые `kind` — `directory` и `file`. Допустимые `purpose` — `all`, `keys` и `configs`. Эти три поля обязательны при регистрации. Необязательное поле `disabled` принимает boolean и по умолчанию равно `false`. При `disabled:true` новая запись сохраняется выключенной одной атомарной операцией. Используется нормализация реестра, в том числе раскрытие `~/`, запрет относительных путей и `..`. Отсутствующий файл или каталог допустим. Повтор нормализованного пути и превышение предела 64 записей дают конфликт.

`PATCH` принимает непустое подмножество полей `path`, `kind`, `purpose`, `disabled`, например `{"purpose":"configs","disabled":true}`. Поля применяются в одной операции сохранения. Пустые и неизвестные поля, неверные типы и повтор одного поля отклоняются. `DELETE` принимает `{}` и удаляет запись реестра. Пользовательский файл остаётся на месте.

`GET` возвращает объект `{"sources":[…]}`. В каждом источнике разрешены поля `id`, `path`, `kind`, `purpose`, `isDefault`, `disabled`. Порядок совпадает с порядком реестра. ID — непрозрачная строка, которая хранится в настройках и сохраняется при изменении записи.

Пример успешного ответа при применённом изменении с неопределённой сохранностью после аварии:

```json
{
  "applied": true,
  "durable": false,
  "source": {
    "id": "synthetic-id",
    "path": "/home/example/.ssh/lab",
    "kind": "directory",
    "purpose": "keys",
    "isDefault": false,
    "disabled": false
  },
  "warning": {
    "code": "durability_uncertain",
    "message": "change applied; persistence after a crash is uncertain"
  }
}
```

При полностью успешном сохранении `durable` равен `true` и `warning` отсутствует. При удалении поле `source` отсутствует. Неопределённая сохранность сохраняет статус успешного применения, в том числе 201 при создании. Перед повтором клиенту следует сверить список.

## Сканирование и DTO

`POST /api/v1/scan` принимает только `{}`. Служба получает независимый снимок активных регистраций и передаёт контекст запроса в Discovery. Используются действующие серверные лимиты Discovery. Запросы с произвольными путями и параметрами бюджета отклоняются. При уже работающем сканировании возвращается 429. Разрешение удерживается, пока синхронный обработчик фактически не завершится. Кэша результатов нет.

| Раздел | Разрешённые поля одной записи |
| --- | --- |
| `keys`, `certificates` | `id`, `fingerprint` при наличии. Для сертификата это отпечаток сертификата. |
| `keyFiles` | `id`, `groupId`, `path`, `sourceId`, `kind`, `format`, `permissions`, `algorithm`, `bits`, `fingerprint`, `fingerprintVerified`, `status`, `encrypted` при наличии. Отпечаток файла сертификата относится к вложенному публичному ключу. |
| `configurations` | `id`, `path`, `sourceId`. |
| `hosts` | `configurationId`, `line`, буквальный `alias`. Для вывода допускаются ASCII-буквы, цифры, точка, подчёркивание и дефис. |
| `includes` | `id`, `parentId` у вложенного ребра, `fromConfigurationId`, `toConfigurationId` для известной цели, `line`, `argumentIndex`, `condition`, `status`. |
| `identities` | `configurationId`, `line`, `condition`, `status`, `includeIds`, `keyFileId` при совпадении с обнаруженным расположением. |
| `diagnostics` | `stage`, `code`, фиксированное `message` этапа, `sourceId`, `path`, `line` при наличии. |
| `declarations` | `configurationId`, `line`, `condition`, `kind`, `status` и типизированное значение для поддерживаемой формы. |
| `summary` | `filesAttempted`, `bytesRead`, `partial`, `truncated`, `canceled`, `responseTruncated`. |

Условие содержит только `kind` (`global`, `host`, `match`) и при наличии `line`. Аргументы Host/Match, команды, сырые директивы, комментарии ключей, открытая строка ключа и его приватный материал не выдаются. `resolved` для IdentityFile означает совпадение с инвентарём Discovery. Эффективную конфигурацию и выбор ключа при подключении API не вычисляет. Директивы представлены отдельно в `declarations`. Путь IdentityFile доступен через соответствующий `keyFileId` только при наличии записи о файле ключа. `fingerprintVerified:false` сохраняет неопределённость открытой части запертого ключа.

### Объявленные параметры подключения

Поля `configurationId` и `line` указывают файл и физическую строку. `condition` описывает локальный блок, а контексты подключений определяются отдельно по графу Include. Повторные объявления сохраняются в порядке файла. Список использует тот же лимит ответа в 1 МиБ.

| `kind` | Значение со статусом `valid` |
| --- | --- |
| `hostname` | `host` с DNS-именем, локальным ASCII-именем из букв, цифр, `_`, `.`, `-` либо буквальным IPv4/IPv6 без идентификатора зоны |
| `user` | `user` до 64 ASCII-символов из букв, цифр, `_`, `.` и `-`, начиная с буквы, цифры либо подчёркивания |
| `port` | `port` в диапазоне 1–65535 |
| `proxyjump` | `hops` с максимум 16 переходами в порядке объявления. У каждого есть `host` (SSH-псевдоним, имя или IP) и явно заданные `user`, `port`, если присутствуют |
| `localforward`, `remoteforward`, `dynamicforward` | `forward` с режимом `tcp` или `socks`, `listen` и при наличии TCP-цели `destination`. Конечная точка содержит `port` и явно заданный `host`. Явно пустой адрес сохраняется пустой строкой. |

Для `ProxyJump` поддерживаются `[user@]host[:port]`, `ssh://[user@]host[:port]` и цепочки через запятую. IPv6 в переходе записывается как `[2001:db8::1]`. В поле `host` он передаётся без скобок. `ProxyJump none` возвращает `disabled`. Именованные TCP-порты, IPv6 с зоной, URI с параметрами или percent-encoded именем пользователя и цепочки свыше 16 переходов получают `unsupported`. Некорректная форма получает `invalid`. Если переход невозможно безопасно отобразить, запись содержит только метаданные и статус для всей цепочки. [OpenSSH ssh_config(5)](https://man.openbsd.org/ssh_config#ProxyJump)

Для перенаправлений передаются поддерживаемые TCP-формы и динамический SOCKS. Unix-сокеты и формы с подстановками получают `unsupported`. `RemoteForward` допускает порт прослушивания 0. Служба сохраняет явные значения без подстановки адресов и портов по умолчанию.

Числовые идентификаторы действуют внутри одного ответа. Группы ключей и сертификатов имеют общий диапазон ID, файлы и конфигурации — отдельные диапазоны. Ребро Include нумеруется в порядке обхода, а `0` в `includeIds` означает корневой документ. Порядок сохраняет обнаружение групп, порядок конфигураций и деклараций и обход Include. Данные и их идентификаторы могут меняться между сканами.

Сканирование возвращает 200 при ошибках отдельных источников или файлов. Диагностика описывает причину, а `summary.partial` отражает наличие диагностики или неполноту результата. `truncated` сообщает об усечении Discovery, отмене или неполной выдаче DTO. `canceled` означает отмену, даже если клиент уже отключился и получить ответ не может. При `responseTruncated` отправлены только полные элементы префикса выдачи. Это может, например, оставить группу без части файлов. Бюджет JSON сканирования — 1 МиБ. Сервер кодирует по одной записи и сохраняет место для закрывающих полей.

Достигнутые пределы рекурсивного обхода каталогов-источников сообщаются диагностикой этапа `limit` с фиксированным сообщением этапа и стабильными кодами `depth_limit`, `directory_budget` и `entry_budget` для пределов одного источника и `scan_directory_budget`, `scan_entry_budget` для общего бюджета обхода сканирования. Каждый код сообщается не чаще одного раза на сканирование; наличие любой такой отметки устанавливает `summary.truncated` и `summary.partial`. Внутренние технические детали лимитов клиенту не передаются.

Пример частичного ответа:

```json
{
  "keys": [],
  "certificates": [],
  "keyFiles": [],
  "configurations": [{"id":1,"path":"/home/example/.ssh/config","sourceId":"default"}],
  "hosts": [{"configurationId":1,"line":2,"alias":"lab"}],
  "includes": [],
  "identities": [
    {"configurationId":1,"line":3,"condition":{"kind":"host","line":2},"status":"not_discovered","includeIds":[0]}
  ],
  "diagnostics": [
    {"stage":"source","code":"not_found","message":"source could not be processed","sourceId":"synthetic-id"}
  ],
  "declarations": [{"configurationId":1,"line":4,"condition":{"kind":"host","line":2},"kind":"port","status":"valid","port":2222}],
  "summary": {"filesAttempted":2,"bytesRead":38,"partial":true,"truncated":false,"canceled":false,"responseTruncated":false}
}
```

## Ошибки

Ошибки приложения используют объект `{"error":{"code":"source_not_found","message":"source not found"}}`. Клиент опирается на стабильный `code`. Ответы об ошибках содержат только публичный код и сообщение.

| HTTP | Коды |
| --- | --- |
| 400 | `invalid_json`, `invalid_source`, `invalid_preferences` |
| 401 | `authentication_required`, `invalid_launch` |
| 403 | `host_rejected`, `origin_rejected`, `csrf_rejected` |
| 404 | `source_not_found`, `route_not_found` |
| 405 | `method_not_allowed` |
| 409 | `duplicate_source`, `source_limit`, `settings_limit` |
| 413 | `request_too_large` |
| 415 | `unsupported_content_type` |
| 429 | `scan_busy`, `authorization_limit` |
| 500 | `save_failed`, `scan_failed`, `response_too_large` |

Некорректные сообщения и слишком большие заголовки могут быть отклонены самим `net/http` до маршрутизации.

## Ручная проверка в браузере

При изменении frontend сначала соберите assets по инструкции в [ARCHITECTURE.md](ARCHITECTURE.md#сборка-и-разработка-frontend). Поднимите службу с отдельным runtime и синтетической конфигурацией. Для этого в первом терминале выполните:

```sh
lab=$(mktemp -d "${XDG_RUNTIME_DIR:?}/sshscope-check.XXXXXXXX")
umask 077
mkdir -p "$lab/runtime" "$lab/xdg-config/sshscope" "$lab/fixtures"
printf 'Host audit-synthetic\n  HostName synthetic.example\n' > "$lab/fixtures/config"
printf '{"version":1,"sources":[{"id":"probe","path":"%s","kind":"directory","purpose":"all"}]}\n' \
  "$lab/fixtures" > "$lab/xdg-config/sshscope/settings.json"
go build -o "$lab/sshscope" ./cmd/sshscope
printf '%s\n' "$lab"
XDG_RUNTIME_DIR="$lab/runtime" XDG_CONFIG_HOME="$lab/xdg-config" "$lab/sshscope" serve
```

Во втором терминале подставьте выведенный путь в `lab` и выполните `XDG_RUNTIME_DIR="$lab/runtime" "$lab/sshscope" open`. Откроется Overview без fragment в адресной строке. Первое сканирование выполняется автоматически. Для проверки контракта напрямую можно выполнить в консоли вкладки:

```js
await fetch("/api/v1/scan", {
  method: "POST",
  credentials: "omit",
  redirect: "error",
  headers: {
    Authorization: "Bearer " + sessionStorage.getItem("sshscope-session"),
    "X-SSHScope-Request": "1",
    "Content-Type": "application/json"
  },
  body: "{}"
}).then(response => response.json()).then(result => result.hosts);
```

В результате ожидается псевдоним `audit-synthetic`. Обновление сохраняет вход. В независимой вкладке повторите команду CLI. Кнопка «Выйти» отзывает сессию, а перезапуск службы меняет hostname. Если браузер в песочнице не может прочитать `file:`, команда завершится с инструкцией проверить права доступа браузера. Используйте браузер, который может открыть приватный URI.
