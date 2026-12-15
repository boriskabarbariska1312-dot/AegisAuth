# REST API AegisAuthServer

Базовый путь `https://<IPv4>:<порт>/api`. Все пути в таблице указаны
относительно него. Проверка доступности на локальном ноутбуке

```bash
curl --noproxy '*' --cacert "${XDG_CONFIG_HOME:-$HOME/.config}/AegisAuthServer/tls/ca.crt" \
  https://127.0.0.1:8443/api/health
```

Для каждого запроса нужен Host настроенного приложения. Для HTTPS на порту
443 порт в Host и Origin опускается. Если Origin присутствует, он обязан
точно совпасть с HTTPS-источником приложения. Для POST обязательны Origin,
`X-AegisAuth: 1`, `Content-Type: application/json` и JSON-объект до 8192 байт.
У POST нет параметров в URL, у GET нет тела. Браузер формирует Host,
Origin и Cookie сам. CORS не разрешён. Заголовки прокси не используются.

Успех без данных возвращает `{"ok":true}`. Время — целые секунды Unix.
После входа сервер устанавливает cookie `__Host-AA` с Secure, HttpOnly,
SameSite=Strict, Path=/ без Domain. В JSON токена нет. После выхода,
смены пароля и активации браузер получает команду удалить cookie.
Повторный вход в том же браузере заменяет текущую сессию.

## Маршруты

| Метод и путь | Доступ | Поля запроса | Успешный ответ |
|---|---|---|---|
| GET /health | открытый | — | 200, ok |
| POST /register | открытый | username, password | 202, ok для нового и занятого логина |
| POST /login | открытый | username, password | 200, ok и Set-Cookie |
| POST /logout | любая сессия | {} | 200, ok |
| GET /me | любая сессия | — | 200, username, role, created |
| POST /password | любая сессия | password, newPassword | 200, ok и отзыв всех сессий аккаунта |
| GET /history | любая сессия | выборка | 200, собственные at, result |
| GET /overview | admin, owner | — | 200, users, disabled, locked, successes, failures |
| GET /users | admin, owner | выборка | 200, username, role, state, created |
| GET /audit | admin, owner | выборка | 200, at, event, actor, target |
| POST /users/disable | admin, owner | username | 200, ok |
| POST /users/enable | admin, owner | username | 200, ok |
| POST /users/delete | admin, owner | username | 200, ok |
| POST /users/demote | owner | username действующего или отключённого admin | 200, ok |
| POST /invitations/create | owner | username пользователя, password владельца | 201, key и expires, ключ виден один раз |
| GET /invitations | owner | выборка | 200, username, created, expires, state |
| POST /invitations/revoke | owner | username | 200, ok |
| POST /invitations/activate | user | key | 200, ok и отзыв всех сессий аккаунта |
| POST /export/history | любая сессия | format и выборка | 200, файл собственной истории |
| POST /export/users | admin, owner | format и выборка | 200, файл пользователей |
| POST /export/audit | admin, owner | format и выборка | 200, файл аудита |

Все поля POST строковые. Роль берётся из базы. Администратор управляет
только user, владелец также управляет admin. Веб-операций создания,
отключения, удаления и изменения роли владельца нет. Для одного пользователя
одновременно действует одно приглашение. Возможные состояния — pending,
used, revoked, expired. Активация требует входа под именем получателя.

## Таблицы и файлы

GET списка возвращает объект с массивом rows и признаком more. Пример
`GET /api/users?q=Demo&filter=Активен&sort=username&order=asc&page=1`
(в URL используйте процентное кодирование UTF-8). Пример структуры ответа

```json
{"rows":[{"username":"Demo","role":"user","state":"Активен","created":1700000000}],"more":false}
```

- q ищет подстроку по видимым полям, включая числовое время. В SQLite
  lower без расширений приводит к нижнему регистру только ASCII.
- filter задаёт точное значение result для истории, event для аудита,
  state для пользователей и приглашений. Для истории доступны «Успех»
  и «Отказ», для записей — «Активен», «Отключён» и «Блокировка».
- sort — имя поля из ответа соответствующего списка, по умолчанию первое.
  order — asc или desc, по умолчанию desc. page — число от 1 до 1 000 000,
  выдаётся до 25 строк. Строковые параметры ограничены 80 единицами UTF-16.
- В экспорт передайте тот же набор условий в JSON без page, например
  `{"format":"csv","sort":"username","order":"asc"}`. Доступны csv и json.
  Файл отдаётся как attachment в UTF-8. CSV содержит заголовок, JSON —
  массив строк-объектов. Свыше 10 000 совпадений сервер просит сузить выборку.

## Отказы

Ошибки приложения содержат поле error с русским сообщением. Код 400 означает
ошибку ввода или недействительное приглашение, 401 — отказ во входе либо
недействительную сессию, 403 — отказ доступа или проверку источника,
404 — отсутствие ресурса, 405 — неверный метод, 409 — конфликт состояния,
413 — слишком большое тело, 415 — неверный тип данных, 422 — слишком большой
отчёт, 429 — превышение квоты, 500 — внутренняя ошибка, 503 — очередь заполнена.
Ошибки TLS, превышение транспортных ограничений и ранние отказы Qt могут
привести к разрыву соединения или ответу без JSON. Подробные лимиты
приведены в [модели угроз](THREAT_MODEL.md).
