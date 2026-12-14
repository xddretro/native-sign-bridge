# Спецификация протокола обмена Native Sign Bridge (v1.0)

## 1. Участники обмена и ограничения размера
1. `Web Page <-> Content Script`: `window.postMessage`, обязательная проверка `event.source === window` и вхождения `event.origin` в локальный `allowlist`.
2. `Content Script <-> Service Worker`: `chrome.runtime.sendMessage`.
3. `Service Worker <-> Native Host`: `chrome.runtime.sendNativeMessage` (4-байтовый префикс длины `uint32` little-endian + UTF-8 JSON).
   - Максимальный размер сообщения от нативного хоста к браузеру: **1 МБ**.
   - Максимальный размер документа для прямой передачи: **512 КБ** (в Base64). Для файлов большего размера передаётся предварительно вычисленный SHA-256 хэш либо выполняется выбор файла диалогом нативного хоста.

## 2. Формат запроса (Request Envelope)
```json
{
  "protocolVersion": "1.0",
  "requestId": "550e8400-e29b-41d4-a716-446655440000",
  "command": "LIST_CERTIFICATES | SIGN_PAYLOAD | VERIFY_SIGNATURE",
  "origin": "http://localhost:8000",
  "payload": {}
}
```

## 3. Формат ответа (Response Envelope)
```json
{
  "protocolVersion": "1.0",
  "requestId": "550e8400-e29b-41d4-a716-446655440000",
  "status": "SUCCESS | ERROR",
  "errorCode": null,
  "errorMessage": null,
  "result": {}
}
```

## 4. Коды ошибок (`errorCode`)
- `ORIGIN_NOT_ALLOWED` — домен сайта отсутствует в списке доверенных (`allowlist`).
- `INVALID_MESSAGE_FORMAT` — нарушение схемы JSON или несовместимая версия протокола.
- `PAYLOAD_TOO_LARGE` — превышен допустимый размер передаваемых данных.
- `CERTIFICATE_NOT_FOUND` — запрошенный отпечаток сертификата не найден в хранилище.
- `USER_CANCELLED` — пользователь отклонил операцию в нативном окне подтверждения.
- `AUTHENTICATION_FAILED` — неверный PIN-код (пароль) контейнера PKCS#12.
- `SIGNING_ERROR` — внутренняя криптографическая ошибка формирования CMS-подписи.