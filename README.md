# Native Sign Bridge

Учебный прототип программного комплекса для локального подписания и проверки электронных документов из веб-браузера через механизм **Chromium Native Messaging (Manifest V3)** в ОС Windows.

> Примечание: программный комплекс является учебным прототипом электронной подписи, не является сертифицированным СКЗИ и не формирует квалифицированную электронную подпись по 63-ФЗ.

## Структура репозитория

- `native_host/` — локальный Python-хост (`stdio`-транспорт с 4-байтовым префиксом длины, чтение контейнеров PKCS#12, формирование и проверка откреплённой подписи CMS/PKCS#7, окно подтверждения на `tkinter` и аудит-лог).
- `extension/` — браузерное расширение Chromium (Manifest V3): `service_worker`, `content_script` и всплывающее окно управления списком доверенных сайтов (`allowlist` в `chrome.storage.local`).
- `client_sdk/` — клиентская JavaScript-библиотека (обёртка над `window.postMessage` с поддержкой расчёта SHA-256 через Web Crypto API для файлов свыше 512 КБ).
- `demo_site/` — демонстрационное веб-приложение для выбора сертификата, подписания текста/файлов, выгрузки `.p7s` и проверки подписи.
- `installers/` — скрипты регистрации и удаления манифеста нативного хоста в реестре Windows (`HKEY_CURRENT_USER`).
- `tools/` — утилита генерации тестового корневого УЦ и ключевых контейнеров PKCS#12 (RSA-2048 и ECDSA P-256).
- `tests/` — модульные, интеграционные и негативные тесты серверной части (`pytest`).
- `docs/` — спецификация протокола обмена JSON-сообщениями.

## Требования к окружению

- ОС Windows 10 / 11 (x64);
- Python 3.11 или новее;
- Браузер на базе Chromium (Google Chrome или Microsoft Edge).

## Установка и запуск

1. **Создайте виртуальное окружение и установите зависимости:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r native_host/requirements.txt
   ```

2. **Сгенерируйте тестовые контейнеры PKCS#12 (тестовый PIN-код: `1234`):**
   ```powershell
   python tools/generate_test_certificates.py
   ```

3. **Установите браузерное расширение:**
   - Откройте в браузере страницу `chrome://extensions` (или `edge://extensions`) и включите **«Режим разработчика»**.
   - Нажмите **«Загрузить распакованное расширение»** и укажите папку `extension/` данного репозитория.
   - Скопируйте 32-символьный идентификатор (**ID**) установленного расширения.

4. **Зарегистрируйте нативный хост в реестре Windows (`HKCU`):**
   ```powershell
   python installers/install_windows.py --extension-id <ID_РАСШИРЕНИЯ>
   ```

5. **Запустите локальный HTTP-сервер из корня проекта:**
   ```powershell
   python -m http.server 8000
   ```
   Откройте в браузере демонстрационный стенд: `http://localhost:8000/demo_site/`.

## Тестирование и проверка совместимости с OpenSSL

Запуск набора модульных и негативных автотестов:
```powershell
python -m pytest -v
```

Проверка скачанного со стенда файла откреплённой подписи `.p7s` утилитой OpenSSL (на примере `openssl.exe` из состава Git for Windows):
```powershell
& "C:\Program Files\Git\usr\bin\openssl.exe" cms -verify -binary -inform DER -in "$HOME\Downloads\contract_42.txt.p7s" -content "contract_42.txt" -CAfile "certificates\demo_root_ca.pem" -out "$env:TEMP\openssl_verified.tmp"
```

## Удаление регистрации нативного хоста

Для очистки веток реестра `HKCU` и удаления локального манифеста хоста выполните:
```powershell
python installers/uninstall_windows.py
```