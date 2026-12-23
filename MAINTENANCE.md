# CloudGrab: обслуживание работающей установки

Эта инструкция — для **уже установленного** CloudGrab на Ubuntu. Первичная установка описана в [DEPLOYMENT.md](DEPLOYMENT.md). Вместо `cloudgrab.example.test` и `dc.example.test` подставь реальные имена сервера CloudGrab и контроллера домена. Production работает без Docker:

```text
Windows-клиент → nginx (HTTPS) → gunicorn (cloudgrab.service, user cloudgrab)
                                  → scan/pending → cloudgrab-scan-watcher.service (root) → KESL 12.5
                                  ← scan/results (вердикт) ←
```

Вход — только через настроенный AD. Файл включается в ZIP для Windows только после успешного завершения загрузки и решения локального KESL; если watcher/KESL недоступен, файл блокируется. Парольные архивы могут пропускаться **с предупреждением** согласно действующей настройке: их внутреннее содержимое KESL не проверяет.

## 1. Где что находится и какое ПО используется

| Место | Назначение |
| --- | --- |
| `/opt/cloudgrab/*.py` | Production-код: `webapp.py` (Flask), `auth.py` (AD через ldap3), `extractor.py` (ссылки), `downloader.py` (Mail.ru/Яндекс, ZIP), `safe_http.py` (защищённые запросы), `avscan.py` (передача на проверку), `scan_watcher.py` (KESL), `notify.py` (Zabbix). Установка копирует файлы из комплекта, а не запускает их из каталога исходников. |
| `/opt/cloudgrab/.venv/` | Изолированный Python и зависимости из `requirements.txt`: Flask 3.x, requests 2.x, Gunicorn 21–23, ldap3 2.x. Системный `python3` запускает watcher. |
| `/opt/cloudgrab/scan/` | `pending/`, `staging/`, `results/` и закрытый для webapp `watcher-work/`. **Не переносить и не менять права `results/` в пользу webapp.** |
| `/etc/cloudgrab/cloudgrab.env` | Секрет приложения, параметры AD, HTTPS-cookie, Zabbix; `root:root 0600`. |
| `/etc/cloudgrab/scan-watcher.env` | Параметры watcher/KESL; `root:root 0600`. |
| `/etc/cloudgrab/ad-ca-chain.crt` | Доверенный CA контроллера домена; `root:cloudgrab 0640`, читается приложением. |
| `/etc/nginx/ssl/cloudgrab.crt`, `cloudgrab.key` | Публичный HTTPS-сертификат CloudGrab и **секретный** ключ; `0644` и `0600`. |
| `/etc/nginx/sites-available/cloudgrab` | Рабочий nginx-site (проверь фактическое имя через `nginx -T`); шаблон — `nginx-https.conf.example`. |
| `/etc/systemd/system/cloudgrab.service`, `cloudgrab-scan-watcher.service` | Сервисы; Gunicorn слушает только `127.0.0.1:8000`, один worker и 8 threads (прогресс задач хранится в памяти). |
| `/var/log/cloudgrab/access.log`, `journalctl -u ...` | Журнал событий и журналы двух сервисов; nginx пишет по настройкам своей установки, обычно в `/var/log/nginx/`. |

На хосте нужны Ubuntu, nginx, systemd, Python 3 + `python3-venv`, OpenSSL и **уже работающий** KESL 12.5 (`kesl-control`). Docker-файлы в комплекте — только для тестов. `install.sh` ставит Python-зависимости через pip; доступ к репозиторию пакетов нужен при обновлении venv. Установленный набор и версии:

```bash
/opt/cloudgrab/.venv/bin/python -m pip list
systemctl status cloudgrab cloudgrab-scan-watcher nginx --no-pager
kesl-control --app-info
```

При обслуживании CloudGrab сохраняй настройки системы и установленный KESL. Срок действия лицензии проверь через `kesl-control --app-info`.

## 2. Обновление HTTPS-сертификата и доверие через GPO

Это **сертификат веб-сервера CloudGrab**, не CA контроллера домена. На сервере (из каталога комплекта, где находится `generate_self_signed_cert.sh`):

```bash
sudo openssl x509 -in /etc/nginx/ssl/cloudgrab.crt \
  -noout -dates -ext subjectAltName -fingerprint -sha256
sudo bash generate_self_signed_cert.sh cloudgrab.example.test
sudo openssl x509 -in /etc/nginx/ssl/cloudgrab.crt \
  -noout -dates -ext subjectAltName -fingerprint -sha256
sudo nginx -t
sudo systemctl reload nginx
openssl s_client -connect cloudgrab.example.test:443 -servername cloudgrab.example.test \
  -showcerts </dev/null 2>/dev/null | openssl x509 \
  -noout -dates -ext subjectAltName -fingerprint -sha256
```

Сверь отпечаток установленного файла с сертификатом, реально выдаваемым nginx. Скрипт создаёт самоподписанный сертификат на **365 дней** с указанным DNS-именем или IP в SAN и перед заменой сохраняет старые CRT и key в `/etc/nginx/ssl/backup/` (`root`-only). Если `nginx -t` не прошёл, **не перезагружай nginx**: выясни ошибку и при необходимости восстанови **оба** файла старой пары из backup с исходными правами, затем повтори `nginx -t` и reload. Если адрес или имя браузера меняется, сертификат, SAN и `server_name` nginx должны совпадать с новым адресом.

После **каждого** перевыпуска меняется публичный сертификат и его отпечаток. Передай администратору AD **только** `/etc/nginx/ssl/cloudgrab.crt` по защищённому каналу, сверив SHA-256 отпечаток. В Group Policy Management создать/обновить GPO для **компьютеров**, которым нужен доступ (привязать к их OU; убедиться в применимости security filtering):

`Computer Configuration → Policies → Windows Settings → Security Settings → Public Key Policies → Trusted Root Certification Authorities → Import`.

Импортировать новый `cloudgrab.crt`, применить политику на клиенте (`gpupdate /force`, затем при необходимости переподключиться/перезапустить браузер), проверить `gpresult /r /scope computer`, наличие сертификата в `certlm.msc` → Trusted Root Certification Authorities и открытие рабочего HTTPS-адреса **без предупреждения**. Удалять прежний доверенный сертификат из GPO следует лишь после подтверждения перехода клиентов на новый (проверить его отпечаток). **Никогда не передавать клиентам `cloudgrab.key` или backup приватных ключей.** Не отключать проверку HTTPS в браузере и не переходить на HTTP: через форму передаются доменные пароли. В `/etc/cloudgrab/cloudgrab.env` оставлять `CLOUDGRAB_COOKIE_SECURE=1`.

nginx-site должен указывать на `/etc/nginx/ssl/cloudgrab.crt` и `.key`, переадресовывать порт 80 на 443, проксировать на `127.0.0.1:8000` и ограничивать клиентские сети. После **изменения конфига** также проверять `sudo nginx -t` перед `sudo systemctl reload nginx`; примеры в `nginx-https.conf.example`. Для простой замены сертификата `cloudgrab` перезапускать не нужно.

## 3. Отдельно: доверие к контроллеру домена для AD-входа

`/etc/cloudgrab/ad-ca-chain.crt` — отдельная цепочка доверенного CA, выдавшего сертификат контроллера домена. Пример параметров в `/etc/cloudgrab/cloudgrab.env`:

```dotenv
CLOUDGRAB_AD_URL=ldaps://dc.example.test:636
CLOUDGRAB_AD_DOMAIN=example.test
CLOUDGRAB_AD_CA_CERT=/etc/cloudgrab/ad-ca-chain.crt
```

При плановой замене сертификата DC заранее получи новый CA/цепочку от AD-администратора и сверь отпечаток по независимому каналу. Проверь доступность и цепочку, не выводя паролей:

```bash
nc -vz dc.example.test 636
sudo -u cloudgrab test -r /etc/cloudgrab/ad-ca-chain.crt
openssl s_client -connect dc.example.test:636 -servername dc.example.test \
  -CAfile /etc/cloudgrab/ad-ca-chain.crt \
  -verify_hostname dc.example.test -verify_return_error </dev/null
```

Ожидается `Verify return code: 0 (ok)`. После замены CA или прав на него перезапусти `sudo systemctl restart cloudgrab` и проверь вход доменной учётной записью через HTTPS. Если имя DC изменилось, обнови проверяемое TLS-имя; IP и имя в сертификате не следует путать. Подробности экспорта CA и LDAPS/StartTLS — в `DEPLOYMENT.md`, раздел «Настройка AD». **Не отключать** проверку цепочки/имени TLS и не хранить пароль AD в env или журнале. При недоступном AD локального обходного входа нет.

## 4. Резервное копирование, обновление и проверка

Перед изменением сделай отдельный защищённый backup **production-сервера**: `/opt/cloudgrab` (включая venv и состояние `scan/` по принятой политике хранения), `/etc/cloudgrab`, nginx-site и `/etc/nginx/ssl/` (с приватными ключами), systemd units, необходимые логи. Храни архив только в доступном администраторам месте с ограниченными правами и проверяй `tar -tzf` и `sha256sum`. В нём могут быть секреты, файлы пользователей, URL с токенами: не отправляй его в чат или на рабочие станции. Для восстановления не заменяй KESL/системные компоненты «бэкапом CloudGrab».

Обновление кода делай из проверенного комплекта, предварительно проверив изменения и сделав backup. `install.sh` копирует файлы приложения в `/opt/cloudgrab`, обновляет venv и оба unit-файла, **не перезаписывает существующий** `/etc/cloudgrab/cloudgrab.env`; новые параметры из шаблона переноси вручную. nginx-сайт и сертификаты устанавливаются отдельно.

```bash
sudo bash install.sh
sudo systemctl restart cloudgrab cloudgrab-scan-watcher
sudo systemctl status cloudgrab cloudgrab-scan-watcher --no-pager
sudo journalctl -u cloudgrab -u cloudgrab-scan-watcher -n 100 --no-pager
sudo nginx -t
kesl-control --app-info
```

Не обновляй во время скачивания без предупреждения пользователей: задачи и прогресс Gunicorn хранятся в памяти и при рестарте теряются. Не меняй один worker на несколько. После обновления проверь вход по AD, одну известную публичную ссылку каждого источника, содержимое ZIP и `_report.json`, событие о проверке KESL, а также запрет выдачи файла при ошибке AV. Парольные архивы — отдельный принятый риск, а не «прошли полное сканирование».

Для проверки исходников *перед переносом* в тестовом venv из каталога комплекта:

```bash
.venv/bin/python -m unittest discover -s tests -t . -v
bash -n install.sh
bash -n generate_self_signed_cert.sh
sh -n entrypoint.sh
```

## 5. Если Mail.ru или Яндекс перестали скачиваться

1. Отдели проблему сервиса от проблемы внешнего API: вход по AD, `systemctl status`, `journalctl`, `_report.json`, `kesl-control --app-info`. Если KESL недоступен, **не обходи** сканирование и не выдавай файл из временного каталога. При 401/403/404/429, пустом списке или ошибке TLS зафиксируй источник, время, HTTP-статус и этап (публичная страница → API → CDN → AV). Публичную ссылку проверь вручную в браузере; просроченная/закрытая ссылка — не изменение API.
2. Проверь DNS, доступ к внешним HTTPS 443, TLS и системное время на CloudGrab. `safe_http.py` разрешает публичные HTTP(S) 80/443 и проверяет DNS/редиректы/адрес подключения; прокси окружения отключены. **Не отключай TLS или SSRF-проверку**, не разрешай запросы к приватным адресам «ради диагностики». `429` и `5xx` могут быть временными — смотри retry и ограничения удалённого сервиса.
3. Mail.ru public: в `downloader.py` используются публичная страница, `weblink_get` и `/api/v2/folder`, затем публичный CDN. Mail.ru Stock: metadata страницы (`dispatcher.stock.url`, `folder.list`, `dwl_token`) и CDN `/stock/get/<dwl_token>/<filename>` без query. Яндекс: `https://cloud-api.yandex.net/v1/disk/public/resources/download` (прямой `href`) и `/v1/disk/public/resources` (имя файла). Сравни **структуру** ответа API/запроса с текущими парсерами, не фиксируя временные токены в документации.
4. Диагностические `diagnose_mailru.py` и `diagnose_stock.py` лежат в *комплекте исходников*, но `install.sh` **не копирует** их в `/opt/cloudgrab`. Для запуска скопируй только нужный файл в `/opt/cloudgrab/` (`root:cloudgrab 0640`) или запусти из доступного `cloudgrab` каталога с установленным venv. Например, после копирования:

```bash
sudo -u cloudgrab /opt/cloudgrab/.venv/bin/python \
  /opt/cloudgrab/diagnose_mailru.py 'https://cloud.mail.ru/public/<id>/<id>'
sudo -u cloudgrab /opt/cloudgrab/.venv/bin/python \
  /opt/cloudgrab/diagnose_stock.py 'https://cloud.mail.ru/stock/<id>'
```

Они делают потоковые запросы и не скачивают тело успешного файла; Stock читает не более 512 байт **ошибочного** ответа. **Не публикуй вывод без проверки:** Mail.ru public-диагностика может напечатать подписанный токен в URL-path; public URL, имена файлов, CDN-path, HAR, Cookie и Authorization также могут быть чувствительными. Передавай другим только обезличенные статус, host, структуру path, имена полей JSON; полный HAR держи вне проекта, архивов и журналов.

Если внешний API действительно изменился, исправляй только нужный резолвер в `downloader.py` (а при изменении сетевого протокола — согласованно `safe_http.py`), добавь регрессионный тест с обезличенным образцом, прогони тесты и выложи файлы с правами `root:cloudgrab 0640`, затем перезапусти `cloudgrab`. Для проверки скачай файл через интерфейс и убедись, что он включён в ZIP **только после KESL**. Не подменяй AV-вердикт меткой Mail.ru `virus_scan=pass`.
