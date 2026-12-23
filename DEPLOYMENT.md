# Развёртывание CloudGrab на Ubuntu

Рабочая схема: nginx (HTTPS) → Gunicorn/Flask (systemd) → AD и публичные источники. Проверку файлов выполняет KESL на том же сервере. Для обновления существующей установки см. [обслуживание](MAINTENANCE.md).

## 1. Подготовьте сервер и параметры

- Ubuntu с systemd, Python 3.11+, nginx и OpenSSL. Например: `sudo apt install python3 python3-venv nginx openssl ca-certificates netcat-openbsd curl`.
- Установленный и лицензированный KESL с загруженными базами. Проверьте `sudo kesl-control --app-info`: компонент File Threat Protection должен быть доступен и запущен.
- IP и DNS-имя **контроллера домена**, UPN-суффикс доменных учётных записей и доверенная цепочка CA контроллера в PEM. Понадобится обычная тестовая доменная учётная запись для проверки входа.
- DNS-имя или IP **сервера CloudGrab**, которое пользователи откроют в браузере; разрешённая клиентская подсеть в CIDR; HTTPS-сертификат с этим именем или IP в SAN.
- Опционально: IP/DNS **сервера или прокси Zabbix**, порт trapper, техническое имя узла и ключ элемента данных.

| Откуда → куда | Типовой порт |
| --- | --- |
| Браузер → nginx | `443/tcp`; `80/tcp` для перенаправления на HTTPS |
| nginx → Gunicorn на этом же сервере | `127.0.0.1:8000` |
| CloudGrab → контроллер домена | `636/tcp` для LDAPS или `389/tcp` для LDAP + StartTLS |
| CloudGrab → публичные источники | `443/tcp` и `80/tcp`; также требуется DNS |
| CloudGrab → Zabbix (если включён) | `10051/tcp`, либо ваш порт trapper |

Во всех следующих примерах замените `dc.example.test`, `cloudgrab.example.test`, `zabbix.example.test` и `example.test` на значения своей инфраструктуры.

## 2. Установите приложение

Из каталога исходников:

```bash
sudo bash install.sh
```

Скрипт создаёт системную учётную запись Linux `cloudgrab`, каталог `/opt/cloudgrab` с виртуальным окружением, `/var/log/cloudgrab`, конфигурацию в `/etc/cloudgrab` и два systemd-сервиса. Сервисы ещё не запущены. Повторный запуск обновляет код и зависимости, сохраняя существующие env-файлы.

## 3. Настройте доменный вход

Получите проверенную цепочку CA у администратора AD. Если CA уже доверен системным хранилищем сервера, можно оставить `CLOUDGRAB_AD_CA_CERT=`. Если используется отдельный файл, положите его так:

```bash
sudo install -o root -g cloudgrab -m 0640 ./ad-ca-chain.pem /etc/cloudgrab/ad-ca-chain.crt
sudo -u cloudgrab test -r /etc/cloudgrab/ad-ca-chain.crt
```

Используйте сертификаты CA (с нужными промежуточными CA). Один сертификат контроллера обычно не заменяет цепочку доверия. Убедитесь, что `ad-ca-chain.pem` получен по доверенному каналу. Вместо пароля AD в `cloudgrab.env` нужен только сгенерированный установщиком `CLOUDGRAB_SECRET_KEY`.

Откройте `sudoedit /etc/cloudgrab/cloudgrab.env` и заполните:

```dotenv
CLOUDGRAB_AD_URL=ldaps://dc.example.test:636
CLOUDGRAB_AD_DOMAIN=example.test
CLOUDGRAB_AD_CA_CERT=/etc/cloudgrab/ad-ca-chain.crt
CLOUDGRAB_AD_STARTTLS=0
CLOUDGRAB_COOKIE_SECURE=1
```

- `CLOUDGRAB_AD_URL`: DNS-имя контроллера предпочтительно, если оно есть в сертификате. Если доступен только IP и его нет в SAN, подключайтесь к IP и укажите проверяемое DNS-имя сертификата через `CLOUDGRAB_AD_TLS_VALID_NAMES=dc.example.test`.
- `CLOUDGRAB_AD_DOMAIN`: суффикс после `@` в доменной учётной записи. Поддерживаются формы `demo.user`, `demo.user@example.test` и `EXAMPLE\demo.user`. Префикс в третьей форме должен совпадать с первой частью настроенного UPN-суффикса.
- Для **StartTLS** укажите `CLOUDGRAB_AD_URL=ldap://dc.example.test:389` и `CLOUDGRAB_AD_STARTTLS=1`. Незашифрованный LDAP отклоняется.

Проверьте TCP и TLS для примера LDAPS с отдельной цепочкой CA:

```bash
nc -vz dc.example.test 636
openssl s_client -connect dc.example.test:636 \
  -servername dc.example.test -verify_hostname dc.example.test \
  -CAfile /etc/cloudgrab/ad-ca-chain.crt -verify_return_error </dev/null
```

Ожидаемый результат — `Verify return code: 0 (ok)`. Для StartTLS в этой проверке используйте порт `389` и добавьте `-starttls ldap`. При подключении по IP замените адрес в `-connect`, сохранив проверяемое имя в `-servername` и `-verify_hostname`. При системном доверии опустите `-CAfile`.

## 4. Настройте HTTPS и nginx

Установите сертификат вашего CA и его приватный ключ по путям из `nginx-https.conf.example` либо укажите пути вашей установки в nginx. Для внутреннего стенда можно создать самоподписанный сертификат:

```bash
sudo bash generate_self_signed_cert.sh cloudgrab.example.test
```

Вместо `cloudgrab.example.test` передайте DNS-имя или IP, который вводят пользователи. Скрипт создаёт `/etc/nginx/ssl/cloudgrab.crt` и ключ `/etc/nginx/ssl/cloudgrab.key`. Для доверия в браузере распространите публичный `cloudgrab.crt` по правилам вашей организации; ключ остаётся на сервере. См. [перевыпуск сертификата и доверие через GPO](MAINTENANCE.md#2-обновление-https-сертификата-и-доверие-через-gpo).

Для **нового** nginx-сайта выполните:

```bash
sudo install -m 0644 nginx-https.conf.example /etc/nginx/sites-available/cloudgrab
sudoedit /etc/nginx/sites-available/cloudgrab
```

В отредактированной копии поменяйте оба `server_name` на адрес CloudGrab и замените `192.0.2.0/24` в `allow` на вашу клиентскую подсеть. Если подсетей несколько, добавьте по одной строке `allow <CIDR>;` для каждой перед `deny all;`. Убедитесь, что пути к сертификату и ключу верны. Затем включите сайт, если ссылка ещё не существует:

```bash
sudo ln -s /etc/nginx/sites-available/cloudgrab /etc/nginx/sites-enabled/cloudgrab
sudo nginx -t && sudo systemctl reload nginx
```

## 5. Опционально: настройте Zabbix

1. В Zabbix создайте узел и добавьте ему элемент типа **Zabbix trapper** с типом значения **Text**. В `Allowed hosts` укажите допустимый IP сервера CloudGrab.
2. В `sudoedit /etc/cloudgrab/cloudgrab.env` заполните:

   ```dotenv
   ZABBIX_NOTIFY=1
   ZABBIX_SERVER=zabbix.example.test
   ZABBIX_PORT=10051
   ZABBIX_HOST=cloudgrab
   ZABBIX_ITEM_KEY=cloudgrab.download.request
   ```

   `ZABBIX_HOST` — техническое имя узла в Zabbix, `ZABBIX_ITEM_KEY` — точный ключ созданного элемента. Имя самого сервера/прокси Zabbix задаётся отдельно в `ZABBIX_SERVER`.
3. Разрешите исходящее соединение CloudGrab к trapper. `notify.py` использует прямое TCP-соединение без TLS; оставьте его на доверенном сетевом пути. Данные передаются как `IP клиента | доменный логин | исходная ссылка`. Для email или другого оповещения настройте триггер и действие в Zabbix. По умолчанию интеграция отключена.

## 6. Запустите сервисы и проверьте работу

```bash
sudo systemctl enable --now cloudgrab-scan-watcher cloudgrab
sudo systemctl status cloudgrab cloudgrab-scan-watcher nginx --no-pager
sudo journalctl -u cloudgrab -u cloudgrab-scan-watcher -n 100 --no-pager
curl -I http://127.0.0.1:8000/login
```

1. Локальный `/login` должен вернуть `200`. Через браузер проверьте HTTPS без ошибок сертификата. `/` без сессии перенаправляет на форму входа.
2. Войдите тестовой учётной записью AD. Выполните запрос с доступной вам публичной ссылкой на небольшой файл. Проверьте прогресс, ZIP и `_report.json`. После выхода защищённые страницы снова должны требовать авторизацию.
3. При диагностике сначала посмотрите `sudo tail -n 50 /var/log/cloudgrab/access.log` и журнал watcher. Для проверки прав `sudo -u cloudgrab test -w /opt/cloudgrab/scan/pending` должно пройти, а `sudo -u cloudgrab test ! -w /opt/cloudgrab/scan/results` — подтвердить, что результаты недоступны приложению на запись.
4. При включённом Zabbix проверьте поступление события в **Latest data**. После изменения `cloudgrab.env` перезапустите `sudo systemctl restart cloudgrab`; после изменения `scan-watcher.env` — `sudo systemctl restart cloudgrab-scan-watcher`.
