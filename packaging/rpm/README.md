# RPM SSHScope для Fedora

Пакет версии 0.1.2 предназначен для прямой установки через DNF. Поддерживаемые
архитектуры — `x86_64` и `aarch64`.

## Выпуск

Проект распространяется по MIT. RPM содержит `LICENSE` и
`THIRD_PARTY_NOTICES`. Поле `License` в RPM отражает также лицензии
встроенных Go- и frontend-компонентов.

Для сборки приложения нужны Go 1.27.4, Node.js 22.12+ на ветке 22 либо 24+
и npm. На Fedora для упаковки установите `rpm-build`, `redhat-rpm-config`,
`systemd-rpm-macros`, `desktop-file-utils`, `binutils`, `tar` и `gzip`.
Для дополнительной проверки установите `rpmlint`, `cpio` и `file`.

Из корня репозитория соберите независимые release-бинарники:

```sh
./scripts/build-release.sh 0.1.2 x86_64 dist/release/x86_64
./scripts/build-release.sh 0.1.2 aarch64 dist/release/aarch64
```

Скрипт устанавливает зависимости по `package-lock.json`, собирает Vite frontend
и встраивает его в Go-бинарник. Go использует `go.mod`, `go.sum` и сборку
с `-mod=readonly`. Версию передаёт Go linker flag. Бинарники Linux собираются
с `CGO_ENABLED=0` для amd64 v1 и arm64 v8.0. Для ARM64 достаточно выполнить
сборку на x86_64. Проверка запуска требует ARM64 или эмуляции.

Упакуйте бинарники, собранные в предыдущем шаге:

```sh
./packaging/rpm/build.sh x86_64 dist/release/x86_64/sshscope dist/rpmbuild
./packaging/rpm/build.sh aarch64 dist/release/aarch64/sshscope dist/rpmbuild
```

Скрипт проверяет архитектуру и статическую компоновку ELF. Упаковка берёт
только готовый бинарник, документацию и оригинальные ресурсы. `rpmbuild`
работает без сети и не вызывает npm или Go. Git задаёт начальное значение
`SOURCE_DATE_EPOCH`, его также можно передать явно. Для воспроизведения сравнивайте
сборки из одинаковых исходников и с одинаковыми версиями инструментов.
Для тестовой транзакции обновления можно повторить упаковку с
`SSHSCOPE_RPM_RELEASE=2` и прежним бинарником.

Готовый пакет находится в `dist/rpmbuild/RPMS/<arch>/`. На Fedora 45 имя
выпускного пакета имеет вид `sshscope-0.1.2-1.fc45.x86_64.rpm` либо
`sshscope-0.1.2-1.fc45.aarch64.rpm`.

## Проверка

```sh
rpm_file=dist/rpmbuild/RPMS/x86_64/sshscope-0.1.2-1.fc45.x86_64.rpm
rpmlint "$rpm_file"
rpm -qpl "$rpm_file"
rpm -qpR "$rpm_file"
rpm -qpi "$rpm_file"
rpm -qp --scripts "$rpm_file"
payload=$(mktemp -d)
rpm2cpio "$rpm_file" | (cd "$payload" && cpio -idm --quiet)
file "$payload/usr/bin/sshscope"
desktop-file-validate "$payload/usr/share/applications/sshscope.desktop"
```

Используйте имя соответствующего RPM. `rpmlint` сообщает о статической
компоновке и может рекомендовать PIE и man-страницу. Валидатор ярлыка может
выдать подсказку о двух категориях.
В изолированной Fedora после установки выполните
`systemd-analyze --user verify sshscope.service` и
`systemctl --user show sshscope.service -p FragmentPath -p ExecStart`.
Для функциональной проверки нужны обычный пользователь, systemd user manager,
браузер и временные синтетические настройки. Распаковка или транзакция RPM
без менеджера пользователя проверяет только установленные файлы и scriptlets.

## Жизненный цикл пакета

Пакет ставит единственный бинарник в `/usr/bin`, пользовательский unit в
`/usr/lib/systemd/user`, ярлык в `/usr/share/applications` и SVG в
`/usr/share/icons/hicolor/scalable/apps`. Unit и ярлык используют абсолютный
путь к бинарнику. `xdg-utils` нужен для `xdg-open`, systemd — для управления
пользовательской службой, а `hicolor-icon-theme` — для поиска иконки. Нужны
рабочий браузер по умолчанию, локальный Linux с `openat2` и пользовательская
сессия systemd. Go, Node.js и npm нужны
только при сборке.

При первой установке RPM применяет пользовательскую preset-политику Fedora
(по умолчанию этот unit выключен). На обновлении стандартный макрос systemd
запрашивает перезапуск активных экземпляров. При удалении стандартный макрос
останавливает и отключает одноимённый unit в работающих пользовательских
менеджерах. Эти действия распространяются по имени unit, поэтому локальные
установки следует убрать перед миграцией. При переустановке ручной автозапуск
может понадобиться заново. Установка приложения не меняет настройки lingering
и не создаёт системного пользователя. [Макросы systemd](https://github.com/systemd/systemd/blob/main/src/rpm/macros.systemd.in)

Для установки и обновления используйте `dnf install ./sshscope-….rpm` и
`dnf upgrade ./sshscope-….rpm` с правами администратора. Перед удалением
выполните `systemctl --user disable --now sshscope.service` в своём сеансе
и `dnf remove sshscope` с правами администратора. При необходимости
после обновления каждый пользователь может выполнить:

```sh
systemctl --user daemon-reload
systemctl --user try-restart sshscope.service
/usr/bin/sshscope open
journalctl --user -u sshscope.service
```

Для процесса, запущенного вручную через `sshscope serve`, завершите его
через Ctrl+C в исходном терминале или SIGTERM для известного PID процесса.
Это позволяет завершить прежний экземпляр и освободить порт после удаления
или обновления RPM.

При переходе с локальной установки сначала выполните
`./scripts/local-install.sh uninstall` с теми же XDG-путями, затем установите
RPM. Если установщик сообщил о конфликте, отдельно проверьте пути локального
бинарника, unit и ярлыка. Вендорский RPM не удаляет локальные копии. Локальный
unit и desktop entry с тем же именем имеют приоритет, а приоритет бинарника
зависит от PATH. Проверяйте через `type -a sshscope` и
`systemctl --user show sshscope.service -p FragmentPath -p ExecStart`.
Настройки XDG и SSH-файлы сохраняются после каждой операции.

Все пользователи делят loopback-порт 8484 в одном сетевом пространстве.
Пока одна служба его удерживает, другой пользователь не сможет запустить
свой экземпляр на этом порту. Для разблокировки первый пользователь
останавливает свою службу. Управляющие сокеты и сессии остаются раздельными.
