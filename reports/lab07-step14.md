## 14. Сравнительная таблица находок SAST и SCA

После исправлений Semgrep проверил `vulnerable-app/app.py` и `vulnerable-app/config.yaml`: **0 находок, 0 ошибок**. Checkov проверил один Dockerfile: **70 проверок прошли, 0 нарушений, 0 пропусков, 0 ошибок разбора**. В финале остались только находки OWASP Dependency-Check: **78 в CLI и 63 в Maven**.

| Инструмент | Тип | До → после | Что изменилось |
| --- | --- | ---: | --- |
| Semgrep | SAST | 5 → 0 | Исправлены пять мест в `app.py`. В финальной проверке использовались и правила курса, и правило из пункта 12. |
| Checkov | SAST (Dockerfile) | 2 → 0 | Добавлены проверка работоспособности и запуск от непривилегированного пользователя. |
| OWASP DC CLI | SCA | 79 → 78 | Исключена одна ошибочная пара «JAR — CVE». Версии зависимостей в этом шаге не обновлялись. |
| OWASP DC Maven | SCA | 63 → 63 | Проверялись Java-зависимости. Исключение CLI к Maven-отчёту не применялось. |
| Gitleaks | Secret Detection | нет данных | Отчёт по истории Git ещё не приложен. Это не означает «0 находок». |

### Код и Dockerfile

| Инструмент | Тип | Что найдено до исправления | Severity | TP / FP и обоснование | Статус |
| --- | --- | --- | --- | --- | --- |
| Semgrep | SAST | `py-info-version-disclosure`, `app.py:26` — публичный ответ содержал версию приложения. | Low | TP: номер версии был виден любому посетителю. | Fixed — номер убран из ответа. |
| Semgrep | SAST | `py-os-system-rce`, `app.py:52` — параметр `host` попадал в команду для `os.system()`. | Critical | TP: оболочка разбирала введённый пользователем текст как часть команды. | Fixed — вместо команды выполняется TCP-проверка локального сервиса. |
| Semgrep | SAST | `py-arbitrary-file-read`, `app.py:68` — маршрут `/read` передавал пользовательский путь в `open()`. | Critical | TP: клиент мог выбирать файл в пределах прав процесса. | Fixed — принимаются только имена публичных документов. |
| Semgrep | SAST | `py-unsafe-pickle-deserialization`, `app.py:79` — `pickle.loads()` получал данные запроса. | Critical | TP: при восстановлении объекта могут вызываться функции, хотя клиенту нужно передать только данные. | Fixed — вместо pickle принимается JSON с проверкой полей. |
| Semgrep | SAST | `py-eval-user-input`, `app.py:88` — калькулятор передавал ввод в `eval()`. | High | TP: сервер вычислял выражения Python, а не только арифметику. | Fixed — два целых числа и одна из четырёх разрешённых операций. |
| Checkov | SAST | `CKV_DOCKER_2` — в Dockerfile не было `HEALTHCHECK`. | Low¹ | TP: работающий процесс не гарантировал, что приложение принимает соединения. | Fixed — добавлена проверка порта 8080. |
| Checkov | SAST | `CKV_DOCKER_3` — приложение запускалось без директивы `USER`. | Medium¹ | TP: в исходном образе процесс получал права root внутри контейнера, хотя они ему не нужны. | Fixed — создан и выбран отдельный пользователь `app`. |
| Gitleaks | Secret Detection | Нет отчёта, по которому можно указать конкретный файл, строку и правило. | — | Не оценивалось. Пример пароля для теста Semgrep — не находка Gitleaks. | — |

¹ У Checkov статус обеих исходных проверок — `FAILED`, а поле `severity` пустое. В объединённом отчёте оно отображается как `UNKNOWN`. Low и Medium — оценки для этой таблицы, а не оценки Checkov.

### Зависимости

В исходном CLI-отчёте **79 пар «пакет — CVE» и 77 разных CVE**. Ниже каждая пара указана один раз. Если та же находка есть и в CLI, и в Maven, в первой колонке отмечены оба запуска. Severity и баллы взяты из отчёта этой лабораторной, ссылки ведут к описаниям CVE.

**TP** для зависимости означает совпадение компонента и уязвимой версии, а не доказательство эксплуатации из Flask-приложения. Для спорных совпадений указано, чего не хватает для окончательного вывода. **Accepted** означает, что запись оставлена в учебном отчёте без обновления или исключения, а не что риск допустим для рабочего сервиса. **Excluded** означает фактически настроенное исключение.

#### pyyaml 5.3.1

| Инструмент | Тип | CVE и краткое описание | Severity (CVSS) | TP / FP и обоснование | Статус |
| --- | --- | --- | --- | --- | --- |
| OWASP DC CLI | SCA | [CVE-2020-14343](https://advisories.gitlab.com/pypi/pyyaml/CVE-2020-14343/) — FullLoader может выполнить код при загрузке YAML из недоверенного источника. | Critical (9.8) | TP по версии: 5.3.1 входит в диапазон ≥ 5.1, < 5.4. | Accepted |

#### certifi 2018.4.16

| Инструмент | Тип | CVE и краткое описание | Severity (CVSS) | TP / FP и обоснование | Статус |
| --- | --- | --- | --- | --- | --- |
| OWASP DC CLI | SCA | [CVE-2023-37920](https://advisories.gitlab.com/pypi/certifi/CVE-2023-37920/) — В наборе доверенных корневых сертификатов остаются отозванные из доверия корни e-Tugra. | Critical (9.8) | TP по версии: 2018.4.16 входит в диапазон ≥ 2015.4.28, < 2023.7.22. | Accepted |
| OWASP DC CLI | SCA | [CVE-2022-23491](https://advisories.gitlab.com/pypi/certifi/CVE-2022-23491/) — В хранилище по-прежнему доверены корневые сертификаты TrustCor, от которых отказались поставщики браузеров. | High (7.5) | TP по версии: 2018.4.16 входит в диапазон ≥ 2017.11.5, < 2022.12.7. | Accepted |

#### commons-httpclient 3.1

| Инструмент | Тип | CVE и краткое описание | Severity (CVSS) | TP / FP и обоснование | Статус |
| --- | --- | --- | --- | --- | --- |
| OWASP DC CLI + Maven | SCA | [CVE-2012-5783](https://advisories.gitlab.com/maven/commons-httpclient/commons-httpclient/CVE-2012-5783/) — При HTTPS-подключении клиент не сверяет имя сервера с именем в сертификате. Возможна подмена сервера. | Medium (5.8) | TP по версии: в базе указана именно 3.1. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-13956](https://github.com/advisories/GHSA-7r82-7xv7-xcpj) — Из-за неверного разбора адреса запрос может уйти не на тот хост. | Medium (5.3) | Вероятный FP: бюллетень относится к HttpComponents HttpClient, а в отчёте другой Maven-артефакт — Commons HttpClient 3.1. | Accepted |

#### groovy-all 2.1.6

| Инструмент | Тип | CVE и краткое описание | Severity (CVSS) | TP / FP и обоснование | Статус |
| --- | --- | --- | --- | --- | --- |
| OWASP DC CLI + Maven | SCA | [CVE-2015-3253](https://advisories.gitlab.com/maven/org.codehaus.groovy/groovy-all/CVE-2015-3253/) — При чтении недоверенных сериализованных объектов Groovy допускает выполнение кода или отказ в обслуживании. | Critical (9.8) | TP по версии: в базе указана именно 2.1.6. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2016-6814](https://advisories.gitlab.com/maven/org.codehaus.groovy/groovy-all/CVE-2016-6814/) — Неполное исправление десериализации оставляет возможность выполнения кода при использовании стандартной Java-сериализации. | Critical (9.8) | TP по версии: 2.1.6 входит в диапазон ≥ 1.7.0, ≤ 2.4.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-17521](https://advisories.gitlab.com/maven/org.codehaus.groovy/groovy-all/CVE-2020-17521/) — Временный каталог может быть доступен другим локальным пользователям, что ставит под угрозу данные в нём. | Medium (5.5) | TP по версии: 2.1.6 входит в диапазон ≥ 2.0.0, ≤ 2.4.20. | Accepted |

#### jackson-annotations 2.4.0

| Инструмент | Тип | CVE и краткое описание | Severity (CVSS) | TP / FP и обоснование | Статус |
| --- | --- | --- | --- | --- | --- |
| OWASP DC CLI + Maven | SCA | [CVE-2018-1000873](https://github.com/advisories/GHSA-h4x4-5qp2-wp46) — Обработка слишком большого значения наносекунд может вызвать отказ в обслуживании. | Medium (6.5) | FP: уязвимые классы находятся в jackson-datatype-jsr310, а не в данном JAR. | Accepted |

#### jackson-core 2.4.6

| Инструмент | Тип | CVE и краткое описание | Severity (CVSS) | TP / FP и обоснование | Статус |
| --- | --- | --- | --- | --- | --- |
| OWASP DC CLI + Maven | SCA | [CVE-2018-1000873](https://github.com/advisories/GHSA-h4x4-5qp2-wp46) — Обработка слишком большого значения наносекунд может вызвать отказ в обслуживании. | Medium (6.5) | FP: уязвимые классы находятся в jackson-datatype-jsr310, а не в данном JAR. | Accepted |

#### jackson-databind 2.4.6

| Инструмент | Тип | CVE и краткое описание | Severity (CVSS) | TP / FP и обоснование | Статус |
| --- | --- | --- | --- | --- | --- |
| OWASP DC CLI + Maven | SCA | [CVE-2017-15095](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2017-15095/) — Неполный список запрещённых типов позволяет выполнять код при чтении недоверенного JSON. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.2. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2017-17485](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2017-17485/) — В присутствии библиотек Spring прежний запрет опасных типов не предотвращает выполнение кода. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2017-7525](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2017-7525/) — ObjectMapper может создать опасный объект при разборе JSON с указанием типа. Возможен запуск кода. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон < 2.6.7.1. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2018-11307](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2018-11307/) — При включённом выборе типа из JSON связка с iBatis позволяет раскрыть содержимое файлов. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2018-14718](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2018-14718/) — Классы slf4j-ext не блокируются при выборе типа из JSON. Возможно выполнение кода. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2018-14719](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2018-14719/) — Не блокируются классы BlazeDS при полиморфной десериализации. Возможно выполнение кода. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2018-7489](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2018-7489/) — Прежнее исправление оставило путь к выполнению кода при чтении недоверенного JSON. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон < 2.7.9.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-14379](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-14379/) — Класс менеджера транзакций Ehcache допускается при выборе типа из JSON. Возможно выполнение кода. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-14540](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-14540/) — При выборе типа из JSON можно создать небезопасный объект конфигурации пула HikariCP. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-14892](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-14892/) — Десериализация типов Commons Configuration 1 и 2 может инициировать небезопасное JNDI-обращение. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-16335](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-16335/) — Полиморфная десериализация не блокирует объект источника данных HikariCP. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-16942](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-16942/) — При разборе JSON доступны небезопасные источники данных Commons DBCP. Возможно выполнение кода. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-16943](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-16943/) — При наличии библиотеки p6spy десериализация допускает небезопасный тип. Возможно выполнение кода. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-17267](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-17267/) — При выборе типа из JSON не блокируется менеджер транзакций интеграции Ehcache с Hibernate. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.8.11.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-17531](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-17531/) — При наличии расширений Log4j 1.2 обработка недоверенного JSON может привести к выполнению кода. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-20330](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-20330/) — В перечне запрещённых при десериализации типов отсутствуют некоторые классы Ehcache. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.7.9.7. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-8840](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-8840/) — Десериализация типов XBean Reflect может инициировать небезопасное JNDI-обращение. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.7.9.7. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-9546](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-9546/) — При выборе типа из JSON не блокируется версия конфигурации HikariCP, встроенная в Hadoop. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.7.9.7. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-9547](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-9547/) — При чтении JSON разрешается небезопасная конфигурация JTA-транзакций iBatis. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.7.9.7. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-9548](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-9548/) — При чтении JSON не блокируется тип конфигурации пула соединений Anteros. | Critical (9.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.7.9.7. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-10673](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-10673/) — Десериализация не блокирует ссылку на внешний ресурс из библиотеки Caucho. | High (8.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.4. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-11112](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-11112/) — Десериализация допускает тип поставщика удалённых объектов RMI из Commons Proxy. | High (8.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.9.10.4. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-11113](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-11113/) — Десериализация допускает небезопасный тип среды выполнения OpenJPA. | High (8.8) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.9.10.4. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2018-5968](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2018-5968/) — Две ранее не заблокированные цепочки десериализации снова делают возможным выполнение кода. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-10650](https://github.com/advisories/GHSA-rpr3-cw39-3pxh) — Десериализация объектов интеграции с Ignite или Quartz может привести к выполнению кода. | High (8.1) | TP по версии: 2.4.6 входит в диапазон < 2.9.10.4. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-11619](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-11619/) — Фабричный класс Spring AOP разрешён при полиморфной десериализации недоверенных данных. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.9.10.4. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-14060](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-14060/) — При выборе типа из JSON не блокируется класс пула JNDI из сборки Xalan в Apache Drill. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.9.10.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-14062](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-14062/) — При выборе типа из JSON не блокируется класс пула JNDI из внутреннего пакета Xalan. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.9.10.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-24616](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-24616/) — При полиморфной десериализации допускается небезопасный источник данных Anteros DBCP. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.9.10.6. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-24750](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-24750/) — Десериализация разрешает класс конфигурации JNDI из библиотеки Pastdev HTTP Components. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-35490](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-35490/) — Десериализация не блокирует источник данных с отдельным пулом для пользователя в Commons DBCP2. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.9.10.8. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-35491](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-35491/) — Десериализация не блокирует источник данных с общим пулом в Commons DBCP2. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.9.10.8. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-35728](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-35728/) — При чтении JSON допускается встроенный в серверные Java-библиотеки класс пула JNDI Xalan. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36179](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36179/) — В сборке Commons DBCP с префиксом oadd не блокируется адаптер JDBC-драйвера. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36180](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36180/) — При десериализации допускается адаптер JDBC-драйвера из Commons DBCP2. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36181](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36181/) — Не блокируется адаптер JDBC-драйвера из варианта DBCP, поставляемого с Tomcat. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36182](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36182/) — Не блокируется адаптер JDBC-драйвера из варианта DBCP2, поставляемого с Tomcat. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36183](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36183/) — При разборе JSON допускается класс пула JNDI Xalan в составе docx4j. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36184](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36184/) — Не блокируется раздельный пул соединений из версии DBCP2, встроенной в Tomcat. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36185](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36185/) — Не блокируется общий пул соединений из версии DBCP2, встроенной в Tomcat. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36186](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36186/) — Не блокируется раздельный пул соединений из версии DBCP, встроенной в Tomcat. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36187](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36187/) — Не блокируется общий пул соединений из версии DBCP, встроенной в Tomcat. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36188](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36188/) — При десериализации допускается источник JNDI-соединений из Logback в составе агента New Relic. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36189](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2020-36189/) — При десериализации допускается источник соединений DriverManager из Logback в составе агента New Relic. | High (8.1) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2021-20190](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2021-20190/) — При выборе типа по входному JSON допускается небезопасный класс. Это угрожает данным и доступности сервиса. | High (8.1) | TP по версии: 2.4.6 входит в диапазон < 2.6.7.5. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2018-12022](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2018-12022/) — При наличии Jodd DB обработка недоверенного JSON с полиморфными типами может привести к выполнению кода. | High (7.5) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-12086](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-12086/) — При наличии MySQL Connector/J десериализация может раскрыть файлы сервера приложения. | High (7.5) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-14439](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-14439/) — При наличии Logback выбор типа из внешнего JSON позволяет создать небезопасный объект. | High (7.5) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2020-36518](https://github.com/advisories/GHSA-57j2-w4cx-62h2) — Большая глубина вложенных JSON-объектов может переполнить стек и вызвать отказ в обслуживании. | High (7.5) | TP по версии: 2.4.6 входит в диапазон < 2.12.6.1. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2022-42003](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2022-42003/) — При разворачивании одноэлементных массивов глубокая вложенность истощает ресурсы во время чтения примитивов. | High (7.5) | TP по версии: 2.4.6 входит в диапазон < 2.12.7.1. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2022-42004](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2022-42004/) — При разборе объектов из глубоко вложенных массивов некоторые настройки десериализатора приводят к отказу в обслуживании. | High (7.5) | TP по версии: 2.4.6 входит в диапазон < 2.12.7.1. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2018-1000873](https://github.com/advisories/GHSA-h4x4-5qp2-wp46) — Обработка слишком большого значения наносекунд может вызвать отказ в обслуживании. | Medium (6.5) | FP: уязвимые классы находятся в jackson-datatype-jsr310, а не в данном JAR. | CLI: **Excluded** · Maven: Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-12384](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-12384/) — При полиморфной десериализации не блокируется тип Logback Core. Последствия зависят от библиотек приложения. | Medium (5.9) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2019-12814](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-12814/) — При наличии JDOM полиморфная десериализация может раскрыть содержимое локальных файлов. | Medium (5.9) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.6.7.3. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2026-54514](https://github.com/advisories/GHSA-hgj6-7826-r7m5) — При чтении InetSocketAddress из JSON DNS-запрос выполняется ещё до проверки адреса приложением. | Medium (5.3) | TP по версии: 2.4.6 входит в диапазон ≥ 2.0.0, < 2.18.8. | Accepted |
| OWASP DC CLI + Maven | SCA | [CVE-2023-35116](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2023-35116/) — Сериализация циклических объектов может вызвать отказ в обслуживании. | Medium (4.7) | Спорная TP по версии: запись есть в базе, но разработчик оспаривает достижимость проблемы при обработке внешних данных. | Accepted |

#### paramiko 2.4.1

| Инструмент | Тип | CVE и краткое описание | Severity (CVSS) | TP / FP и обоснование | Статус |
| --- | --- | --- | --- | --- | --- |
| OWASP DC CLI | SCA | [CVE-2018-1000805](https://advisories.gitlab.com/pypi/paramiko/CVE-2018-1000805/) — В серверном режиме SSH некорректно проверяется состояние аутентификации. Возможен доступ без входа. | High (8.8) | TP по версии: в базе указана именно 2.4.1. | Accepted |
| OWASP DC CLI | SCA | [CVE-2022-24302](https://advisories.gitlab.com/pypi/paramiko/CVE-2022-24302/) — При сохранении закрытого ключа есть промежуток между созданием файла и ограничением прав. Ключ может прочитать другой локальный пользователь. | Medium (5.9) | TP по версии: 2.4.1 входит в диапазон < 2.10.1. | Accepted |
| OWASP DC CLI | SCA | [CVE-2023-48795](https://www.paramiko.org/changelog.html#release-3-4-0) — Terrapin: в затронутых режимах SSH нарушается целостность начального обмена. | Medium (5.9) | FP для этой версии: из затронутых режимов Paramiko поддерживает CBC с EtM, но EtM появился только в 2.5.0. | Accepted |

#### pyjwt 1.7.1

| Инструмент | Тип | CVE и краткое описание | Severity (CVSS) | TP / FP и обоснование | Статус |
| --- | --- | --- | --- | --- | --- |
| OWASP DC CLI | SCA | [CVE-2026-102267](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-9v7f-9g4p-ffgj) — Клиент PyJWKClient доверяет адресу перенаправления при загрузке ключей. | Critical (9.1) | FP: уязвимость относится к PyJWKClient. Он появился в 2.0.0 и отсутствует в 1.7.1. | Accepted |
| OWASP DC CLI | SCA | [CVE-2026-102268](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-ffc3-869f-jxw9) — Некоторые представления открытого PEM-ключа ошибочно принимаются за секрет HMAC при смешивании семейств алгоритмов. | Critical (9.1) | Возможный FP: диапазон из базы включает 1.7.1, но не подтверждено, что в ней используется описанный в бюллетене механизм проверки PEM. | Accepted |
| OWASP DC CLI | SCA | [CVE-2022-29217](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-ffqj-6fqr-9h24) — При смешивании симметричных и асимметричных алгоритмов некоторые открытые ключи ошибочно принимаются за секрет HMAC. | High (7.5) | TP по версии: 1.7.1 входит в диапазон ≥ 1.5.0, < 2.4.0. | Accepted |
| OWASP DC CLI | SCA | [CVE-2026-101917](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-2gx3-rcp4-g85q) — Незнакомые идентификаторы ключа вызывают повторные обращения к JWKS без ограничения частоты. | High (7.5) | FP: уязвимость относится к PyJWKClient. Он появился в 2.0.0 и отсутствует в 1.7.1. | Accepted |
| OWASP DC CLI | SCA | [CVE-2026-32597](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-752w-5fwx-jx9f) — Проверка подписи не отклоняет токен, если заголовок crit требует обработки неизвестного расширения. | High (7.5) | TP по версии: 1.7.1 входит в диапазон < 2.12.0. | Accepted |
| OWASP DC CLI | SCA | [CVE-2026-48526](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-xgmm-8j9v-c9wx) — При смешанном наборе алгоритмов открытый ключ в формате JWK может быть ошибочно принят за секрет HMAC. | High (7.4) | TP по версии: 1.7.1 входит в диапазон < 2.13.0. | Accepted |
| OWASP DC CLI | SCA | [CVE-2026-102269](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-hxm8-2xgr-2p9m) — Несколько строковых представлений одной подписи позволяют обойти отзыв токена, если приложение сравнивает исходные строки. | Medium (5.4) | TP по версии: 1.7.1 входит в диапазон < 2.14.0. | Accepted |
| OWASP DC CLI | SCA | [CVE-2026-102270](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-jwrc-g2q2-pq5p) — В затронутой реализации проверка формата PEM может чрезмерно загружать процессор. | Medium (4.9) | Возможный FP: для 1.7.1 не подтверждено наличие именно уязвимого регулярного выражения в is_pem_format. | Accepted |
| OWASP DC CLI | SCA | [CVE-2026-48522](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-993g-76c3-p5m4) — PyJWKClient не ограничивает схемы адресов при обращении за ключами. | Medium (4.2) | FP: уязвимость относится к PyJWKClient. Он появился в 2.0.0 и отсутствует в 1.7.1. | Accepted |
| OWASP DC CLI | SCA | [CVE-2026-48524](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-fhv5-28vv-h8m8) — Неизвестный идентификатор ключа и ошибки запроса могут вызвать поток обращений к сервису ключей. | Low (3.7) | FP: уязвимость относится к PyJWKClient. Он появился в 2.0.0 и отсутствует в 1.7.1. | Accepted |

**Почему исключена только одна запись.** В пункте 11 исключение ограничено пакетом `jackson-databind:2.4.6` и `CVE-2018-1000873`. Оно не убирает другие CVE этой библиотеки, например `CVE-2020-36518`. Та же CVE у `jackson-core` и `jackson-annotations` тоже указывает не на тот модуль, но эти пары не включались в правило и остались в отчётах.

Источники для разбора спорных записей: [FasterXML — затронутый модуль Jackson](https://github.com/FasterXML/jackson-modules-java8/issues/90), [PyJWT — изменения в 2.0.0](https://pyjwt.readthedocs.io/en/latest/changelog.html#v2-0-0), [Paramiko — режимы SSH и история версий](https://www.paramiko.org/changelog.html), [бюллетень HttpComponents](https://security-tracker.debian.org/tracker/CVE-2020-13956).
