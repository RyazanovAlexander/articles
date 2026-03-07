# OPA Partial Evaluation: как превратить политику в SQL-фильтр

BetterWorks - enterprise-платформа для управления целями и performance review. Тысячи пользователей в одной организации, множество микросервисов, сложные доменные связи: цели, feedback-циклы, calibration-сессии, talent profiles.

Доступ к данным здесь зависит не только от роли пользователя, но и от атрибутов самих объектов - кто владелец цели, входит ли пользователь в feedback-цикл, является ли он менеджером автора комментария, активен ли аккаунт. Это классическая комбинация RBAC + ABAC, и она делает авторизацию принципиально сложнее, чем «admin видит всё, остальные - ничего».

С точечной авторизацией (single-resource check) такая система справляется нормально: _«Может ли пользователь N обновить цель M?»_ - передаёшь ID объекта, получаешь `true`/`false`. Но реальные API почти всегда требуют другого - **авторизации выборок**. _«Какие из 10 миллионов целей пользователь N имеет право видеть прямо сейчас?»_

Именно здесь традиционные подходы ломаются. Мы остановились на OPA (Open Policy Agent) с режимом Partial Evaluation - он возвращает остаточные условия политики в виде AST, из которого генерируются фильтры для любого ORM или SQL-движка. Но прежде чем объяснять как, стоит разобраться почему не подошли очевидные альтернативы.


## Почему не Casbin, Cedar или SpiceDB / OpenFGA

Прежде чем остановиться на OPA, стоит пройтись по альтернативам - не ради полноты картины, а чтобы показать, где именно они ломаются на нашей задаче.

**[Casbin](https://casbin.org)** - библиотека, встраиваемая прямо в сервис. Поддерживает RBAC и ABAC через конфигурационные файлы. Для single-resource check работает хорошо. Проблема одна: нет механизма трансляции политики в SQL-фильтр. Единственный способ применить Casbin к LIST - загрузить записи из БД и проверить каждую. При 10M+ записях это означает либо N вызовов к движку на каждый запрос, либо загрузку всего датасета в память. Пагинация ломается принципиально: вы не знаете `total_count` до того, как проверили все записи.

**[SpiceDB](https://authzed.com/spicedb) / [OpenFGA](https://openfga.dev)** (Zanzibar-семейство) - наиболее популярный современный подход, используемый в Google Drive и YouTube. Строится на модели ReBAC: доступ описывается как граф отношений между объектами. Для иерархических прав (`owner → editor → viewer`) это элегантное решение. Для нашей задачи - нет.

Во-первых, ABAC здесь добавлен поверх ReBAC как расширение (Caveats в SpiceDB), и выразительность ограничена. Политику вида «активный пользователь из той же организации, не являющийся текущим субъектом» придётся денормализовать в граф relationship-туплов - теряя читаемость и связь с бизнес-логикой. Во-вторых, SpiceDB возвращает список разрешённых ID, а не SQL-фильтр: при 10M+ записях получить все разрешённые ID - дорогая операция, а пагинация при этом некорректна. В-третьих - и это архитектурно критично - SpiceDB и OpenFGA требуют реплицировать данные из ваших БД в своё хранилище. Это replication lag, дублирование источника истины и постоянная синхронизация по всем микросервисам.

**[AWS Cedar](https://www.cedarpolicy.com)** - policy-as-code язык от AWS, по выразительности близкий к OPA. Поддерживает и RBAC, и ABAC, хорошо анализируем статически. Для single-resource check - сильный вариант, особенно в AWS-экосистеме. Но для LIST Cedar не предлагает ничего принципиально нового: у него нет аналога OPA Partial Evaluation. Все сущности нужно передавать в запрос целиком - то есть мы возвращаемся к тем же вариантам: репликация данных или post-hoc фильтрация.

|  | Casbin | SpiceDB / OpenFGA | AWS Cedar | OPA + Partial Eval |
|---|---|---|---|---|
| Модель | RBAC / ABAC (lib) | ReBAC + ограниченный ABAC | RBAC / ABAC (policy-as-code) | ABAC / RBAC (policy-as-code) |
| LIST → SQL фильтр | нет | нет | нет | **да** (Compile API) |
| Корректная пагинация | нет | нет | нет | **да** |
| Репликация данных | не нужна | **требуется** | не нужна | не нужна |
| Сложный ABAC | ограниченно | слабо | хорошо | **да** |

Общий знаменатель у первых трёх: они хорошо отвечают на вопрос «может ли пользователь X сделать действие Y с объектом Z?». На вопрос «какие из 10 миллионов объектов пользователь X имеет право видеть - прямо сейчас, с корректным `total_count`?» - ни один из них не даёт встроенного ответа.

OPA даёт. Это называется Partial Evaluation - и именно о нём дальше.


## Что такое OPA и Rego

**[OPA](https://www.openpolicyagent.org)** (Open Policy Agent) - универсальный движок политик с открытым исходным кодом от [CNCF](https://www.cncf.io). Идея простая: вынести логику авторизации из кода приложения в отдельный слой, который можно тестировать, версионировать и переиспользовать независимо от сервисов. OPA принимает на вход JSON (запрос + данные), оценивает политику и возвращает решение - тоже JSON. Никакой привязки к конкретной БД, фреймворку или языку.

**[Rego](https://www.openpolicyagent.org/docs/latest/policy-language/)** - декларативный язык запросов, на котором пишутся политики для OPA. По духу он близок к Datalog: вы описываете условия, при которых что-то истинно, а не императивную последовательность шагов:

```rego
package policies.example

allow if {
    input.user.role == "admin"
    input.action == "DELETE"
}
```

OPA вычисляет `allow = true` только если оба условия выполнены одновременно. Несколько правил с одним именем объединяются через OR.

Три причины использовать OPA вместо проверок прямо в коде. Первая - политики живут отдельно от сервисов: их можно менять, тестировать и деплоить независимо. Вторая - OPA поддерживает Partial Evaluation, ключевую фичу для нашей задачи. Третья - Rego позволяет выразить сколь угодно сложную ABAC-логику без привязки к модели данных конкретной БД.


## Входной JSON-запрос

В OPA принято разделять: `input` - это запрос здесь и сейчас, `data` - данные, загруженные заранее. Subject живёт в `data`, потому что он собирается до вызова OPA: из данных, синхронизированных через Kafka в БД сервиса авторизации.

Вот пример запроса LIST - super_admin просматривает список тех, кого можно имперсонировать:

```json
{
  "Context": {
    "Action": "LIST",
    "OrgId": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
    "Time": "2026-03-06T10:00:00Z"
  },
  "Object": {
    "Type": "core.impersonation",
    "Data": {
      "Reason": "support",
      "ExpiresAt": "2026-03-06T12:00:00Z"
    }
  },
  "Subject": {
    "Id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
    "Organization": {
      "Id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
      "Settings": {
        "ImpersonationEnabled": true
      }
    },
    "Roles": [
      {
        "Name": "super_admin",
        "Permissions": ["LIST", "DETAIL", "CREATE", "UPDATE", "DELETE"]
      }
    ]
  }
}
```

## Rego-политика

Политика имперсонации описывает два правила с разными уровнями доступа:

```rego
# METADATA
# scope: package
# custom:
#  unknowns:
#   - data.user
#   - data.profile
#  join:
#   - data.user: data.profile
package policies.core.impersonation

import data.library.context
import data.library.subject

matches contains "Super Admin can impersonate a user in same organization" if {
    context.isOneOf([context.LIST, context.CREATE])
    subject.hasPermission(subject.super_admin)

    input.Subject.Organization.Id == input.Context.OrgId
    input.Subject.Organization.Settings.ImpersonationEnabled
    input.Object.Data.Reason == "support"
    input.Object.Data.ExpiresAt > input.Context.Time

    # Partial Evaluations
    data.user[_].is_active == true
    data.profile[_].user_id != input.Subject.Id
}

matches contains "System Admin can impersonate any active user without org restrictions" if {
    context.isOneOf([context.LIST, context.CREATE])
    subject.hasPermission(subject.system_admin)

    # Partial Evaluation
    data.profile[_].user_id != input.Subject.Id
}
```

`Subject` передаётся целиком в `input` - это известные данные, OPA вычислит их сразу. Неизвестное - содержимое таблиц `data.user` и `data.profile` в основной БД. Именно они станут SQL-фильтрами.

Обратите внимание на разделение:

- `input.Subject.*` - известны заранее, вычисляются сразу
- `input.Context.*` - пришли в запросе, тоже вычисляются сразу
- `data.user[_].is_active`, `data.profile[_].user_id` - **неизвестны**, остаются как предикаты в AST и становятся SQL-фильтрами


## METADATA - расширения над стандартным OPA

OPA позволяет аннотировать политику через `# METADATA` с произвольными `custom`-полями. В рамках этого проекта реализована надстройка, которая читает эти аннотации и управляет поведением partial evaluation, конвертером и вызывающим сервисом.

**`unknowns`** - список `data.*`-переменных, которые OPA должен считать неизвестными при partial evaluation. Именно они превращаются в предикаты в результирующем AST, а затем транслируются адаптером в фильтры для нужного ORM или движка:

```yaml
# custom:
#  unknowns:
#   - data.user
#   - data.profile
```

**`join`** - подсказка адаптеру: таблицы, помеченные как `join`, должны быть связаны через `JOIN`. Ключ - ведомая таблица, значение - ведущая:

```yaml
# custom:
#  join:
#   - data.user: data.profile
```

Помимо этого, в нашей команде было реализовано ещё несколько подобных расширений, позволяющих точно управлять трансляцией AST - от указания типов столбцов (например JSONB) и схем БД до описания связей между таблицами.


## OPA Partial Evaluation - AST

OPA поддерживает режим **partial evaluation**. Вместо того чтобы вернуть `true`/`false`, OPA принимает часть известных данных (Subject, Context, Object) и возвращает **остаточные условия** - те части политики, которые зависят от неизвестных данных.

Для super_admin при action `LIST` OPA вычисляет сразу:
- `context.isOneOf([LIST, CREATE])` - action: LIST ✅
- `subject.hasPermission(subject.super_admin)` - роль есть ✅
- `input.Subject.Organization.Id == input.Context.OrgId` - совпадает ✅
- `input.Subject.Organization.Settings.ImpersonationEnabled` - true ✅

И остаются только условия на неизвестные данные:

```
PartialQueries.Queries = [
  [
    data.user[__local0__].is_active = true,
    data.profile[__local1__].user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890'
  ]
]
```

Каждая строка - это `ast.Expr` (выражение). Вот внутренняя структура первого:

```json
{
  "operator": "unify",
  "operands": [
    {
      "type": "ref",
      "value": [
        { "type": "var",    "value": "data" },
        { "type": "string", "value": "user" },
        { "type": "var",    "value": "__local0__" },
        { "type": "string", "value": "is_active" }
      ]
    },
    { "type": "boolean", "value": true }
  ]
}
```

И второго (неравенство):

```json
{
  "operator": "neq",
  "operands": [
    {
      "type": "ref",
      "value": [
        { "type": "var",    "value": "data" },
        { "type": "string", "value": "profile" },
        { "type": "var",    "value": "__local1__" },
        { "type": "string", "value": "user_id" }
      ]
    },
    { "type": "string", "value": "a1b2c3d4-e5f6-7890-abcd-ef1234567890" }
  ]
}
```

Этот [AST](https://en.wikipedia.org/wiki/Abstract_syntax_tree) - не строка и не SQL. Это структурированное дерево условий, независимое от конкретной БД. Следующий шаг - конвертер обходит его и строит промежуточный DSL.

### Несколько ролей - OR в SQL

Пользователь может одновременно иметь несколько ролей. OPA вычисляет partial evaluation для каждого правила `matches contains ...` независимо. Если пользователь проходит условия нескольких правил, `PartialQueries.Queries` содержит несколько тел - по одному на каждое сработавшее правило. Конвертер объединяет их через **OR**:

```
PartialQueries.Queries = [
  // super_admin_can_impersonate_user
  [
    data.user[__local0__].is_active = true,
    data.profile[__local1__].user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890'
  ],
  // system_admin_can_impersonate_any_user
  [
    data.profile[__local2__].user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890'
  ]
]
```

Итоговый SQL для такого пользователя:

```sql
(user.is_active = true AND profile.user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890')
OR
(profile.user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890')
```

System admin фактически получает более широкий доступ - без ограничения по `is_active`. Это корректно отражается в SQL без какой-либо специальной логики на стороне клиента: всё выводится из политики автоматически.


## Промежуточный DSL - Details

Конвертер мог бы генерировать SQL прямо из AST. Но в кодовой базе несколько адаптеров: SQL (Kysely), TypeORM, Django QuerySet. Без промежуточного слоя каждый адаптер обходил бы AST самостоятельно - дублирование логики и точки расхождения.

`Detail[]` - единое представление фильтров, из которого каждый адаптер генерирует свой формат. Кроме того, AST OPA - внутренний формат движка, он может меняться между версиями. `Detail[]` изолирует эти изменения: обновляем только конвертер, адаптеры не трогаем.

Вот что конвертер строит из нашего AST (для LIST с ролью `super_admin`):

```json
[
  {
    "entity": "user",
    "filters": {
      "conjunction": "AND",
      "groups": [
        {
          "field": "is_active",
          "op": "EQUAL",
          "negate": false,
          "value": { "type": "BOOL", "data": "true" }
        }
      ]
    }
  },
  {
    "entity": "profile",
    "join": "user",
    "filters": {
      "conjunction": "AND",
      "groups": [
        {
          "field": "user_id",
          "op": "EQUAL",
          "negate": true,
          "value": { "type": "STRING", "data": "a1b2c3d4-e5f6-7890-abcd-ef1234567890" }
        }
      ]
    }
  }
]
```

Каждый `Detail` описывает одну сущность и набор фильтров для неё. `conjunction` - как фильтры объединяются (AND/OR). `negate: true` означает `!=` или `NOT IN`. `op` - тип операции: `EQUAL`, `IN`, `CONTAINS`. `join` - имя ведущей сущности, к которой данная таблица присоединяется через JOIN (берётся из `# custom: join` в METADATA политики).


## Адаптер - SQL

Из `Detail[]` адаптер генерирует своё представление фильтров. Логика обхода DSL реализована один раз - в конвертере. Добавить новый адаптер означает только написать функцию трансляции `Detail[] → нужный формат`, не трогая ни конвертер, ни политики.

```sql
-- entity: user
user.is_active = true

-- entity: profile (negate = true → !=)
profile.user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890'
```

С учётом `join`-метаданных из политики вызывающий сервис строит итоговый запрос, самостоятельно добавляя `org_id` на своей стороне:

```sql
SELECT user.*
FROM auth_user AS user
INNER JOIN profile ON profile.user_id = user.id
WHERE user.org_id = 'f47ac10b-58cc-4372-a567-0e02b2c3d479'  -- добавляет клиент
  AND (user.is_active = true AND profile.user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890');  -- из сервиса авторизации
```

Пагинация работает корректно - `total_count` считается тем же запросом с теми же фильтрами, без дополнительных обращений к `authorization-api`.


## Интеграция на стороне клиента (NestJS)

Вызывающий сервис не работает с OPA напрямую - он делает HTTP или gRPC запрос к `authorization-api` и получает готовые фильтры. Интеграция строится через декоратор `@Authorize` из SDK `@betterworks/nest-sdk-authorization`.

### AuthHandler - загрузка объекта для DETAIL/CREATE

`AuthHandler` - вспомогательный класс, который SDK вызывает перед проверкой авторизации для action'ов, где нужен конкретный объект в `input.Object`:

```typescript
@Injectable()
export class AuthHandler {
  constructor(
    private readonly impersonationRepository: ImpersonationRepository,
    private readonly contextService: ContextService,
  ) {}

  async authDetail(id: string): Promise<any> {
    const org_id = this.contextService.getOrgID();
    const record = await this.impersonationRepository.findOne(id, org_id);
    return { impersonation: record };
  }
}

const Authorize = createAuthDecorator({
  query: 'core.impersonation',   // → input.Object.Type в OPA
  repo: AuthHandler,
  lang: QueryLanguage.SQL as SupportedQueryLanguage,
});
```

### Service - применение декоратора

```typescript
@Injectable()
export class ImpersonationService {
  constructor(
    private readonly impersonationRepository: ImpersonationRepository,
  ) {}

  @Authorize({ action: 'LIST' })
  async list(
    query: ImpersonationQuery,
    permission?: AuthorizationResponse,
  ) {
    return this.impersonationRepository.list(query, permission!);
  }

  @Authorize({ action: 'CREATE' })
  async impersonate(
    dto: ImpersonateRequest,
    permission?: AuthorizationResponse,
  ) {
    return this.impersonationRepository.create(dto, permission!);
  }
}
```

`@Authorize` внутри: перехватывает вызов метода, отправляет запрос в `authorization-api`, получает `AuthorizationResponse` с готовыми фильтрами. Если `authorized: false` - бросает `403 Forbidden`. Если `authorized: true` - передаёт `permission` в метод как последний аргумент.

### Repository - применение SQL-фильтров

```typescript
@Injectable()
export class ImpersonationRepository {
  constructor(
    private readonly client: Kysely<DB>,
    private readonly contextService: ContextService,
  ) {}

  async list(
    query: ImpersonationQuery,
    permission: AuthorizationResponse,
  ): Promise<{ records: UserRecord[]; total: number }> {
    const org_id = this.contextService.getOrgID();

    let qb = this.client
      .selectFrom('auth_user as user')
      .innerJoin('profile', 'profile.user_id', 'user.id')
      .selectAll('user')
      .where('user.org_id', '=', org_id);

    // Применяем единый SQL-фильтр из partial evaluation
    // join-метаданные из политики позволяют сервису авторизации объединить
    // условия по всем сущностям в одно выражение
    if (permission?.filters != null) {
      qb = qb.where(sql.raw(permission.filters) as any);
    }

    const [records, { count }] = await Promise.all([
      qb.limit(query.page_size).offset(query.page_size * (query.page - 1)).execute(),
      qb.select(this.client.fn.countAll<number>().as('count')).executeTakeFirstOrThrow(),
    ]);

    // Пагинация корректна: total_count считается с теми же фильтрами авторизации
    return { records, total: count };
  }
}
```

Фильтры из `permission.filters` подставляются через `sql.raw()`. Это безопасно - строка генерируется из политики OPA, а не из пользовательского ввода.


## Архитектура authorization-api

Микросервисы не работают с OPA напрямую — только через API (HTTP/gRPC), используя SDK. Сервис authorization-api инкапсулирует в себе всю логику проверки прав. Реальная архитектура отличается от схемы ниже - она приведена в упрощённом виде для наглядности:

```mermaid
flowchart TB
    subgraph DataSources["Источники данных (Identity)"]
        DB_Source[("PostgreSQL<br/>Main Identity DB")]
        Debezium["Debezium (CDC)"]
        Kafka["Kafka Topic"]
    end

    subgraph AuthZ["authorization-api (Go Service)"]
        direction TB
        API["gRPC / HTTP API"]
        
        subgraph Internal["OPA Logic (Go Lib)"]
            Engine["OPA Engine<br/>(In-Memory Store)"]
            DB_Policies[("Policies<br/>(.rego files)")]
        end

        Replicator["Kafka Consumer<br/>(Stream Updater)"]
        Initializer["Startup Loader<br/>(Snapshot)"]
    end

    DB_Local[("PostgreSQL AuthZ<br/>(Local Cache/Source)")]

    subgraph Clients["Микросервисы (Clients)"]
        subgraph SDK1["nest-sdk-authorization"]
            S1["NestJS Service"]
        end
        subgraph SDK2["py-sdk-authorization"]
            S2["Python Service"]
        end
    end

    %% Потоки данных
    DB_Source -->|"WAL Log"| Debezium
    Debezium -->|"CDC Events"| Kafka
    
    %% Процесс инициализации (Init)
    Initializer -.->|"1. Read Snapshot & Last Offset"| DB_Local
    Initializer -.->|"2. Load to Memory"| Engine
    
    %% Процесс репликации (Stream)
    Replicator -->|"3. Listen from Offset + 1"| Kafka
    Replicator -->|"4. Update Memory"| Engine
    Replicator -->|"5. Persist Delta"| DB_Local

    %% Исполнение
    DB_Policies --- Engine
    S1 -->|"authz"| API
    S2 -->|"authz"| API
    API --> Engine

    %% Стили
    style S1 fill:#4A90D9,stroke:#2c5f8a,color:#fff
    style S2 fill:#4A90D9,stroke:#2c5f8a,color:#fff
    style API fill:#5BA85A,stroke:#3a6e39,color:#fff
    style Engine fill:#E8963A,stroke:#b06820,color:#fff
    style Initializer fill:#f39c12,stroke:#d35400,color:#fff
    style DB_Policies fill:#9B59B6,stroke:#6c3483,color:#fff
    style DB_Local fill:#9B59B6,stroke:#6c3483,color:#fff
    style Replicator fill:#5BA85A,stroke:#3a6e39,color:#fff
    style Kafka fill:#E74C3C,stroke:#a93226,color:#fff
    style Debezium fill:#E74C3C,stroke:#a93226,color:#fff
    style DB_Source fill:#7F8C8D,stroke:#566573,color:#fff
```

Ключевые моменты:

- **Debezium (CDC)** захватывает изменения из основной базы (PostgreSQL) через WAL-логи и транслирует их как события в Kafka.
- **Инициализация (Snapshot)**: При старте authorization-api загружает полный слепок данных о правах напрямую из базы данных в память OPA Engine. Это позволяет сервису мгновенно начать работу с актуальным состоянием.
- **Синхронизация (Streaming)**: После старта сервис через Kafka Consumer слушает поток изменений (дельты). Каждое событие (новый пользователь, смена роли) сразу обновляет данные в памяти OPA.
* **OPA Engine** хранит данные в оперативной памяти (**in-memory**) для сверхбыстрой проверки прав.
    * _**Примечание:** При экстремальных объемах данных используется стратегия **Sliding Cache**: в памяти удерживаются только «горячие» данные активных сессий, а при **cache miss** недостающие атрибуты прозрачно подгружаются из БД и кэшируются._
- **AST Parser** транслирует результат выполнения политик в структурированный вид. SDK на стороне микросервиса-клиента получает этот ответ и транслирует его в SQL или любой другой поддерживаемый формат фильтрации данных.


## Производительность

Один запрос авторизации внутри движка занимает порядка **~2 ms**. Это время чистой OPA-оценки политики плюс работа конвертера - без учёта HTTP-накладных расходов от вызывающего микросервиса. Итоговая latency со стороны клиента будет выше на величину сетевого round-trip в рамках одного кластера.

Для сравнения: post-hoc фильтрация при 10M+ записях означает тысячи запросов к `authorization-api` на один LIST. Partial Evaluation заменяет их одним.

### Скрытые камни

Честности ради - у подхода есть своя цена.

**Сложность транслятора.** OPA возвращает JSON AST. Написать конвертер из этого AST в SQL и несколько ORM-форматов с учётом JOIN-ов, вложенных массивов Rego и OR-ветвей - серьёзная инженерная задача. Это не библиотека на две строчки, а полноценный компонент, который нужно покрывать тестами и поддерживать при обновлениях OPA.

**Производительность Compile API.** Partial Evaluation на сложных политиках тяжелее обычного `eval`. Если запускать его на всём наборе политик при каждом запросе, накладные расходы будут заметны. Решение - передавать в запросе имя конкретного модуля политики (`Object.Type = "core.impersonation"`), и движок запускает Compile API только для одного пакета, а не для всех сразу.


## Заключение

Когда у тебя десятки сущностей по 10M+ записей, данные обладают огромной гравитацией. Ты не можешь вынести логику фильтрации во внешний сервис - SpiceDB потребует реплицировать весь датасет и вернёт список ID вместо SQL-фильтра. Ты не можешь тащить данные к библиотеке - Casbin сломает пагинацию и убьёт производительность. Единственный выход - **принести правила к данным**.

OPA Partial Evaluation - это именно такой механизм: логика авторизации «десантируется» прямо в WHERE-клаузу SQL-запроса. Политика вычисляется один раз, остаточные условия превращаются в SQL-фильтр и выполняются движком БД - с использованием индексов, с корректным `total_count`, без дополнительных round-trip к `authorization-api`. Данные никуда не реплицируются.

Ключевые решения, которые сделали это возможным:

- **`unknowns` в METADATA** - явное объявление того, что остаётся неизвестным и должно стать SQL-условием
- **Промежуточный DSL `Detail[]`** - единое представление фильтров, независимое от БД и фреймворка
- **Несколько адаптеров** (SQL, TypeORM, Django QuerySet) из одного DSL - без дублирования логики

Подход не универсален: он требует написания политик на Rego, реализации конвертера и поддержки SDK для каждого стека. Но когда данных много, а политики сложные - это единственная архитектура, в которой гравитация данных работает на тебя, а не против.
