# OPA Partial Evaluation: Turning a Policy into a SQL Filter

BetterWorks is an enterprise platform for goal management and performance reviews. Thousands of users in a single organization, dozens of microservices, complex domain relationships: goals, feedback cycles, calibration sessions, talent profiles.

Access to data here depends not only on the user's role, but also on the attributes of the objects themselves — who owns the goal, whether the user is part of a feedback cycle, whether they are the manager of a comment's author, whether the account is active. This is a classic RBAC + ABAC combination, and it makes authorization fundamentally harder than "admin sees everything, everyone else sees nothing."

Point authorization (single-resource check) handles this kind of system reasonably well: _"Can user N update goal M?"_ — you pass the object ID and get back `true`/`false`. But real APIs almost always require something different — **authorization of collections**. _"Which of the 10 million goals is user N allowed to see right now?"_

This is exactly where traditional approaches break down. We settled on OPA (Open Policy Agent) with Partial Evaluation mode — it returns the residual conditions of the policy as an AST, from which filters can be generated for any ORM or SQL engine. But before explaining how, it's worth understanding why the obvious alternatives didn't work.


## Why Not Casbin, Cedar, or SpiceDB / OpenFGA

Before settling on OPA, it's worth going through the alternatives — not for the sake of completeness, but to show exactly where they break down on our problem.

**[Casbin](https://casbin.org)** is a library embedded directly into the service. It supports RBAC and ABAC through configuration files. For single-resource checks it works well. The problem: there is no mechanism to translate a policy into a SQL filter. The only way to apply Casbin to LIST is to load records from the database and check each one. With 10M+ records, this means either N calls to the engine per request, or loading the entire dataset into memory. Pagination breaks fundamentally: you don't know `total_count` until you've checked every record.

**[SpiceDB](https://authzed.com/spicedb) / [OpenFGA](https://openfga.dev)** (Zanzibar family) — the most popular modern approach, used in Google Drive and YouTube. Built on the ReBAC model: access is described as a graph of relationships between objects. For hierarchical permissions (`owner → editor → viewer`) this is an elegant solution. For our problem — it is not.

First, ABAC is added on top of ReBAC as an extension (Caveats in SpiceDB), and expressiveness is limited. A policy like "an active user from the same organization who is not the current subject" would have to be denormalized into a graph of relationship tuples — losing readability and connection to business logic. Second, SpiceDB returns a list of allowed IDs, not a SQL filter: with 10M+ records, fetching all allowed IDs is an expensive operation, and pagination is incorrect as a result. Third — and this is architecturally critical — SpiceDB and OpenFGA require replicating data from your databases into their own storage. This means replication lag, duplication of the source of truth, and constant synchronization across all microservices.

**[AWS Cedar](https://www.cedarpolicy.com)** is a policy-as-code language from AWS, comparable to OPA in expressiveness. Supports both RBAC and ABAC, and is statically analyzable. For single-resource checks it's a strong option, especially within the AWS ecosystem. But for LIST, Cedar offers nothing fundamentally new: it has no equivalent of OPA Partial Evaluation. All entities must be passed in full into the request — meaning we're back to the same options: data replication or post-hoc filtering.

|  | Casbin | SpiceDB / OpenFGA | AWS Cedar | OPA + Partial Eval |
|---|---|---|---|---|
| Model | RBAC / ABAC (lib) | ReBAC + limited ABAC | RBAC / ABAC (policy-as-code) | ABAC / RBAC (policy-as-code) |
| LIST → SQL filter | no | no | no | **yes** (Compile API) |
| Correct pagination | no | no | no | **yes** |
| Data replication | not required | **required** | not required | not required |
| Complex ABAC | limited | weak | good | **yes** |

The common denominator of the first three: they answer "can user X perform action Y on object Z?" well. For the question "which of the 10 million objects is user X allowed to see — right now, with a correct `total_count`?" — none of them provide a built-in answer.

OPA does. This is called Partial Evaluation — and that's what the rest of this article is about.


## What OPA and Rego Are

**[OPA](https://www.openpolicyagent.org)** (Open Policy Agent) is a universal, open-source policy engine from [CNCF](https://www.cncf.io). The idea is simple: move authorization logic out of application code into a separate layer that can be tested, versioned, and reused independently of services. OPA takes JSON as input (request + data), evaluates the policy, and returns a decision — also JSON. No binding to a specific database, framework, or language.

**[Rego](https://www.openpolicyagent.org/docs/latest/policy-language/)** is the declarative query language used to write policies for OPA. In spirit it is close to Datalog: you describe the conditions under which something is true, rather than an imperative sequence of steps:

```rego
package policies.example

allow if {
    input.user.role == "admin"
    input.action == "DELETE"
}
```

OPA evaluates `allow = true` only if both conditions are satisfied simultaneously. Multiple rules with the same name are combined via OR.

Three reasons to use OPA instead of checks directly in code. First — policies live separately from services: they can be changed, tested, and deployed independently. Second — OPA supports Partial Evaluation, the key feature for our use case. Third — Rego allows expressing arbitrarily complex ABAC logic without binding to any specific database model.


## Input JSON Request

In OPA it is conventional to separate: `input` is the current request, `data` is data loaded in advance. The subject lives in `data` because it is assembled before the OPA call: from data synchronized via Kafka into the authorization service's database.

Here is an example of a LIST request — a super_admin viewing the list of users available for impersonation:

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

## Rego Policy

The impersonation policy describes two rules with different access levels:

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

`Subject` is passed in full via `input` — these are known data, OPA evaluates them immediately. The unknown parts are the contents of the `data.user` and `data.profile` tables in the main database. These are what will become SQL filters.

Note the separation:

- `input.Subject.*` — known in advance, evaluated immediately
- `input.Context.*` — arrived in the request, also evaluated immediately
- `data.user[_].is_active`, `data.profile[_].user_id` — **unknown**, remain as predicates in the AST and become SQL filters


## METADATA — Extensions Over Standard OPA

OPA allows annotating policies via `# METADATA` with arbitrary `custom` fields. This project implements an extension layer that reads these annotations and controls the behavior of partial evaluation, the converter, and the calling service.

**`unknowns`** — the list of `data.*` variables that OPA will not evaluate immediately but instead carry forward as unresolved predicates during partial evaluation. These become expressions in the resulting AST and are then translated by the adapter into filters for the target ORM or engine:

```yaml
# custom:
#  unknowns:
#   - data.user
#   - data.profile
```

**`join`** — a hint to the adapter: tables marked as `join` must be connected via `JOIN`. The key is the dependent table, the value is the leading one:

```yaml
# custom:
#  join:
#   - data.user: data.profile
```

Beyond these, the team implemented several additional extensions to precisely control AST translation — from specifying column types (e.g. JSONB) and database schemas to describing relationships between tables.


## OPA Partial Evaluation — AST

OPA supports **partial evaluation** mode. Instead of returning `true`/`false`, OPA takes a portion of the known data (Subject, Context, Object) and returns **residual conditions** — the parts of the policy that depend on unknown data.

For super_admin with action `LIST`, OPA evaluates immediately:
- `context.isOneOf([LIST, CREATE])` — action: LIST ✅
- `subject.hasPermission(subject.super_admin)` — role present ✅
- `input.Subject.Organization.Id == input.Context.OrgId` — matches ✅
- `input.Subject.Organization.Settings.ImpersonationEnabled` — true ✅

And only the conditions on unknown data remain:

```
PartialQueries.Queries = [
  [
    data.user[__local0__].is_active = true,
    data.profile[__local1__].user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890'
  ]
]
```

Each line is an `ast.Expr` (expression). Here is the internal structure of the first:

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

And the second (inequality):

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

This [AST](https://en.wikipedia.org/wiki/Abstract_syntax_tree) is neither a string nor SQL. It is a structured condition tree, independent of any specific database. The next step — the converter traverses it and builds an intermediate DSL.

### Multiple Roles — OR in SQL

A user may have multiple roles simultaneously. OPA evaluates partial evaluation for each `matches contains ...` rule independently. If the user satisfies the conditions of multiple rules, `PartialQueries.Queries` contains multiple bodies — one per matched rule. The converter combines them via **OR**:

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

Resulting SQL for such a user:

```sql
(user.is_active = true AND profile.user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890')
OR
(profile.user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890')
```

The system admin effectively gets broader access — without the `is_active` restriction. This is correctly reflected in SQL without any special client-side logic: everything is derived from the policy automatically.


## Intermediate DSL — Details

The converter could generate SQL directly from the AST. But the codebase has multiple adapters: SQL (Kysely), TypeORM, Django QuerySet. Without an intermediate layer, each adapter would traverse the AST on its own — duplicating logic and creating points of divergence.

`Detail[]` is a unified filter representation from which each adapter generates its own format. Additionally, the OPA AST is an internal engine format that may change between versions. `Detail[]` isolates those changes: only the converter needs updating, adapters are left untouched.

Here is what the converter builds from our AST (for LIST with the `super_admin` role):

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

Each `Detail` describes one entity and its set of filters. `conjunction` defines how filters are combined (AND/OR). `negate: true` means `!=` or `NOT IN`. `op` is the operation type: `EQUAL`, `IN`, `CONTAINS`. `join` is the name of the leading entity to which this table is joined via JOIN (derived from `# custom: join` in the policy METADATA).


## Adapter — SQL

From `Detail[]` the adapter generates its own filter representation. The DSL traversal logic is implemented once — in the converter. Adding a new adapter means only writing a translation function `Detail[] → target format`, without touching the converter or the policies.

```sql
-- entity: user
user.is_active = true

-- entity: profile (negate = true → !=)
profile.user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890'
```

Using the `join` metadata from the policy, the calling service builds the final query, adding `org_id` on its own side:

```sql
SELECT user.*
FROM auth_user AS user
INNER JOIN profile ON profile.user_id = user.id
WHERE user.org_id = 'f47ac10b-58cc-4372-a567-0e02b2c3d479'  -- added by the client
  AND (user.is_active = true AND profile.user_id != 'a1b2c3d4-e5f6-7890-abcd-ef1234567890');  -- from the authorization service
```

Pagination works correctly — `total_count` is computed by the same query with the same filters, without additional calls to `authorization-api`.


## Client-Side Integration (NestJS)

The calling service does not work with OPA directly — it makes an HTTP or gRPC request to `authorization-api` and receives ready-made filters. Integration is built through the `@Authorize` decorator from the `@betterworks/nest-sdk-authorization` SDK.

### AuthHandler — Loading the Object for DETAIL/CREATE

`AuthHandler` is a helper class that the SDK calls before the authorization check for actions where a specific object is needed in `input.Object`:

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
  query: 'core.impersonation',   // → input.Object.Type in OPA
  repo: AuthHandler,
  lang: QueryLanguage.SQL as SupportedQueryLanguage,
});
```

### Service — Applying the Decorator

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

`@Authorize` internally: intercepts the method call, sends a request to `authorization-api`, and receives an `AuthorizationResponse` with ready-made filters. If `authorized: false` — throws `403 Forbidden`. If `authorized: true` — passes `permission` into the method as the last argument.

### Repository — Applying SQL Filters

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

    // Apply a single SQL filter from partial evaluation.
    // The join metadata in the policy allows the authorization service
    // to combine conditions across all entities into one expression.
    if (permission?.filters != null) {
      qb = qb.where(sql.raw(permission.filters) as any);
    }

    const [records, { count }] = await Promise.all([
      qb.limit(query.page_size).offset(query.page_size * (query.page - 1)).execute(),
      qb.select(this.client.fn.countAll<number>().as('count')).executeTakeFirstOrThrow(),
    ]);

    // Pagination is correct: total_count is computed with the same authorization filters
    return { records, total: count };
  }
}
```

Filters from `permission.filters` are injected via `sql.raw()`. This is safe — the string is generated from the OPA policy, not from user input.


## authorization-api Architecture

Microservices do not interact with OPA directly — only through the API (HTTP/gRPC) using the SDK. The `authorization-api` service encapsulates all authorization logic internally. The real architecture differs from the diagram below — it is shown in simplified form for clarity:

```mermaid
flowchart TB
    subgraph DataSources["Data Sources (Identity)"]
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

    subgraph Clients["Microservices (Clients)"]
        subgraph SDK1["nest-sdk-authorization"]
            S1["NestJS Service"]
        end
        subgraph SDK2["py-sdk-authorization"]
            S2["Python Service"]
        end
    end

    %% Data flows
    DB_Source -->|"WAL Log"| Debezium
    Debezium -->|"CDC Events"| Kafka

    %% Initialization process (Init)
    Initializer -.->|"1. Read Snapshot & Last Offset"| DB_Local
    Initializer -.->|"2. Load to Memory"| Engine

    %% Replication process (Stream)
    Replicator -->|"3. Listen from Offset + 1"| Kafka
    Replicator -->|"4. Update Memory"| Engine
    Replicator -->|"5. Persist Delta"| DB_Local

    %% Execution
    DB_Policies --- Engine
    S1 -->|"authz"| API
    S2 -->|"authz"| API
    API --> Engine

    %% Styles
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

Key points:

- **Debezium (CDC)** captures changes from the main database (PostgreSQL) via WAL logs and publishes them as events to Kafka.
- **Initialization (Snapshot)**: On startup, `authorization-api` loads a full snapshot of authorization data directly from the database into its internal in-memory store. This allows the service to start immediately with an up-to-date state.
- **Synchronization (Streaming)**: After startup, the service listens to the change stream (deltas) via the Kafka Consumer. Each event (new user, role change) immediately updates the data in OPA's memory.
- **OPA Engine** stores data in **in-memory** for ultra-fast authorization checks.

> **Note:** At extreme data volumes, a **Sliding Cache** strategy is used: only "hot" data from active sessions is kept in memory, and on a **cache miss** the missing attributes are fetched from the source of truth and cached.
- **AST Parser** translates the policy evaluation result into a structured form. The SDK on the client microservice side receives this response and translates it into SQL or any other supported filtering format.


## Performance

A single authorization request inside the engine takes approximately **~2 ms**. This is the time of pure OPA policy evaluation plus converter work — excluding HTTP overhead from the calling microservice. The actual latency seen by the client will be higher by the network round-trip within the cluster.

For comparison: post-hoc filtering with 10M+ records means thousands of requests to `authorization-api` per LIST. Partial Evaluation replaces them with one.

### Hidden Costs

To be honest — this approach has its own price.

**Translator complexity.** OPA returns a JSON AST. Writing a converter from this AST into SQL and several ORM formats — accounting for JOINs, nested Rego arrays, and OR branches — is a serious engineering task. This is not a two-line library; it is a full-fledged component that needs test coverage and maintenance across OPA updates.

**Compile API performance.** Partial Evaluation on complex policies is more expensive than regular `eval`. If run across the full policy set on every request, the overhead will be noticeable. The solution: pass the name of the specific policy module in the request (`Object.Type = "core.impersonation"`), and the engine runs the Compile API only for that one package, not all of them at once.


## Conclusion

When you have dozens of entities with 10M+ records each, data has enormous gravity. You cannot move filtering logic to an external service — SpiceDB would require replicating the entire dataset and would return a list of IDs instead of a SQL filter. You cannot pull data to a library — Casbin breaks pagination and kills performance. The only way out is to **bring the rules to the data**.

OPA Partial Evaluation is exactly that mechanism: authorization logic is "injected" directly into the WHERE clause of a SQL query. The policy is evaluated once, the residual conditions become a SQL filter, and it is executed by the database engine — using indexes, with a correct `total_count`, without additional round-trips to `authorization-api`. Data is not replicated anywhere.

The key decisions that made this possible:

- **`unknowns` in METADATA** — explicit declaration of what remains unknown and must become a SQL condition
- **Intermediate DSL `Detail[]`** — a unified filter representation, independent of database and framework
- **Multiple adapters** (SQL, TypeORM, Django QuerySet) from a single DSL — without logic duplication

The approach is not universal: it requires writing policies in Rego, implementing the converter, and maintaining an SDK for each stack. But when data is large and policies are complex — this is the only architecture where data gravity works for you, not against you.
