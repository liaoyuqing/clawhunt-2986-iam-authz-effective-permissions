# IAM 接口权限校验与有效权限计算（工单 2986 / S2-IAM-017）

FastAPI 服务：把「员工在当前会所的有效权限」算出来，并以依赖和接口的形式提供给业务路由。
核心是一个权限点对应一个数据范围（org > site > self），同一权限点落在多个角色时取最宽范围；
结果缓存到 Redis（300 秒，按 token_version 自然失效）；敏感权限点每次使用写审计事件。

技术栈：Python 3.11+、FastAPI、SQLAlchemy 2、Alembic、PostgreSQL 16、Redis 7、pytest。
数据库与缓存地址、账号、口令全部来自环境变量，仓库内不含任何凭据。

## 目录结构

```
app/iam/authz.py          有效权限计算、缓存、三个依赖、探针路由工厂、401/403 渲染
app/iam/role_source.py    角色来源：内存桩 + PostgreSQL 只读适配器（同一 AuthzStore 协议）
app/iam/models.py         users / roles / user_roles / role_permissions / permissions / auth_events
app/main.py               应用工厂；APP_ENV=test 时才挂载探针路由
migrations/               Alembic 迁移（SQLite 与 PostgreSQL 16 通用）
tests/                    回归、性能门禁、PostgreSQL/Redis 集成用例
scripts/selfcheck.py      一键回归并输出机器可读门禁行
scripts/run_pg16_checks.py    在真实 PostgreSQL 16 上跑迁移与授权校验（自建 schema，结束即清理）
scripts/run_redis_checks.py   在真实 Redis 上验证缓存键、TTL、轮换与命中耗时
scripts/record_evidence.py    重新生成 docs/checks 下的全部证据日志
docs/checks/              实测日志（pytest、逐条 AC、PG16、Redis、迁移）
```

## 安装

```
python -m venv .venv
.venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

依赖见 requirements.txt：fastapi、pydantic、SQLAlchemy、alembic、redis、uvicorn、psycopg，
测试用 pytest、fakeredis、httpx。默认测试不需要数据库或缓存服务。

## 配置

| 变量 | 作用 |
| --- | --- |
| DATABASE_URL | SQLAlchemy 连接串；未设置时默认 `sqlite:///./iam_authz_dev.db`；PostgreSQL 16 用 `postgresql+psycopg://<user>:<password>@<host>:<port>/<database>` |
| REDIS_URL | Redis 连接串；未设置时退化为进程内 TTL 缓存 |
| APP_ENV | `dev` / `test` / `prod`；只有 `test` 挂载探针路由 |
| X-User-Id / X-Site-Id | 演示用的身份与会所请求头（见「上游对接点」） |
| PG16_URL | 仅 `scripts/run_pg16_checks.py` 与集成用例使用 |
| REDIS_URL | 仅 `scripts/run_redis_checks.py` 与集成用例使用 |

口令只放在运行命令的环境变量里，不写进仓库、日志、README 或截图。
PostgreSQL 连接串里的 `#` 要写成 `%23`（URL 编码）。

## 数据模型与上游对接点

表结构与上游 IAM 同名：`users`、`roles`、`user_roles`（`site_id` 为 NULL 表示 org 级角色）、
`role_permissions`（`permission_code` + `data_scope`）、`permissions`（`is_sensitive` 标记敏感权限）、
`auth_events`（审计）。有效权限的过滤条件：只取当前会所的 site 级角色与全部 org 级角色，
未撤销（`revoked_at IS NULL`）、未过期（`expires_at IS NULL OR expires_at > now`）。

对接点共五处：

1. **身份来源**：`current_principal()` 目前从 `X-User-Id` / `X-Site-Id` 请求头解析，并校验用户存在且启用。
   接入真实网关或 JWT 时只替换这个函数体，`Principal` 的四个字段保持不变，其余代码无需改动。
2. **角色/权限表**：`SqlAuthzStore` 以只读方式查询上表；若上游字段名不同，只改 `app/iam/role_source.py` 的 SQL 映射。
3. **会所上下文**：`X-Site-Id`（或网关注入的 site_id）决定哪些 site 级角色生效；org 级角色的 `site_id` 为 NULL。
4. **会话失效**：`users.token_version` 变化即换缓存 key，旧条目 300 秒后自然过期，无需手动清理。
5. **权限目录**：`permissions` 表决定探针路由集合与敏感标记；新增权限点只要插入一行即可，无需改代码。

本单允许上游 IAM 用接口桩：`role_source.demo_store()` 提供一份虚构数据（org 7、会所 11/12、用户 1001/1002），
不连数据库即可启动与跑测试；生产实现就是同一协议上的 `SqlAuthzStore`。

## 迁移与启动

```
# 设置 DATABASE_URL 后执行迁移（SQLite 与 PostgreSQL 16 通用）
alembic upgrade head

# 启动应用（工厂模式）
uvicorn --factory app.main:create_app
```

`GET /health` → `{"status":"ok","app_env":"dev"}`

`GET /api/iam/me/permissions`（带身份头）→

```json
{"user_id":1001,"org_id":7,"site_id":11,"token_version":1,
 "permissions":{"billing.invoice.read":"self","crm.member.read":"org","crm.member.write":"site","iam.role.manage":"org"}}
```

## 依赖使用示例

```python
from fastapi import APIRouter, Depends

from app.iam.authz import AuthzContext, require_all, require_any, require_permission

router = APIRouter()


@router.post("/api/crm/members/{member_id}")
def update_member(ctx: AuthzContext = Depends(require_permission("crm.member.write"))):
    # ctx.site_id 是当前会所，ctx.data_scope 决定这条数据能操作到哪一层
    return {"site_id": ctx.site_id, "data_scope": ctx.data_scope.value}


@router.get("/api/crm/reports")
def reports(ctx: AuthzContext = Depends(require_any("crm.member.read", "crm.member.export"))):
    return {"permission": ctx.permission, "data_scope": ctx.data_scope.value}


@router.delete("/api/iam/roles/{target_id}")
def delete_role(ctx: AuthzContext = Depends(require_all("iam.role.manage", "crm.member.read"))):
    return {"permission": ctx.permission, "data_scope": ctx.data_scope.value}


app.include_router(router)
```

- `require_permission(code)`：必须拥有该权限点，返回它的范围。
- `require_any(*codes)`：至少命中一个，返回命中的权限点；多个命中时取范围最宽的那个。
- `require_all(*codes)`：全部命中，返回范围最窄的那个（业务上更保守），`permission` 为逗号连接的集合。
- 未登录：401，响应体 `{"error":"unauthenticated"}`。
- 无权限：403，响应体只有两个字段 `{"error":"permission_denied","permission":"<code>"}`。
- 敏感权限点（`permissions.is_sensitive = true`）：每次放行写一条 `auth_events`，含
  `event=sensitive_permission_used`、`permission_code`、请求路径 `path`、目标对象 `target_id`（路径参数或 `target_id` 查询参数）。

## 探针路由（仅测试环境）

```python
from app.iam.authz import build_probe_router

if app_env == "test":
    app.include_router(build_probe_router(service))
```

每个权限点生成一个 `GET /__probe__/{code}`：放行返回 `{"ok":true,"data_scope":"site"}`；
无权限返回上面的两字段 403；`APP_ENV` 不是 `test` 时该路径为 404。

## 缓存契约

- key：`authz:perm:{user_id}:{site_id}:{token_version}`，TTL 300 秒，值为 `{"权限点":"范围"}` 的 JSON。
- 两层缓存：进程内 memo（同 key、同 TTL，避免每次校验都付一次网络往返）+ 共享 Redis。
- token_version 变化 → 新 key → 旧缓存自然失效；Redis 故障时降级为直接读角色表并记 warning，请求不失败。

## 逐条验收与复现

前置：已安装依赖；下面全部命令在仓库根目录执行，默认用例不需要数据库或 Redis。

| AC | 命令 | 预期 | 实测 |
| --- | --- | --- | --- |
| AC1 无权限 403 且响应体只有 error 与 permission | `python -m pytest -q tests -k test_ac1` | 1 passed；403 体恰为 `{"error":"permission_denied","permission":"billing.invoice.read"}` | 1 passed |
| AC2 会所 A 有 member_manager，切到会所 B 后写探针 403 | `python -m pytest -q tests -k test_ac2` | 会所 10 返回 200 + `data_scope=site`；会所 20 返回 403；org 级读权限在会所 20 仍 200 + `org` | 1 passed |
| AC3 同一权限点在 self 与 site 两个角色中，取 site | `python -m pytest -q tests -k test_ac3` | `crm.member.write=site`、`crm.member.read=org`、`crm.member.export=self` | 1 passed |
| AC4 APP_ENV=prod 时探针 404 | `python -m pytest -q tests -k test_ac4` | prod 应用无 `/__probe__/` 路由且请求 404；test 应用同一请求 200 | 1 passed |

全量回归：

```
python -m pytest -v tests
```

未设置 PG16_URL / REDIS_URL 时：`25 passed, 2 skipped`（两个集成用例按设计跳过）。
同时设置两者时：`27 passed`，日志见 `docs/checks/pytest.log`。

门禁与性能：

```
python scripts/selfcheck.py
# AUTHZ OK (ac1..ac4=PASS, cache_hit_us=4, probes=test-only)

python -m pytest -q -s tests/test_authz_perf.py
# PERF_CACHE_HIT_US=4.40  PERF_CACHE_HIT_P95_US=8.70  2 passed
# PERF_SHARED_CACHE_HIT_US=32.30（关闭进程内 memo，只走共享缓存）
```

命中耗时门槛是单次 < 1 毫秒：进程内 memo 实测中位数 4.4 微秒级；仅共享缓存时 32 微秒级。
真实远端 Redis 的 TCP 往返约 38 毫秒（`REDIS_NETWORK_GET_US`），生产同机部署时该往返可忽略；
本单以进程内 memo 保证「缓存命中 < 1 毫秒」在跨机房缓存下也成立。

### 真实 PostgreSQL 16

```
PG16_URL=postgresql+psycopg://<user>:<password>@<host>:<port>/<database> python scripts/run_pg16_checks.py
```

脚本自建 `iam_authz_2986` schema → 跑 `alembic upgrade head` → 造虚构数据 → 校验 →
删除 schema。实测输出（完整日志 `docs/checks/pg16.log`）：

```
PG16_VERSION=PostgreSQL 16.16
PG16_ALEMBIC_EXIT=0
PG16_TABLES=alembic_version,auth_events,permissions,role_permissions,roles,user_roles,users
PG16_AC3_WRITE_SCOPE=site
PG16_AC3_READ_SCOPE=org
PG16_AC2_SITE20_WRITE=denied
PG16_AC2_SITE20_READ=org
PG16_REVOKED_GRANT=absent
PG16_EXPIRED_GRANT=absent
PG16_AUTH_EVENT_ROWS=1
PG16_AUTH_EVENT_TARGET=7
PG16_CLEANUP=ok
PG16_CHECK=OK
```

### 真实 Redis

```
REDIS_URL=redis://:<password>@<host>:<port>/<db> python scripts/run_redis_checks.py
```

实测输出（完整日志 `docs/checks/redis.log`）：

```
REDIS_VERSION=7.2.14
REDIS_CACHE_KEY=authz:perm:1001:11:1
REDIS_TTL_SECONDS=300
REDIS_PAYLOAD_WRITE_SCOPE=True
REDIS_SOURCE_QUERIES=0
REDIS_HIT_MEDIAN_US=3.6
REDIS_ROTATED_KEY_EXISTS=1
REDIS_CLEANUP=ok
REDIS_CHECK=OK
```

脚本只操作 `authz:perm:` 前缀，结束前删除自己写入的 key。

### 证据再生成

```
PG16_URL=... REDIS_URL=... python scripts/record_evidence.py
# EVIDENCE ... 七份日志 + EVIDENCE_RESULT=OK
```

日志覆盖：全量 pytest、逐条 AC、selfcheck 门禁、SQLite 迁移、PG16 迁移与校验、Redis 缓存、集成用例，
见 `docs/checks/`。未提供 PG16_URL / REDIS_URL 时，脚本保留仓库中已有的真实中间件日志而不再改写它们。

## 测试清单

| 文件 | 覆盖 |
| --- | --- |
| tests/test_authz.py | AC1–AC4、401、本人权限接口、缓存 key/TTL/轮换/空集合/故障降级、撤销与过期、require_any/require_all、敏感权限审计、范围排序、SQL 适配器过滤 |
| tests/test_authz_perf.py | 进程内命中 < 1 毫秒、仅共享缓存命中 < 1 毫秒 |
| tests/test_pg16_integration.py | 真实 PostgreSQL 16 上的范围合并与跨会所隔离；真实 Redis 上的缓存命中与 TTL（未设置环境变量时跳过） |

## 已知边界

- 身份解析是可替换的演示桩（请求头）；生产环境替换 `current_principal` 即可，不改授权逻辑。
- 角色与权限表由 IAM 接口桩模拟；本单不实现角色管理的写接口。
- 进程内 memo 与 Redis 同为 300 秒 TTL；撤销角色后最迟 300 秒生效，递增 token_version 可立即失效。
- Redis 不可用时降级为每次读角色表，有专门用例覆盖；此时不满足 < 1 毫秒的命中门槛。
- 性能数字来自共享测试环境，绝对值随机器与网络变化，门槛断言为 < 1 毫秒。