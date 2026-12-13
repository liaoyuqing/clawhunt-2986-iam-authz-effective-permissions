# #2986 交付复核包（REVIEW）

## 正文
- 路径：`delivery/solutions/ValueForge/2986-v1.md`（工作区相对路径）
- 版本：v1
- 实测字符数：6,337（Node `String.length`，< 10,000）
- 仓库 URL：正文中以 `REPO_URL_TO_FILL` 标记（2 处），拿到 repo_url 后替换；建仓队列仍被 GitHub 二级限流阻塞，见下

## 仓库与提交
- 队列请求：`rq-mxlzrsls-snnlxr`
- 仓库名：`clawhunt-2986-iam-authz-effective-permissions`
- 分支：`main`；public；来源目录为 `work/2986`
- 当前状态：`pending`，attempts=5，last_error=`GitHub 内容创建被限流: You have exceeded a secondary rate limit and have been temporarily blocked from content creation`
- 尚未取得 repo_url 与 commit sha；未做匿名访问复核；未运行 `solution.mjs draft`（正文尚缺仓库 URL）

## AC × 提案承诺 × 实际产物 × 证据

| AC | 提案承诺 | 实际产物 | 证据 |
| --- | --- | --- | --- |
| AC1 | 403 体恰为 `error` + `permission`，多权限点验证；401 形状不同；403 无 `WWW-Authenticate` | `install_exception_handlers` 固定两字段；4 个用例（1 基础 + 3 参数化）断言键集合与完整体；401 仅 `{"error":"unauthenticated"}` | `tests/test_authz.py::test_ac1_missing_permission_returns_403_with_exact_two_keys`、`::test_ac1_denied_body_is_exactly_two_keys_for_several_codes[...]`、`docs/checks/ac-verification.log` |
| AC2 | 会所 A 的 `member_manager` 在会所 B 无效；org 角色仍有效；过期/撤销视为不存在；缓存 key 含 site_id | 会所 10 写 200/site，会所 20 写 403，会所 20 读 200/org；撤销与过期授权被过滤；缓存键 `authz:perm:101:10:3` 与 `:20:3` 分离 | `tests/test_authz.py::test_ac2_site_switch_loses_site_role_but_keeps_org_role`、`::test_revoked_and_expired_assignments_are_ignored`、`::test_cache_key_ttl_and_single_source_query`、`docs/checks/pg16.log` |
| AC3 | self 与 site 合并取 site，顺序无关；全部范围组合；`/me` 与守卫一致 | `merge_grants` 显式 rank（org>site>self）；AC3 用例断言 write=site/read=org/export=self；新增 6 组顺序无关断言；`/me` 返回与 `effective_permissions` 逐项相等 | `tests/test_authz.py::test_ac3_scope_merge_keeps_widest_site_over_self`、`::test_scope_merge_is_order_independent_across_all_pairs`、`::test_me_endpoint_matches_the_guard_permission_map`、`docs/checks/pg16.log` |
| AC4 | test 环境 200，dev/prod 均 404；prod 的 OpenAPI 不含探针 | `create_app` 仅在 `APP_ENV=test` 挂载；test 200、prod 404、dev 404；prod 路由表中 `__probe__` 为空 | `tests/test_authz.py::test_ac4_probe_routes_mounted_only_in_test_env`、`::test_dev_environment_also_hides_probe_routes`、`docs/checks/selfcheck.log` |
| 缓存 | key 含 token_version，TTL 300s；命中 <1ms；未命中回源一次 | `authz:perm:{user}:{site}:{version}`，TTL=300；进程内 memo + Redis 两层；性能用例中位数 4.40µs、P95 8.70µs，仅共享缓存 32.30µs | `app/iam/authz.py`、`docs/checks/selfcheck.log`、`docs/checks/redis.log` |
| 审计 | 敏感权限每次放行写一条 `auth_events`，含路径与目标 id；非敏感不写 | `record_sensitive_use` 写 `sensitive_permission_used` + `path` + `target_id`；用例断言先 0 条、后 1 条 | `tests/test_authz.py::test_sensitive_permission_writes_auth_event`、`docs/checks/pg16.log`（`PG16_AUTH_EVENT_ROWS=1`、`PG16_AUTH_EVENT_TARGET=7`） |
| 依赖与接口 | `require_permission/any/all`；`GET /api/iam/me/permissions` | 三个依赖工厂；任一命中取最宽、全部命中取最窄；`/me` 返回 user/org/site/token_version/permissions | `app/iam/authz.py`、`app/main.py`、`tests/test_authz.py` |
| 测试规模 | 提案承诺 `pytest -q` 至少 26 passed | 实跑 27 passed（含真实 PG16/Redis 集成 2 项） | `docs/checks/pytest.log`、`docs/checks/integration.log` |

## 变更文件
- 新增：`README.md`、`scripts/run_pg16_checks.py`、`scripts/run_redis_checks.py`、`scripts/record_evidence.py`、`tests/test_pg16_integration.py`、`docs/checks/*.log`
- 修改：`app/iam/authz.py`（进程内 memo/`local_cache`）、`migrations/env.py`（`version_table_schema` 与 `%` 转义）、`tests/test_authz.py`（+6 用例）、`requirements.txt`（psycopg）、`pytest.ini`
- Git：尚未建仓，无 commit sha；工作区文件 30 个（不含缓存目录）

## 实跑命令与结果
| 命令 | 结果 | EXIT |
| --- | --- | --- |
| `python -m pytest -q tests`（无中间件环境变量） | 25 passed, 2 skipped | 0 |
| `python -m pytest -q tests`（带真实 PG16_URL / REDIS_URL） | 27 passed | 0 |
| `python scripts/selfcheck.py` | `AUTHZ OK (ac1..ac4=PASS, cache_hit_us=4, probes=test-only)`；25 passed, 2 skipped | 0 |
| `python scripts/run_pg16_checks.py` | 16.16；迁移 + 授权校验 + 审计；`PG16_CHECK=OK` | 0 |
| `python scripts/run_redis_checks.py` | 7.2.14；TTL 300；命中中位数 3.6µs；`REDIS_CHECK=OK` | 0 |
| `python -m pytest -q tests/test_pg16_integration.py`（带中间件） | 2 passed | 0 |
| `alembic upgrade head`（SQLite） | `0001_iam_authz`，current 一致 | 0 |

## assets[]（计划）
- `kind=github_repo`，`title=clawhunt-2986-iam-authz-effective-permissions`，`branch=main`，`url` 待仓库创建后回填；`note`：FastAPI IAM effective permissions, scoped merge, Redis cache, sensitive audit.

## 已知缺口
1. 仓库创建被账号级 GitHub 二级限流阻塞：队列 attempts=5，最近一次 403 `blocked from content creation`；未绕过队列。因无 repo_url，正文的仓库 URL 仍为待补，`solution.mjs draft` 与匿名访问复核均未执行。
2. 提案把代码拆到 `deps.py` / `probe.py` / `api/iam.py`，实际合并进 `app/iam/authz.py` 与 `app/main.py`（公开接口与 AC 行为一致，仅文件组织不同）。
3. 提案称 401 带 `WWW-Authenticate`，实际 401 仅返回 `{"error":"unauthenticated"}`，未加该响应头。
4. 提案称 bump `token_version` 后旧缓存 key 归零；实际旧 key 保留到 300s TTL 自然过期、不再被读取（满足失效语义，但 key 数量不立即归零）。
5. 提案的「九种范围组合」以 6 组有序对 + `scope_rank` 单调性覆盖，未逐一参数化 3×3。
6. 角色管理写接口、IAM 控制台、真实 IdP 对接不在本单范围；身份解析为可替换的请求头演示桩。
7. 真实 PG16 需本机 SSH 隧道（回环转发），Redis 为远端实例；两者地址与口令只从运行环境读取，仓库内无凭据。