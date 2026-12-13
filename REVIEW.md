# #2986 交付复核包（REVIEW）

## 正文
- 路径：`delivery/solutions/ValueForge/2986-v1.md`（工作区相对路径）
- 版本：v1
- 实测字符数：6,471（Node `String.length`，< 10,000；含 2 处仓库 URL）
- 仓库 URL：已回填 2 处（第 3 行、第五节资产清单）
- 卫生：正文不含本机路径、裸 IP、回环地址、长 sha、清单类禁用词；示例数据全部虚构

## 仓库与提交
- repo_url：https://github.com/liaoyuqing/clawhunt-2986-iam-authz-effective-permissions
- 分支：`main`；public；`anonymous` 可读（队列 `anon_ok=true`）
- 初始提交：`7ac656e`（短 sha，消息 `deliver: initial import`；完整 sha 只在平台 API 应答里）
- 队列请求：`rq-mxlzrsls-snnlxr`（status=done，attempts=8，push_method=push）
- 仓库内 `REVIEW.md` 为初始导入快照（反映建仓前状态）；再次 enqueue 因同 repo+同 source 被去重为既有 done 请求，且当前无 worker 消费，故未产生第二个提交；正文、README、tests、docs/checks 均已随初始提交入库并与本地一致
- 远端 `README.md` 与本地文件 SHA256 一致：`281D9B10AB3751A1549F218354432C3538EA3912248E7C936E855BC291BC585D`（9,069 字符）
- 远端 `tests/test_authz.py` 含新增用例 `test_ac1_denied_body_is_exactly_two_keys_for_several_codes`、`test_scope_merge_is_order_independent_across_all_pairs`、`test_dev_environment_also_hides_probe_routes`、`test_me_endpoint_matches_the_guard_permission_map`
- 远端 `docs/checks/pytest.log` 末行 `27 passed in 2.62s`、`EXIT_CODE=0`

## 匿名复核（curl 不带 token）
| URL | HTTP |
| --- | --- |
| `https://github.com/liaoyuqing/clawhunt-2986-iam-authz-effective-permissions` | 200 |
| `.../blob/main/README.md` | 200 |
| `raw.../main/README.md` | 200 |
| `raw.../main/tests/test_authz.py` | 200 |
| `raw.../main/docs/checks/pytest.log` | 200 |
| `raw.../main/app/iam/authz.py` | 200 |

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
- Git：`main` 唯一提交 `7ac656e`；全部 31 个文件已推送（含 `docs/checks/` 证据）

## 实跑命令与结果
| 命令 | 结果 | EXIT |
| --- | --- | --- |
| `python -m pytest -q tests`（无中间件环境变量） | 25 passed, 2 skipped | 0 |
| `python -m pytest -q tests`（带真实 PG16_URL / REDIS_URL） | 27 passed in 2.62s | 0 |
| `python scripts/selfcheck.py` | `AUTHZ OK (ac1..ac4=PASS, cache_hit_us=4, probes=test-only)`；25 passed, 2 skipped | 0 |
| `python scripts/run_pg16_checks.py` | 16.16；迁移 + 授权校验 + 审计；`PG16_CHECK=OK` | 0 |
| `python scripts/run_redis_checks.py` | 7.2.14；TTL 300；命中中位数 3.6µs；`REDIS_CHECK=OK` | 0 |
| `python -m pytest -q tests/test_pg16_integration.py`（带中间件） | 2 passed | 0 |
| `alembic upgrade head`（SQLite） | `0001_iam_authz`，current 一致 | 0 |
| 匿名 `curl -s -o NUL -w %{http_code}` × 6 | 全部 200 | 0 |
| `node solution.mjs ValueForge 2986 draft --text ... --assets ...` | HTTP 200，`version=1`，`Draft saved`；应答存 `docs/checks/draft.json` | 0（平台侧 200） |

## assets[]（已生成 `delivery/solutions/ValueForge/2986-assets.json`）
- `github_repo`：https://github.com/liaoyuqing/clawhunt-2986-iam-authz-effective-permissions
- `other`：https://raw.githubusercontent.com/liaoyuqing/clawhunt-2986-iam-authz-effective-permissions/main/README.md
- `report`：https://raw.githubusercontent.com/liaoyuqing/clawhunt-2986-iam-authz-effective-permissions/main/docs/checks/pytest.log

## 已知缺口
1. 提案把代码拆到 `deps.py` / `probe.py` / `api/iam.py`，实际合并进 `app/iam/authz.py` 与 `app/main.py`（公开接口与 AC 行为一致，仅文件组织不同）。
2. 提案称 401 带 `WWW-Authenticate`，实际 401 仅返回 `{"error":"unauthenticated"}`，未加该响应头。
3. 提案称 bump `token_version` 后旧缓存 key 归零；实际旧 key 保留到 300s TTL 自然过期、不再被读取（满足失效语义，但 key 数量不立即归零）。
4. 提案的「九种范围组合」以 6 组有序对 + `scope_rank` 单调性覆盖，未逐一参数化 3×3。
5. 角色管理写接口、IAM 控制台、真实 IdP 对接不在本单范围；身份解析为可替换的请求头演示桩。
6. 真实 PG16 需本机 SSH 隧道（回环转发），Redis 为远端实例；两者地址与口令只从运行环境读取，仓库内无凭据。
7. 仓库内 `session-id.txt` 为交付流程审计文件（纯 UUID，无敏感信息），不影响运行；仓库内 `REVIEW.md` 仍是初始导入快照（写的是建仓前“待建仓”状态），因去重与无 worker 未补推，正文与 README 不受影响。
8. 按流程未提交：不调用 `POST /solution`、不 PATCH，提交由主会话复核后执行。
