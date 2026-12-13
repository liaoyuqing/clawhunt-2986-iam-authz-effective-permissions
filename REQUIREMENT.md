# REQUIREMENT — #2986【S2-IAM-017】会员空间平台 · 接口权限校验依赖与有效权限计算

## 订单事实
- pid 2986，category=security，difficulty=hard，escrow=funded 11700 分（¥117），参考价 15000 分
- assignment_deadline=2026-12-16T13:13:08Z（成交后 72 小时交付窗口），delivery_channel=platform_only，repo_visibility=public
- 交付方式：代码（GitHub 仓库，URL 必须写进正文）+ README（运行与验证方法）

## 本单要什么（原文要点）
实现 `app/iam/authz.py`：
① `effective_permissions(user_id, site_id) -> dict[permission_code, data_scope]`：取员工在当前会所生效的 site 级角色（user_roles.site_id 等于当前会所、未撤销、未过期）与全部 org 级角色，合并其 role_permissions；同一权限点出现在多个角色时取**最宽**的数据范围（org > site > self）；结果缓存 Redis（key `authz:perm:{user_id}:{site_id}:{token_version}`，TTL 300 秒），token_version 变化后自然失效。
② FastAPI 依赖 `require_permission(code) -> AuthzContext`（user_id、org_id、site_id、permission、data_scope）：未登录返回 401；无该权限点返回 403，响应体**只有** `{error: 'permission_denied', permission: code}`，不泄露其他权限信息。
③ 组合依赖 `require_any(*codes)` 与 `require_all(*codes)`。
④ 敏感权限点（is_sensitive=true）每次使用写 `auth_events`（sensitive_permission_used，含接口路径与目标对象 ID）。
⑤ 回归测试用探针：`build_probe_router()` 为每个权限点生成 `GET /__probe__/{code}`（通过时返回 `{ok: true, data_scope}`），**只在 APP_ENV=test 时挂载**。
⑥ `GET /api/iam/me/permissions` 返回当前会所下本人的有效权限点与范围，供前端控制按钮显示。
性能：缓存命中时单次校验 < 1 毫秒。

## 验收条款（逐条必须可验证）
AC1 无权限访问返回 403，响应体只含 error 与 permission 两个字段（测试断言）
AC2 员工在会所 A 有 member_manager、在会所 B 没有，切到会所 B 访问 crm.member.write 探针返回 403
AC3 同一权限点在两个角色中分别为 self 与 site 时，有效范围为 site（测试断言）
AC4 APP_ENV=prod 时 /__probe__/ 路由返回 404（测试断言）

## 交付物（原文）
authz.py、三个依赖（require_permission / require_any / require_all）、探针路由工厂、敏感权限留痕、本人权限接口、pytest 测试与基准测试、README（依赖使用示例）

## 硬约束
- 技术栈 Python 3.11+ / FastAPI / SQLAlchemy 2 / Alembic / PostgreSQL 16 / Redis；配置与密钥只从环境变量读取；不得引入向境外发送数据的第三方 SDK
- 依赖 S2-INFRA、IAM 上游（角色/权限表）可先用**接口桩或 mock**，并在 README 写明对接点
- 只用虚构测试数据；不出现客户名称
- 正文 <10000 字符且**必须含仓库 URL**（平台只读正文链接）
- 仓库不得含密钥、真实个人信息