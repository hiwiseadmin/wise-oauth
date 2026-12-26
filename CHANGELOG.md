# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [1.0.4] - 2026-12-26

### 安全修复
- 修复 OAuth 自动创建 Admin/Member 时把空密码哈希为空密码哈希的问题；`hasUsablePassword()` 将空值/历史空密码哈希视为未设置密码。
- 修复禁用/冻结账号可通过 OAuth 登录的问题：登录与绑定流程统一校验本地用户 `status`，禁用账号不再写入会话或签发 JWT。
- State/CSRF 改为 HttpOnly + SameSite=Lax Cookie 随机绑定，不再使用可预测的 UA+Accept-Language 指纹；状态/PKCE 消费支持原子读取。
- 自动关联仅使用第三方明确标记为已验证的邮箱/手机号；解绑事务锁定该用户全部绑定行，修复并发解绑最后两个平台可能删空登录方式。
- OAuth API 异常统一脱敏，业务异常返回可读消息、内部异常仅记录日志；平台跳转/登录前校验平台存在且已启用。

### 新增
- 配置项 `state_store`、`http`（`timeout` / `connect_timeout` / `max_body_bytes`）；`OAUTH_ENCRYPT_KEY` 纳入安装时播种。
- HTTP 客户端支持超时/连接超时/响应体上限、仅允许 http/https、Swoole 协程客户端可用性守卫与 `finally` 关闭，cURL 扩展缺失时友好报错。

### 修复
- 修复自动注册会员写入空 `email` / `mobile` 与唯一索引冲突的问题（无资料时写 NULL）。
- 修复 OAuth 登录成功后未清理登录失败计数、未触发宿主登录事件的问题；移除对已删除列与无效会话键的写入。
- 平台配置检查与驱动统一凭据字段别名，覆盖自定义平台并避免误报；健康检查校验凭据是否配置。
- 修复驱动异常消息缺少 `error_description` / `errmsg` 键时的 Warning，微信公众号性别映射与微信开放平台一致；Gitee 刷新令牌请求补充 `client_id` / `client_secret`。

## [1.0.3] - 2026-11-25

### Fixed
- 用户模型配置指向已卸载包时改为抛出业务异常，不再致命错误；关联映射自动过滤不存在的模型类。

## [1.0.1] - 2024-01-01

- Initial release

[1.0.1]: https://github.com/hiwiseadmin/wise-oauth/releases/tag/v1.0.1

[1.0.3]: https://github.com/hiwiseadmin/wise-oauth/releases/tag/v1.0.3

[Unreleased]: https://github.com/hiwiseadmin/wise-oauth/compare/v1.0.4...HEAD
[1.0.4]: https://github.com/hiwiseadmin/wise-oauth/releases/tag/v1.0.4
