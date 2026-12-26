# wiseadmin/wise-oauth

> 适用：WiseAdmin 1.0+ / PHP 8.1+ / ThinkPHP 8
> 状态：稳定
> 可独立使用：是 —— 驱动与服务提供者可在 ThinkPHP 8 项目中使用；后台/API 控制器由宿主引入对应 Trait 接线
> 直接依赖：`topthink/framework`、`wiseadmin/wise-support`、`ext-curl`、`ext-json`
> 可选依赖：`topthink/think-migration`、`wiseadmin/wise-jwt`
> 生态入口：[WiseAdmin 框架](https://www.wiseadmin.top/) · [文档](https://docs.wiseadmin.top/) · Demo：`composer create-project wiseadmin/framework`

为 ThinkPHP 8 提供的第三方 OAuth 登录能力包——内置微信开放平台、微信公众号、QQ 互联、GitHub、钉钉、Google、微博、码云（Gitee）八个驱动，支持自动关联或创建账号、多平台绑定/解绑，以及 AES-256-CBC 加密存储令牌。

> 本包只提供服务提供者与 Trait 能力，**不内置控制器与路由**（后台/API 入口由宿主控制器引入对应 Trait 接线，见“接入示例”）。

[![PHP Version](https://img.shields.io/badge/PHP-%3E%3D8.1-blue)](https://www.php.net)
[![ThinkPHP](https://img.shields.io/badge/ThinkPHP-%5E8.0-green)](https://www.thinkphp.cn)
[![License](https://img.shields.io/badge/license-Apache%202.0-brightgreen)](LICENSE)
[![Packagist](https://img.shields.io/badge/packagist-wiseadmin%2Fwise--oauth-orange)](https://packagist.org/packages/wiseadmin/wise-oauth)

---

## 特性

| 模块 | 说明 |
|------|------|
| **8 个内置驱动** | 微信开放平台、微信公众号、QQ 互联、GitHub、钉钉、Google、微博、码云（Gitee） |
| **自动登录/注册** | `OAuthUserResolver` 按「unionId → openid → email/mobile（可选）→ 创建新用户」匹配本地账号 |
| **多平台绑定** | 一个本地用户可绑定多个平台；同一用户同一平台只允许一条绑定，同一第三方账号只能绑定一个本地用户 |
| **State/CSRF 防护** | `OAuthStateManager` 使用随机 state + HttpOnly 绑定 Cookie，一次性消费防重放与 login CSRF |
| **PKCE（RFC 7636）** | 仅 Google / GitHub / Gitee 驱动实现，配置 `pkce_enabled` 后自动生效 |
| **Token 加密存储** | `OAuthTokenEncryptor` 使用 AES-256-CBC + HMAC-SHA256 认证加密 access_token / refresh_token |
| **多态绑定表** | `oauth_users` 表（`user_type` + `user_id`），不侵入用户原表 |
| **用户模型 Trait** | `HasOAuth` 为 Admin / Member 模型提供绑定/解绑/查询能力 |
| **控制器 Trait** | `OAuthAdminTrait`（Session + redirect） / `OAuthApiTrait`（JWT + JSON），由宿主控制器引入 |
| **事件** | `OAuthUserLoggedIn` / `OAuthUserRegistered` / `OAuthUserBound` / `OAuthUserUnbound` |
| **Facade** | `wise\oauth\facade\OAuth` 静态代理 `OAuthManager` 全部能力 |

---

## 安装

```bash
composer require wiseadmin/wise-oauth
```

必需扩展：`ext-curl`、`ext-json`。如需执行包内数据库迁移，请确保已安装 `topthink/think-migration`；使用 `OAuthApiTrait` 签发会员 JWT 时需安装并启用 `wiseadmin/wise-jwt`。

发布配置并执行数据库迁移：

```bash
php think vendor:publish
php think migrate:run
```

> `php think vendor:publish` 只发布 `config/wise-oauth.php`；本包没有前端静态资源需要发布。
> 迁移目录由服务提供者 `RegistersMigrations` 自动注册，安装/升级后执行 `php think migrate:run`。

---

## 环境变量与平台配置

服务提供者通过 `EnvSeedProvider` 声明以下 `.env` 键：

- `OAUTH_ENCRYPT_KEY`：Token 加密密钥（安装时随机生成，不覆盖已有值；也可手工配置）
- 各平台凭证（为空占位，由使用方填写）：

| 平台 | 标识 | 配置字段（可省略别名） | `.env` 键 |
|------|------|----------------------|-----------|
| 微信开放平台 | `wechat_open` | `app_id` / `app_secret` | `WECHAT_OPEN_APP_ID`、`WECHAT_OPEN_APP_SECRET` |
| 微信公众平台 | `wechat_mp` | `app_id` / `app_secret` | `WECHAT_MP_APP_ID`、`WECHAT_MP_APP_SECRET` |
| QQ 互联 | `qq` | `app_id` / `app_secret` | `QQ_APP_ID`、`QQ_APP_SECRET` |
| GitHub | `github` | `client_id` / `client_secret` | `GITHUB_CLIENT_ID`、`GITHUB_CLIENT_SECRET` |
| 钉钉 | `dingtalk` | `app_key` / `app_secret` | `DINGTALK_APP_KEY`、`DINGTALK_APP_SECRET` |
| 码云 Gitee | `gitee` | `client_id` / `client_secret` | `GITEE_CLIENT_ID`、`GITEE_CLIENT_SECRET` |
| Google | `google` | `client_id` / `client_secret` | `GOOGLE_CLIENT_ID`、`GOOGLE_CLIENT_SECRET` |
| 微博 | `weibo` | `app_key` / `app_secret` | `WEIBO_APP_KEY`、`WEIBO_APP_SECRET` |

> 驱动对凭据字段名做统一别名读取：ID 依次读取 `app_id` → `client_id` → `app_key`，密钥依次读取 `app_secret` → `client_secret`。`OAuthSecretCheck` 配置检查与驱动口径一致。

`.env` 配置示例（GitHub）：

```dotenv
GITHUB_CLIENT_ID=your-client-id
GITHUB_CLIENT_SECRET=your-client-secret
```

`config/wise-oauth.php` 关键配置（完整注释见包内 `config/wise-oauth.php`）：

```php
return [
    // 用户模型映射（模型需 use HasOAuth；Admin 要求 status=1，Member 按 wise-auth 状态口径）
    'user_models' => [
        'admin'  => \app\admin\model\Admin::class,
        'member' => \plugin\member\model\Member::class,
    ],

    'auto_register'        => true,   // 匹配不到本地账号时自动创建
    'default_admin_roles'  => [],     // 自动注册 Admin 时的默认角色 ID 数组

    // 仅使用第三方明确标记为已验证的邮箱/手机号自动关联已有账号；默认关闭
    'auto_link' => [
        'email'  => false,
        'mobile' => false,
    ],

    'state_ttl'      => 600,           // State 有效期（秒）
    'state_store'    => '',            // State/PKCE 缓存连接名，留空用默认缓存；多机部署建议 Redis
    'pkce_enabled'   => false,         // 仅 Google / GitHub / Gitee 驱动生效
    'encrypt_tokens' => true,          // access_token/refresh_token 加密存储
    'encrypt_key'    => env('OAUTH_ENCRYPT_KEY', null), // 为空时回退 config('app.app_key')

    'rate_limit' => [                  // 按平台 + IP 固定窗口限流
        'enabled'       => true,
        'max_attempts'  => 10,
        'decay_minutes' => 1,
        'store'         => '',         // 计数缓存连接名，留空用默认缓存；多机部署建议 Redis
    ],

    'http' => [                        // 平台 HTTP 请求参数
        'timeout'         => 10,
        'connect_timeout' => 5,
        'max_body_bytes'  => 2097152,
    ],

    'platforms' => [
        'github' => [
            'driver'        => \wise\oauth\driver\GithubDriver::class,
            'client_id'     => env('GITHUB_CLIENT_ID', ''),
            'client_secret' => env('GITHUB_CLIENT_SECRET', ''),
            'redirect_uri'  => 'https://example.com/oauth/callback/github',
            'scopes'        => ['user:email'],
            'enabled'       => true,
        ],
        // 其余平台见 config/wise-oauth.php
    ],

    'circuit' => [                     // 平台级断路器
        'enabled'           => true,
        'store'             => '',     // 熔断状态缓存连接，留空用默认缓存
        'failure_threshold' => 5,
        'timeout'           => 30,
        'key_prefix'        => 'wise_oauth:cb',
    ],
];
```

> 密钥留空时 `encrypt_tokens=true` 会在加密令牌时抛 `RuntimeException`，可通过 `OAUTH_ENCRYPT_KEY` 或 `encrypt_key` 配置；配置检查项 `wise-oauth:secret` 会提示缺失。
> 微信小游戏（`Platform::WECHAT_MINIGAME`）不使用驱动，也不需要在 `platforms` 中配置：小游戏登录拿到 openid 后直接构造 `OAuthUserInfo` 传给 `OAuthManager::loginOrRegister()`。

---

## 接入示例

### 1. 用户模型接入（HasOAuth Trait）

```php
namespace app\admin\model;

use think\Model;
use wise\oauth\traits\HasOAuth;

class Admin extends Model
{
    use HasOAuth;

    // 可选：覆盖默认 user_type（默认取类名小写：Admin → admin，Member → member）
    public function getOAuthUserType(): string
    {
        return 'admin';
    }
}
```

`HasOAuth` 提供的公开方法：

| 方法 | 说明 |
|------|------|
| `oauthBindings()` | 多态一对多关联（`OAuthUserModel`） |
| `getOAuthBindings()` | 获取全部绑定记录（`OAuthUserModel[]`） |
| `hasOAuthBinding(string $platform)` | 是否已绑定指定平台 |
| `getOAuthBinding(string $platform)` | 获取指定平台绑定记录或 `null` |
| `getBoundPlatforms()` | 已绑定平台标识列表 |
| `getOAuthBindingCount()` | 绑定数量 |
| `getOAuthUserType()` | 多态类型标识 |
| `unbindOAuth(string $platform)` | 解绑指定平台（委托 Facade） |
| `getOAuthBindingsForDisplay()` | 脱敏后的展示用数组 |

### 2. 直接调用 Facade

```php
use wise\oauth\facade\OAuth;

// 1) 生成授权跳转地址（redirect_uri 为 null 时使用平台配置值）
$authUrl = OAuth::getAuthUrl('github');

// 2) 回调中校验 state、调用驱动换取标准化用户信息
$userInfo = OAuth::handleCallback('github', $code, $state);

// 3) 登录或注册：返回 ['oauth_user' => OAuthUserModel, 'local_user' => Model, 'is_new' => bool]
$result = OAuth::loginOrRegister($userInfo, 'admin');

$localUser = $result['local_user']; // Admin / Member 模型实例
$isNew     = $result['is_new'];

// 4) 绑定 / 解绑 / 查询
$binding = OAuth::bindUser($userId, 'admin', $userInfo);
OAuth::unbindUser($userId, 'admin', 'github');
$bound = OAuth::hasBinding($userId, 'admin', 'github');
$bindings = OAuth::getUserBindings($userId, 'admin');
$platforms = OAuth::getEnabledPlatforms(); // [['key' => 'github', 'name' => 'GitHub'], ...]
$driver = OAuth::driver('github');         // OAuthDriverInterface
```

`loginOrRegister()` 会校验本地用户状态（Admin `status=1`；Member 按 `wise-auth.member_status_field` / `member_active_status`），禁用/冻结账号会抛 `OAuthException`。

### 3. 后台控制器接入（OAuthAdminTrait）

`OAuthAdminTrait` 要求宿主控制器提供 `$this->success()` / `$this->error()`，并自行注册路由与权限；建议将 `oauthRedirect`、`oauthCallback` 加入 wise-auth 白名单：

```php
use wise\oauth\traits\OAuthAdminTrait;

class OAuthController extends BaseController
{
    use OAuthAdminTrait;

    // GET  /admin/oauth/redirect/:platform  → oauthRedirect()
    // GET  /admin/oauth/callback/:platform  → oauthCallback()
    // GET  /admin/oauth/platforms           → oauthPlatforms()
    // GET  /admin/oauth/bindings            → oauthBindings()
    // POST /admin/oauth/bind/:platform      → oauthBind()
    // POST /admin/oauth/unbind/:platform    → oauthUnbind()
}
```

`oauthCallback()` 校验 state 后调用 `loginOrRegister($userInfo, 'admin')`，写入宿主 Admin 会话所需 Session 键并重定向 `/admin/index`；失败回跳 `/admin/login` 并 flash `oauth_error`。宿主应确保绑定的 Admin 模型有 `status`、`last_login_time`、`last_login_ip` 字段。

### 4. API 控制器接入（OAuthApiTrait）

`OAuthApiTrait` 要求控制器提供 `success()/error()`，`oauthLogin` 需要 `wiseadmin/wise-jwt` 提供 `jwt.provider`；绑定的会员令牌通过当前请求的 `api` 守卫（Bearer）识别：

```php
use wise\oauth\traits\OAuthApiTrait;

class OAuthController extends ApiController
{
    use OAuthApiTrait;

    // GET  /api/oauth/auth/:platform     → oauthAuthUrl()  （支持 redirect_uri 校验）
    // POST /api/oauth/login/:platform    → oauthLogin()    （code + state 换 JWT）
    // GET  /api/oauth/platforms          → oauthApiPlatforms()
    // GET  /api/oauth/bindings           → oauthApiBindings()  [需 JWT]
    // POST /api/oauth/bind/:platform     → oauthApiBind()      [需 JWT]
    // POST /api/oauth/unbind/:platform   → oauthApiUnbind()    [需 JWT]
}
```

`redirect_uri` 只能等于服务端平台配置值，传入其他地址会被拒绝。`oauthLogin()` 返回 `token`、`user`、`is_new`、`platform`、`platform_name`。

### 5. OAuthUserInfo 结构

```php
use wise\oauth\entity\OAuthUserInfo;

$info = new OAuthUserInfo();
$info->platform       = 'github';   // 平台标识
$info->openid         = '12345';    // 平台用户唯一标识
$info->unionId        = null;       // 跨应用统一 ID（微信/钉钉等）
$info->nickname       = 'octocat';
$info->avatar         = 'https://...';
$info->email          = 'a@example.com';
$info->emailVerified  = true;       // 是否平台已标记邮箱已验证
$info->mobile         = null;
$info->mobileVerified = false;      // 是否平台已标记手机号已验证
$info->gender         = null;       // male / female
$info->accessToken    = '...';
$info->refreshToken   = null;
$info->expiresIn      = 7200;
$info->raw            = [];         // 原始响应（敏感令牌字段由驱动剥离）
```

也支持 `OAuthUserInfo::fromArray([...])`（键名：`platform/openid/union_id/nickname/avatar/email/mobile/gender/email_verified/mobile_verified/access_token/refresh_token/expires_in/raw`）与 `toArray()`。

### 6. 事件监听

```php
// app/event.php
return [
    'listen' => [
        \wise\oauth\event\OAuthUserRegistered::class => [
            \app\listener\SendWelcomeEmail::class,
            \app\listener\GrantDefaultRole::class,
        ],
        \wise\oauth\event\OAuthUserLoggedIn::class => [
            \app\listener\RecordLoginHistory::class,
        ],
        \wise\oauth\event\OAuthUserBound::class => [
            \app\listener\NotifyBinding::class,
        ],
        \wise\oauth\event\OAuthUserUnbound::class => [
            \app\listener\NotifyUnbinding::class,
        ],
    ],
];
```

事件对象属性：`OAuthUserLoggedIn` / `OAuthUserRegistered` / `OAuthUserBound` 携带 `user`（本地模型）、`binding`（`OAuthUserModel`）、`oauthInfo`（`OAuthUserInfo`）；`OAuthUserUnbound` 携带 `userId`、`userType`、`platform`。

### 7. 自定义驱动

自定义驱动应继承 `AbstractDriver`（实现 `OAuthConnectorInterface`）并实现接口的完整签名（含可选参数）：

```php
use wise\oauth\driver\AbstractDriver;
use wise\oauth\entity\OAuthUserInfo;

class CustomOAuthDriver extends AbstractDriver
{
    public function getPlatform(): string { return 'custom'; }
    public function getPlatformName(): string { return '自定义平台'; }
    public function getDefaultScopes(): array { return ['read']; }

    public function getAuthUrl(
        string $state,
        ?string $redirectUri = null,
        ?string $codeChallenge = null,
        ?string $codeChallengeMethod = null
    ): string {
        return 'https://custom-oauth.com/authorize?' . http_build_query([
            'client_id'    => $this->getAppId(),
            'redirect_uri' => $this->getRedirectUri($redirectUri),
            'state'        => $state,
        ]);
    }

    public function getUser(
        string $code,
        ?string $state = null,
        ?string $redirectUri = null,
        ?string $codeVerifier = null
    ): OAuthUserInfo {
        // 1. 用 code 换取 access_token（需要 JSON 请求时传 Content-Type: application/json）
        $tokenResponse = $this->httpPost('https://custom-oauth.com/token', [
            'client_id'     => $this->getAppId(),
            'client_secret' => $this->getAppSecret(),
            'code'          => $code,
        ]);

        // 2. 用 access_token 获取用户信息
        $userResponse = $this->httpGet('https://custom-oauth.com/user', [
            'Authorization' => 'Bearer ' . ($tokenResponse['access_token'] ?? ''),
        ]);

        $info = new OAuthUserInfo();
        $info->platform      = $this->getPlatform();
        $info->openid        = (string) ($userResponse['id'] ?? '');
        $info->nickname      = $userResponse['name'] ?? '';
        $info->avatar        = $userResponse['avatar'] ?? '';
        $info->email         = $userResponse['email'] ?? null;
        $info->emailVerified = (bool) ($userResponse['email_verified'] ?? false);
        $info->accessToken   = (string) ($tokenResponse['access_token'] ?? '');
        $info->refreshToken  = $tokenResponse['refresh_token'] ?? null;
        $info->expiresIn     = isset($tokenResponse['expires_in']) ? (int) $tokenResponse['expires_in'] : null;
        $info->raw           = $userResponse;

        return $info;
    }

    public function refreshToken(string $refreshToken): array
    {
        $response = $this->httpPost('https://custom-oauth.com/token', [
            'grant_type'    => 'refresh_token',
            'refresh_token' => $refreshToken,
            'client_id'     => $this->getAppId(),
            'client_secret' => $this->getAppSecret(),
        ]);

        return [
            'access_token'  => $response['access_token'] ?? '',
            'refresh_token' => $response['refresh_token'] ?? $refreshToken,
            'expires_in'    => (int) ($response['expires_in'] ?? 0),
        ];
    }
}
```

在 `config/wise-oauth.php` 的 `platforms.custom` 中配置 `driver => CustomOAuthDriver::class`、凭据与 `redirect_uri`，并设置 `enabled => true` 即可被驱动发现与配置体检管理。

---

## 行为与安全说明

- **禁用账号拒绝登录**：`loginOrRegister()` 校验本地用户状态，禁用/冻结的 Admin/Member 无法通过 OAuth 获取会话或令牌。
- **空密码账号**：OAuth 自动创建的账号不设置可用密码（宿主模型 `setPasswordAttr('')` 保留空串；包内对第三方模型做兜底），`ensureLoginMethod()` 会将空值/历史空密码哈希视为“无密码”，解绑最后一个登录方式前要求存在真实密码或保留其他绑定。
- **自动关联**：仅对驱动明确标记 `emailVerified=true` / `mobileVerified=true` 的资料生效（例如 GitHub verified 主邮箱、Google `email_verified`、Gitee confirmed 邮箱、钉钉账号手机号）；默认关闭。
- **State 绑定**：State 与 HttpOnly + SameSite=Lax 的 `wise_oauth_binding` Cookie 随机 nonce 绑定并一次性消费；多机部署请为 `state_store` 配置共享缓存（Redis）。
- **HTTP**：普通环境使用 cURL（需 `ext-curl`），Swoole 协程内使用协程 HTTP 客户端；启用 SSL 校验、仅允许 http/https、限制响应体大小并支持超时配置；按平台可选断路器。
- **令牌加密**：`encrypt_tokens=true` 时使用 AES-256-CBC + HMAC-SHA256，未配置密钥且无 `app.app_key` 时会明确抛异常，不回退明文。切换加密开关只影响新写入；已有 `aes$` 密文在关闭加密后不会被自动解密，建议不要中途关闭。
- **迁移**：包内迁移由 `RegistersMigrations` 自动注册，`php think migrate:run` 执行。

---

## 目录结构

```
wise-oauth/
├── composer.json
├── config/
│   └── wise-oauth.php                  # 默认配置
├── database/
│   └── migrations/
│       └── 20251022000001_create_oauth_users_table.php
├── src/
│   ├── OAuthServiceProvider.php        # 服务提供者（配置/迁移/检查/事件/扩展点）
│   ├── OAuthManager.php                # 核心编排器
│   ├── OAuthStateManager.php           # State/CSRF（Cookie 绑定）与 PKCE
│   ├── OAuthTokenEncryptor.php         # Token 加密器（AES-256-CBC + HMAC）
│   ├── OAuthUserResolver.php           # 用户解析、建号、登录方式保护
│   ├── config/
│   │   └── OAuthSecretCheck.php        # 平台密钥/加密密钥配置检查
│   ├── contract/
│   │   ├── OAuthDriverInterface.php
│   │   └── OAuthConnectorInterface.php
│   ├── driver/
│   │   ├── AbstractDriver.php
│   │   ├── DingtalkDriver.php
│   │   ├── GiteeDriver.php
│   │   ├── GithubDriver.php
│   │   ├── GoogleDriver.php
│   │   ├── QqDriver.php
│   │   ├── WechatMpDriver.php
│   │   ├── WechatOpenDriver.php
│   │   └── WeiboDriver.php
│   ├── entity/
│   │   └── OAuthUserInfo.php
│   ├── enums/
│   │   └── Platform.php
│   ├── event/
│   │   ├── OAuthUserBound.php
│   │   ├── OAuthUserLoggedIn.php
│   │   ├── OAuthUserRegistered.php
│   │   └── OAuthUserUnbound.php
│   ├── exception/
│   │   ├── ErrorCode.php
│   │   ├── OAuthBindingException.php
│   │   ├── OAuthDriverNotFoundException.php
│   │   ├── OAuthException.php
│   │   └── ServiceUnavailableException.php
│   ├── facade/
│   │   └── OAuth.php
│   ├── model/
│   │   └── OAuthUserModel.php
│   ├── service/
│   │   └── HttpClient.php
│   ├── subscribe/
│   │   └── OAuthEventSubscriber.php
│   └── traits/
│       ├── HasOAuth.php
│       ├── OAuthAdminTrait.php
│       ├── OAuthApiTrait.php
│       └── OAuthConnectorTrait.php
└── tests/
    └── Unit/                           # PHPUnit 单元测试
```

---

## 依赖关系

- **必需**：`php >=8.1`、`topthink/framework ^8.0`、`wiseadmin/wise-support 1.0.*`、`ext-curl`、`ext-json`
- **可选**：`topthink/think-migration`（执行数据库迁移）、`wiseadmin/wise-jwt`（`OAuthApiTrait` 签发会员 JWT 令牌）
- **迁移**：`oauth_users` 绑定表由服务提供者自动注册迁移目录，安装/升级后执行 `php think migrate:run`

## 许可证

Apache-2.0（见 `LICENSE`）
