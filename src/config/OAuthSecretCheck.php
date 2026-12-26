<?php
declare(strict_types=1);

namespace wise\oauth\config;

use wise\support\config\CheckLevel;
use wise\support\config\CheckResult;
use wise\support\config\ConfigCheckInterface;

/**
 * wise-oauth 平台密钥检测
 *
 * 检测已启用的 OAuth 平台是否配置了必需的 app_secret/client_secret。
 */
class OAuthSecretCheck implements ConfigCheckInterface
{
    /** @var array<string, array{idField: string, secretField: string, secretEnv: string}> */
    private const PLATFORM_KEYS = [
        'wechat_open' => ['idField' => 'app_id',      'secretField' => 'app_secret',     'secretEnv' => 'WECHAT_OPEN_APP_SECRET'],
        'wechat_mp'   => ['idField' => 'app_id',      'secretField' => 'app_secret',     'secretEnv' => 'WECHAT_MP_APP_SECRET'],
        'qq'          => ['idField' => 'app_id',      'secretField' => 'app_secret',     'secretEnv' => 'QQ_APP_SECRET'],
        'github'      => ['idField' => 'client_id',   'secretField' => 'client_secret',  'secretEnv' => 'GITHUB_CLIENT_SECRET'],
        'dingtalk'    => ['idField' => 'app_key',     'secretField' => 'app_secret',     'secretEnv' => 'DINGTALK_APP_SECRET'],
        'gitee'       => ['idField' => 'client_id',   'secretField' => 'client_secret',  'secretEnv' => 'GITEE_CLIENT_SECRET'],
        'google'      => ['idField' => 'client_id',   'secretField' => 'client_secret',  'secretEnv' => 'GOOGLE_CLIENT_SECRET'],
        'weibo'       => ['idField' => 'app_key',     'secretField' => 'app_secret',     'secretEnv' => 'WEIBO_APP_SECRET'],
    ];

    public function __construct(
        private readonly \think\Config $config,
    ) {
    }

    public function id(): string
    {
        return 'wise-oauth:secret';
    }

    public function package(): string
    {
        return 'wise-oauth';
    }

    public function level(): CheckLevel
    {
        return CheckLevel::ERROR;
    }

    public function check(): CheckResult
    {
        $providers = (array) $this->config->get('wise-oauth.platforms', []);
        $warnings = [];

        foreach (self::PLATFORM_KEYS as $platform => $spec) {
            $cfg = $providers[$platform] ?? [];

            // 未启用的平台跳过检测
            if (!($cfg['enabled'] ?? false)) {
                continue;
            }

            // 与 AbstractDriver::getAppId()/getAppSecret() 保持同一别名顺序：
            // 驱动兼容 app_id / client_id / app_key 与 app_secret / client_secret，
            // 配置检查必须同样兼容，否则按 README/连接器写入的别名会被误报缺失。
            $id = $this->firstNonEmpty($cfg, ['app_id', 'client_id', 'app_key', $spec['idField']]);
            $secret = $this->firstNonEmpty($cfg, ['app_secret', 'client_secret', $spec['secretField']]);

            if ($secret === '') {
                $warnings[] = "$platform 已启用但缺少 {$spec['secretEnv']}";
            } elseif ($id === '') {
                $warnings[] = "$platform App ID 未配置";
            }
        }

        // 自定义平台（不在内置映射中）也做通用凭据检查
        foreach ($providers as $platform => $cfg) {
            if (isset(self::PLATFORM_KEYS[$platform]) || !is_array($cfg)) {
                continue;
            }
            if (!($cfg['enabled'] ?? false)) {
                continue;
            }
            $id = $this->firstNonEmpty($cfg, ['app_id', 'client_id', 'app_key']);
            $secret = $this->firstNonEmpty($cfg, ['app_secret', 'client_secret']);
            if ($secret === '') {
                $warnings[] = "{$platform} 已启用但缺少 app_secret/client_secret";
            } elseif ($id === '') {
                $warnings[] = "{$platform} App ID / Client ID / AppKey 未配置";
            }
        }

        // Token 加密密钥：未配置时 encryptIfEnabled() 会在运行时抛 RuntimeException，
        // 前端只会看到"第三方登录失败"，排查成本很高，这里提前在配置体检中暴露。
        if ((bool) $this->config->get('wise-oauth.encrypt_tokens', true)) {
            $encryptKey = (string) ($this->config->get('wise-oauth.encrypt_key')
                ?: $this->config->get('app.app_key', ''));

            if ($encryptKey === '') {
                $warnings[] = 'encrypt_tokens 已开启，但 encrypt_key 与 app.app_key 均为空（Token 无法加密落库）';
            }
        }

        if (!empty($warnings)) {
            return CheckResult::fail(
                'OAuth 平台密钥缺失: ' . implode('; ', $warnings),
                '请在 .env 中设置对应平台的 APP_SECRET / CLIENT_SECRET'
            );
        }

        return CheckResult::ok();
    }

    /**
     * 按优先级读取首个非空配置值
     *
     * @param array<int, string> $keys
     */
    private function firstNonEmpty(array $config, array $keys): string
    {
        foreach (array_unique($keys) as $key) {
            $value = $config[$key] ?? null;
            if (is_string($value) && $value !== '') {
                return $value;
            }
            if (is_int($value) || is_float($value)) {
                return (string) $value;
            }
        }

        return '';
    }
}
