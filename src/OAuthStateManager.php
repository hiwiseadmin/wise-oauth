<?php
declare(strict_types=1);

namespace wise\oauth;

use think\facade\Cache;

/**
 * OAuth State 管理器
 *
 * 生成并校验 state 参数，防止 CSRF 攻击。
 *
 * 工作原理：
 * 1. 生成随机 state，绑定当前浏览器的 HttpOnly 绑定 Cookie（一次性随机 nonce），
 *    联动存入缓存（TTL 默认 600 秒）
 * 2. 回调时校验 state 是否存在，且请求携带的绑定 Cookie nonce 与缓存中哈希一致
 * 3. 校验成功后立即消费（一次性），防止重放攻击
 *
 * PKCE 扩展（可选）：
 * 生成 code_verifier + code_challenge，state 关联 verifier，
 * 回调时取出 verifier 回传给驱动换取 token（challenge 由平台侧校验）。
 */
class OAuthStateManager
{
    /** @var string 缓存键前缀 */
    protected string $prefix = 'oauth:state:';

    /** @var string PKCE 缓存键前缀 */
    protected string $pkcePrefix = 'oauth:pkce:';

    /** @var string 浏览器绑定 Cookie 名 */
    public const BINDING_COOKIE = 'wise_oauth_binding';

    /**
     * 生成 state 令牌
     *
     * @return string 32 字节随机十六进制字符串
     */
    public function generate(): string
    {
        $state = bin2hex(random_bytes(32));
        $this->storeState($state, $this->stateTtl());

        return $state;
    }

    /**
     * 校验 state 令牌（一次性消费 + 浏览器 Cookie 绑定）
     *
     * @param  string $state 回调携带的 state
     * @return bool   是否有效
     */
    public function validate(string $state): bool
    {
        if ($state === '') {
            return false;
        }

        $cache = $this->cacheStore();
        $key   = $this->prefix . $state;
        $stored = $this->consume($cache, $key);

        if ($stored === null) {
            return false;
        }

        $nonce = $this->bindingNonce(false);
        if ($nonce === null || $nonce === '') {
            return false;
        }

        return hash_equals((string) $stored, hash('sha256', $nonce));
    }

    /**
     * 生成 PKCE 增强的 state 令牌
     *
     * 返回 code_verifier 和 code_challenge，驱动需将 challenge 附加到授权 URL。
     *
     * @return array ['state' => '...', 'code_verifier' => '...', 'code_challenge' => '...']
     */
    public function generateWithPkce(): array
    {
        $state        = bin2hex(random_bytes(32));
        $codeVerifier = bin2hex(random_bytes(64));
        $codeChallenge = rtrim(
            strtr(
                base64_encode(hash('sha256', $codeVerifier, true)),
                '+/',
                '-_'
            ),
            '='
        );

        $ttl = $this->stateTtl();
        $this->storeState($state, $ttl);
        $this->cacheStore()->set($this->pkcePrefix . $state, $codeVerifier, $ttl);

        return [
            'state'          => $state,
            'code_verifier'  => $codeVerifier,
            'code_challenge' => $codeChallenge,
        ];
    }

    /**
     * 获取 PKCE code_verifier（一次性消费）
     *
     * @param  string $state
     * @return string|null
     */
    public function getCodeVerifier(string $state): ?string
    {
        $key = $this->pkcePrefix . $state;
        $verifier = $this->consume($this->cacheStore(), $key);
        return $verifier !== null && $verifier !== '' ? (string) $verifier : null;
    }

    /**
     * 读取 state 有效期（秒）
     */
    protected function stateTtl(): int
    {
        return max(1, (int) config('wise-oauth.state_ttl', 600));
    }

    /**
     * 获取 State 缓存驱动（可配置 state_store，留空用默认缓存）
     */
    protected function cacheStore()
    {
        $store = (string) config('wise-oauth.state_store', '');
        return $store !== '' ? Cache::store($store) : Cache::store();
    }

    /**
     * 写入 state + 绑定 Cookie 指纹
     */
    protected function storeState(string $state, int $ttl): void
    {
        $nonce = $this->bindingNonce(true);
        $value = $nonce !== null && $nonce !== '' ? hash('sha256', $nonce) : '';

        $this->cacheStore()->set($this->prefix . $state, $value, $ttl);
    }

    /**
     * 读取/创建浏览器绑定 nonce（HttpOnly + SameSite=Lax Cookie）
     *
     * @param  bool $create 不存在时是否创建并下发 Cookie
     * @return string|null
     */
    protected function bindingNonce(bool $create): ?string
    {
        $nonce = $this->readBindingCookie();

        if ($nonce !== null && $nonce !== '') {
            return $nonce;
        }

        if (!$create) {
            return null;
        }

        $nonce = bin2hex(random_bytes(32));
        $this->writeBindingCookie($nonce);

        return $nonce;
    }

    /**
     * 读取绑定 Cookie
     */
    protected function readBindingCookie(): ?string
    {
        if (!function_exists('request')) {
            return null;
        }

        try {
            $value = request()->cookie(self::BINDING_COOKIE, '');
            return is_string($value) && $value !== '' ? $value : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * 写入绑定 Cookie（HttpOnly + SameSite=Lax + 根路径）
     */
    protected function writeBindingCookie(string $nonce): void
    {
        if (!function_exists('cookie')) {
            return;
        }

        try {
            cookie(self::BINDING_COOKIE, $nonce, [
                'expire'   => 0,
                'path'     => '/',
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
        } catch (\Throwable) {
        }
    }

    /**
     * 原子取出并删除缓存值（缓存驱动支持 pull 时优先使用）
     */
    protected function consume($cache, string $key): mixed
    {
        if (method_exists($cache, 'pull')) {
            return $cache->pull($key);
        }

        $value = $cache->get($key);
        if ($value !== null) {
            $cache->delete($key);
        }

        return $value;
    }
}
