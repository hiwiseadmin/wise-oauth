<?php
declare(strict_types=1);

namespace wise\oauth\entity;

/**
 * OAuth 用户信息 — 标准化值对象
 *
 * 各平台驱动将原始 OAuth 响应转换为该对象，供 OAuthManager / OAuthUserResolver 使用。
 * 常用资料与令牌字段由 OAuthManager 映射写入 oauth_users 表；emailVerified /
 * mobileVerified 等字段仅用于流程判断，不落表。
 */
class OAuthUserInfo
{
    /** @var string 平台标识 */
    public string $platform = '';

    /** @var string 平台用户唯一标识（必须） */
    public string $openid = '';

    /** @var string|null 跨应用统一 ID（如微信 UnionID） */
    public ?string $unionId = null;

    /** @var string|null 昵称 */
    public ?string $nickname = null;

    /** @var string|null 头像 URL */
    public ?string $avatar = null;

    /** @var string|null 邮箱 */
    public ?string $email = null;

    /** @var string|null 手机号 */
    public ?string $mobile = null;

    /** @var string|null 性别（male / female） */
    public ?string $gender = null;

    /** @var bool 邮箱是否由第三方平台标记为已验证（自动关联仅使用已验证邮箱） */
    public bool $emailVerified = false;

    /** @var bool 手机号是否由第三方平台标记为已验证（自动关联仅使用已验证手机号） */
    public bool $mobileVerified = false;

    /** @var string 访问令牌 */
    public string $accessToken = '';

    /** @var string|null 刷新令牌 */
    public ?string $refreshToken = null;

    /** @var int|null Token 有效期（秒） */
    public ?int $expiresIn = null;

    /** @var array 原始响应数据（JSON 序列化存储） */
    public array $raw = [];

    /**
     * 转为数组（用于落库）
     *
     * @return array
     */
    public function toArray(): array
    {
        return [
            'platform'      => $this->platform,
            'openid'        => $this->openid,
            'union_id'      => $this->unionId,
            'nickname'      => $this->nickname,
            'avatar'        => $this->avatar,
            'email'         => $this->email,
            'mobile'        => $this->mobile,
            'gender'          => $this->gender,
            'email_verified'  => $this->emailVerified,
            'mobile_verified' => $this->mobileVerified,
            'access_token'    => $this->accessToken,
            'refresh_token' => $this->refreshToken,
            'expires_in'    => $this->expiresIn,
            'raw'           => $this->raw,
        ];
    }

    /**
     * 从数组创建实例
     *
     * @param  array $data
     * @return self
     */
    public static function fromArray(array $data): self
    {
        $info = new self();
        $info->platform       = $data['platform'] ?? '';
        $info->openid         = $data['openid'] ?? '';
        $info->unionId        = $data['union_id'] ?? null;
        $info->nickname       = $data['nickname'] ?? null;
        $info->avatar         = $data['avatar'] ?? null;
        $info->email          = $data['email'] ?? null;
        $info->mobile         = $data['mobile'] ?? null;
        $info->gender         = $data['gender'] ?? null;
        $info->emailVerified  = (bool) ($data['email_verified'] ?? false);
        $info->mobileVerified = (bool) ($data['mobile_verified'] ?? false);
        $info->accessToken    = $data['access_token'] ?? '';
        $info->refreshToken   = $data['refresh_token'] ?? null;
        $info->expiresIn      = $data['expires_in'] ?? null;
        $info->raw            = $data['raw'] ?? [];
        return $info;
    }
}
