<?php
declare(strict_types=1);

namespace wise\oauth\traits;

use think\facade\Request;
use wise\oauth\facade\OAuth;
use wise\oauth\enums\Platform;
use wise\oauth\exception\OAuthException;
use wise\oauth\exception\ServiceUnavailableException;
use wise\support\context\ContextualLogger;
use wise\support\facade\JWT;

/**
 * API OAuth Trait（JWT-based 前后端分离）
 *
 * 用于 SPA / 移动端等前后端分离场景的会员第三方登录。
 * 需要控制器具备以下能力：
 *   - success($msg, $data) / error($msg) 方法（通过 wise\support\traits\JsonResponse 或 ApiController 提供）
 *   - Request::instance() 可用
 *
 * 登录流程：
 * 1. 前端 GET /api/oauth/auth/:platform → 获得 authUrl
 * 2. 前端跳转到 authUrl
 * 3. 第三方回调到 redirect_uri（由前端配置）
 * 4. 前端将 code 提交到 POST /api/oauth/login/:platform
 * 5. 后端返回 JWT token
 *
 * 路由建议：
 *   GET  /api/oauth/auth/:platform    → oauthAuthUrl
 *   POST /api/oauth/login/:platform   → oauthLogin
 *   GET  /api/oauth/platforms         → oauthApiPlatforms
 *   GET  /api/oauth/bindings          → oauthApiBindings   [需 JWT 认证]
 *   POST /api/oauth/bind/:platform    → oauthApiBind       [需 JWT 认证]
 *   POST /api/oauth/unbind/:platform  → oauthApiUnbind     [需 JWT 认证]
 */
trait OAuthApiTrait
{
    /**
     * 获取授权 URL
     */
    public function oauthAuthUrl(string $platform)
    {
        if (!OAuth::isPlatformEnabled($platform)) {
            return $this->error('该登录平台未启用或不存在');
        }

        try {
            $redirectUri = (string) Request::get('redirect_uri', '');

            $configured = (string) config("wise-oauth.platforms.{$platform}.redirect_uri", '');
            if ($redirectUri !== '' && !hash_equals($configured, $redirectUri)) {
                return $this->error('非法的回调地址');
            }

            $authUrl = OAuth::getAuthUrl($platform, $redirectUri ?: null);

            return $this->success('', [
                'auth_url' => $authUrl,
                'platform' => $platform,
            ]);
        } catch (\Throwable $e) {
            return $this->oauthApiFailure($e);
        }
    }

    /**
     * OAuth 登录（返回 JWT Token）
     */
    public function oauthLogin(string $platform)
    {
        if (!OAuth::isPlatformEnabled($platform)) {
            return $this->error('该登录平台未启用或不存在');
        }

        $code        = (string) Request::post('code', '');
        $state       = (string) Request::post('state', '');
        $redirectUri = (string) Request::post('redirect_uri', '');

        if (empty($code)) {
            return $this->error('缺少授权码参数');
        }

        $configured = (string) config("wise-oauth.platforms.{$platform}.redirect_uri", '');
        if ($redirectUri !== '' && !hash_equals($configured, $redirectUri)) {
            return $this->error('非法的回调地址');
        }

        try {
            $userInfo = OAuth::handleCallback($platform, $code, $state, $redirectUri ?: null);
            $result   = OAuth::loginOrRegister($userInfo, 'member');
            $member   = $result['local_user'];

            $token = JWT::issue($member->getKey(), [
                'type' => 'member',
            ]);

            if (method_exists($member, 'save')) {
                $member->setAttr('last_login_time', date('Y-m-d H:i:s'));
                $member->setAttr('last_login_ip', Request::ip());
                $member->save();
            }

            if (class_exists(\plugin\member\event\MemberLoggedIn::class)) {
                try {
                    \think\facade\Event::trigger(new \plugin\member\event\MemberLoggedIn($member, 'oauth_' . $platform));
                } catch (\Throwable) {
                }
            }

            return $this->success('登录成功', [
                'token'         => $token,
                'user'          => [
                    'id'       => $member->getKey(),
                    'username' => $member->getAttr('username'),
                    'nickname' => $member->getAttr('nickname'),
                    'avatar'   => $member->getAttr('avatar'),
                ],
                'is_new'        => $result['is_new'],
                'platform'      => $platform,
                'platform_name' => Platform::label($platform),
            ]);

        } catch (\Throwable $e) {
            return $this->oauthApiFailure($e);
        }
    }

    /**
     * 获取已启用的平台列表
     */
    public function oauthApiPlatforms()
    {
        $platforms = OAuth::getEnabledPlatforms();
        return $this->success('', $platforms);
    }

    /**
     * 获取当前会员 OAuth 绑定列表（需 JWT 认证）
     */
    public function oauthApiBindings()
    {
        $memberId = $this->getCurrentOAuthMemberId();
        if (!$memberId) {
            return $this->error('请先登录');
        }

        try {
            $bindings = OAuth::getUserBindings($memberId, 'member');

            $result = [];
            foreach ($bindings as $binding) {
                $platform = $binding->getAttr('platform') ?: '';
                $result[] = [
                    'platform'      => $platform,
                    'platform_name' => $binding->getPlatformName(),
                    'nickname'      => $binding->getAttr('nickname') ?: '',
                    'avatar'        => $binding->getAttr('avatar') ?: '',
                    'bound_at'      => $binding->getAttr('create_time') ?: '',
                ];
            }

            return $this->success('', ['bindings' => $result]);

        } catch (\Throwable $e) {
            return $this->oauthApiFailure($e);
        }
    }

    /**
     * 绑定 OAuth 平台（需 JWT 认证）
     */
    public function oauthApiBind(string $platform)
    {
        $memberId = $this->getCurrentOAuthMemberId();
        if (!$memberId) {
            return $this->error('请先登录');
        }

        $code  = Request::post('code', '');
        $state = Request::post('state', '');

        if (empty($code)) {
            return $this->error('缺少授权码参数');
        }

        try {
            $userInfo = OAuth::handleCallback($platform, $code, $state);
            $binding  = OAuth::bindUser($memberId, 'member', $userInfo);

            return $this->success('绑定成功', [
                'platform'      => $platform,
                'platform_name' => $binding->getPlatformName(),
                'nickname'      => $binding->getAttr('nickname'),
            ]);

        } catch (\Throwable $e) {
            return $this->oauthApiFailure($e);
        }
    }

    /**
     * 解绑 OAuth 平台（需 JWT 认证）
     */
    public function oauthApiUnbind(string $platform)
    {
        $memberId = $this->getCurrentOAuthMemberId();
        if (!$memberId) {
            return $this->error('请先登录');
        }

        try {
            OAuth::unbindUser($memberId, 'member', $platform);
            return $this->success('解绑成功');

        } catch (\Throwable $e) {
            return $this->oauthApiFailure($e);
        }
    }

    /**
     * 统一 OAuth API 异常响应：业务异常返回可读消息，内部异常脱敏并记录日志
     */
    protected function oauthApiFailure(\Throwable $e)
    {
        if ($e instanceof ServiceUnavailableException) {
            ContextualLogger::warning('[wise-oauth] OAuth API 熔断: ' . $e->getMessage());
            return $this->error('第三方登录服务暂时不可用，请稍后重试');
        }

        if ($e instanceof OAuthException) {
            return $this->error($e->getMessage());
        }

        ContextualLogger::error('[wise-oauth] OAuth API 异常: ' . $e->getMessage());
        return $this->error('第三方登录失败，请稍后重试');
    }

    /**
     * 从 JWT 中间件注入的请求中获取当前会员 ID
     *
     * @return int|null
     */
    protected function getCurrentOAuthMemberId(): ?int
    {
        $request = Request::instance();

        if (function_exists('auth_id')) {
            $id = auth_id('api');
            if ($id !== null) {
                return (int) $id;
            }
        }

        $member = $request->member ?? null;
        if ($member && method_exists($member, 'getKey')) {
            return (int) $member->getKey();
        }

        $jwtPayload = $request->jwtPayload ?? $request->jwt_payload ?? null;
        if (is_array($jwtPayload) && isset($jwtPayload['sub'])) {
            return (int) $jwtPayload['sub'];
        }

        return null;
    }
}
