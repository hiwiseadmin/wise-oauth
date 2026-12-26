<?php
declare(strict_types=1);

namespace wise\oauth\traits;

use think\facade\Session;
use wise\oauth\facade\OAuth;
use wise\oauth\exception\OAuthException;
use wise\oauth\exception\ServiceUnavailableException;
use wise\support\context\ContextualLogger;
use wise\support\context\RequestContext;

/**
 * Admin OAuth Trait（Web 后台 Session-based）
 *
 * 框架控制器引入此 Trait 即可获得第三方 OAuth 登录/绑定/解绑能力。
 * 需要控制器具备以下能力：
 *   - success($msg, $data) / error($msg) 方法（通过 wise\support\traits\JsonResponse 或 BaseController 提供）
 *   - request() / session() 辅助函数
 *
 * 路由建议：
 *   GET  /admin/oauth/redirect/:platform  → redirect
 *   GET  /admin/oauth/callback/:platform   → callback
 *   GET  /admin/oauth/platforms            → oauthPlatforms
 *   GET  /admin/oauth/bindings             → oauthBindings
 *   POST /admin/oauth/bind/:platform       → oauthBind
 *   POST /admin/oauth/unbind/:platform     → oauthUnbind
 *
 * 需将以下路由加入 wise-auth 白名单：
 *   /admin/oauth/redirect/:platform
 *   /admin/oauth/callback/:platform
 */
trait OAuthAdminTrait
{
    /**
     * 重定向到 OAuth 授权页面
     */
    public function oauthRedirect(string $platform)
    {
        try {
            if (!OAuth::isPlatformEnabled($platform)) {
                throw new OAuthException('该登录平台未启用或不存在', 0, null, $platform);
            }

            $authUrl = OAuth::getAuthUrl($platform);
            return redirect($authUrl);
        } catch (OAuthException $e) {
            Session::flash('oauth_error', $e->getMessage());
            return redirect('/admin/login');
        } catch (\Throwable $e) {
            ContextualLogger::error('[wise-oauth] OAuth 跳转异常: ' . $e->getMessage());
            Session::flash('oauth_error', '第三方登录发起失败，请稍后重试');
            return redirect('/admin/login');
        }
    }

    /**
     * OAuth 回调处理
     */
    public function oauthCallback(string $platform)
    {
        $code  = request()->get('code', '');
        $state = request()->get('state', '');

        if (empty($code)) {
            Session::flash('oauth_error', '授权失败：未获取到授权码');
            return redirect('/admin/login');
        }

        try {
            $userInfo = OAuth::handleCallback($platform, $code, $state);
            $result   = OAuth::loginOrRegister($userInfo, 'admin');
            $admin    = $result['local_user'];

            session('admin_id', $admin->getKey());
            session('admin_username', $admin->getAttr('username'));
            session('admin_nickname', $admin->getAttr('nickname') ?: $admin->getAttr('username'));
            session('admin_last_login_time', date('Y-m-d H:i:s'));

            RequestContext::setUser($admin);
            RequestContext::setGuard('admin');

            if (method_exists($admin, 'save')) {
                $admin->setAttr('last_login_time', date('Y-m-d H:i:s'));
                $admin->setAttr('last_login_ip', request()->ip());
                $admin->save();
            }

            $this->clearLoginSecurityFailures($admin);

            $this->triggerAdminLoginEvent($admin);

            return redirect('/admin/index');

        } catch (ServiceUnavailableException $e) {
            ContextualLogger::warning('[wise-oauth] OAuth 回调熔断: ' . $e->getMessage(), [
                'platform' => $platform,
            ]);
            Session::flash('oauth_error', '第三方登录服务暂时不可用，请稍后重试');
            return redirect('/admin/login');
        } catch (OAuthException $e) {
            Session::flash('oauth_error', $e->getMessage());
            return redirect('/admin/login');
        } catch (\Throwable $e) {
            ContextualLogger::error('[wise-oauth] OAuth 回调异常: ' . $e->getMessage());
            Session::flash('oauth_error', '第三方登录失败，请稍后重试');
            return redirect('/admin/login');
        }
    }

    /**
     * 触发宿主管理员登录事件（不存在时跳过）
     *
     * @param \think\Model $admin
     * @return void
     */
    protected function triggerAdminLoginEvent($admin): void
    {
        if (!defined('WISEADMIN')) {
            return;
        }

        try {
            $data = method_exists($admin, 'toArray') ? $admin->toArray() : [];
            \think\facade\Event::trigger(new \app\event\AdminLogin($data, 'OAuth 登录成功', true));
        } catch (\Throwable) {
        }
    }

    /**
     * 清理宿主登录安全组件的失败计数（宿主安装且可用时）
     *
     * @param \think\Model $admin
     * @return void
     */
    protected function clearLoginSecurityFailures($admin): void
    {
        if (!class_exists(\wise\login\lock\LoginLockManager::class) || !function_exists('app')) {
            return;
        }

        try {
            $username = (string) ($admin->getAttr('username') ?? '');
            $ip       = function_exists('request') ? (string) request()->ip() : '';

            if ($username !== '') {
                app(\wise\login\lock\LoginLockManager::class)->clear($username, $ip);
            }
        } catch (\Throwable) {
        }
    }

    /**
     * 获取已启用的平台列表（用于登录页展示）
     */
    public function oauthPlatforms()
    {
        $platforms = OAuth::getEnabledPlatforms();
        return $this->success('', $platforms);
    }

    /**
     * 获取当前管理员 OAuth 绑定列表
     */
    public function oauthBindings()
    {
        $adminId = auth_id('admin');
        if (!$adminId) {
            return $this->error('请先登录');
        }

        try {
            $bindings = OAuth::getUserBindings((int) $adminId, 'admin');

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

        } catch (OAuthException $e) {
            return $this->error($e->getMessage());
        }
    }

    /**
     * 绑定 OAuth 平台
     */
    public function oauthBind(string $platform)
    {
        $adminId = auth_id('admin');
        if (!$adminId) {
            return $this->error('请先登录');
        }

        $code  = request()->post('code', '');
        $state = request()->post('state', '');

        if (empty($code)) {
            return $this->error('缺少授权码参数');
        }

        try {
            $userInfo = OAuth::handleCallback($platform, $code, $state);
            $binding  = OAuth::bindUser((int) $adminId, 'admin', $userInfo);

            return $this->success('绑定成功', [
                'platform'      => $platform,
                'platform_name' => $binding->getPlatformName(),
                'nickname'      => $binding->getAttr('nickname'),
            ]);

        } catch (OAuthException $e) {
            return $this->error($e->getMessage());
        }
    }

    /**
     * 解绑 OAuth 平台
     */
    public function oauthUnbind(string $platform)
    {
        $adminId = auth_id('admin');
        if (!$adminId) {
            return $this->error('请先登录');
        }

        try {
            OAuth::unbindUser((int) $adminId, 'admin', $platform);
            return $this->success('解绑成功');

        } catch (OAuthException $e) {
            return $this->error($e->getMessage());
        }
    }


}
