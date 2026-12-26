<?php
declare(strict_types=1);

namespace wise\oauth;

use wise\support\context\ContextualLogger;
use think\Model;
use wise\oauth\entity\OAuthUserInfo;
use wise\oauth\enums\Platform;
use wise\oauth\exception\OAuthBindingException;
use wise\oauth\exception\OAuthException;
use wise\oauth\model\OAuthUserModel;

/**
 * OAuth 用户解析器
 *
 * 核心职责：将 OAuth 用户信息映射到本地用户。
 *
 * 查找策略（由具体到模糊）：
 * 1. union_id + 平台 → 已有绑定
 * 2. openid + 平台 → 已有绑定
 * 3. email 匹配（可选，需配置启用）
 * 4. mobile 匹配（可选，需配置启用）
 * 5. 自动创建新用户（需配置启用）
 *
 * 支持 Admin 和 Member 两种用户体系。
 */
class OAuthUserResolver
{
    /**
     * 通过 OAuth 标识查找已有绑定
     *
     * 优先 UnionID，其次 OpenID + Platform。
     *
     * @param  string      $openid   平台用户标识
     * @param  string      $platform 平台标识
     * @param  string|null $unionId  跨应用统一 ID
     * @return OAuthUserModel|null
     */
    public function findBindingByOAuth(string $openid, string $platform, ?string $unionId): ?OAuthUserModel
    {
        if ($unionId) {
            $binding = OAuthUserModel::where('platform', $platform)
                ->where('union_id', $unionId)
                ->find();
            if ($binding instanceof OAuthUserModel) {
                return $binding;
            }
        }

        $binding = OAuthUserModel::where('platform', $platform)
            ->where('openid', $openid)
            ->find();

        return $binding instanceof OAuthUserModel ? $binding : null;
    }

    /**
     * 根据绑定记录加载本地用户
     *
     * @param  OAuthUserModel $binding
     * @return Model|null
     */
    public function resolveLocalUser(OAuthUserModel $binding): ?Model
    {
        $userModelClass = $this->getUserModelClass($binding->getAttr('user_type') ?: '');
        return $userModelClass::find($binding->getAttr('user_id'));
    }

    /**
     * 根据用户 ID 和类型加载本地用户
     *
     * @param  int    $userId
     * @param  string $userType
     * @return Model|null
     */
    public function resolveLocalUserById(int $userId, string $userType): ?Model
    {
        $userModelClass = $this->getUserModelClass($userType);
        return $userModelClass::find($userId);
    }

    /**
     * 通过邮箱查找本地用户
     *
     * @param  string $email
     * @param  string $userType
     * @return Model|null
     */
    public function findByEmail(string $email, string $userType): ?Model
    {
        if (empty($email)) {
            return null;
        }

        $userModelClass = $this->getUserModelClass($userType);

        try {
            return $userModelClass::where('email', $email)->find();
        } catch (\think\db\exception\DbException $e) {
            ContextualLogger::error('[wise-oauth] 邮箱查找用户失败', [
                'user_type' => $userType,
                'error'     => $e->getMessage(),
            ]);
            return null;
        }
    }

    /**
     * 通过手机号查找本地用户
     *
     * @param  string $mobile
     * @param  string $userType
     * @return Model|null
     */
    public function findByMobile(string $mobile, string $userType): ?Model
    {
        if (empty($mobile)) {
            return null;
        }

        $userModelClass = $this->getUserModelClass($userType);

        try {
            return $userModelClass::where('mobile', $mobile)->find();
        } catch (\think\db\exception\DbException $e) {
            ContextualLogger::error('[wise-oauth] 手机号查找用户失败', [
                'user_type' => $userType,
                'error'     => $e->getMessage(),
            ]);
            return null;
        }
    }

    /**
     * 创建本地用户（OAuth 自动注册）
     *
     * @param  OAuthUserInfo $info     OAuth 用户信息
     * @param  string        $userType 用户类型 admin/member
     * @return Model
     */
    public function createLocalUser(OAuthUserInfo $info, string $userType): Model
    {
        if ($userType === 'admin') {
            return $this->createAdmin($info);
        }

        return $this->createMember($info);
    }

    /**
     * 确保用户有至少一种登录方式
     *
     * Admin 有密码登录兜底 → 允许解绑任意平台。
     * Member 需至少有一个其他绑定或已设置密码。
     *
     * @param  int         $userId            本地用户 ID
     * @param  string      $userType          用户类型
     * @param  string      $unbindingPlatform 正在解绑的平台
     * @param  int|null    $remainingBindings 已锁定事务内由调用方传入的剩余绑定数（null 时现查）
     * @return void
     *
     * @throws OAuthBindingException 解绑后将无法登录
     */
    public function ensureLoginMethod(
        int $userId,
        string $userType,
        string $unbindingPlatform,
        ?int $remainingBindings = null
    ): void {
        if ($userType === 'admin') {
            return;
        }

        $bindingCount = $remainingBindings ?? OAuthUserModel::where('user_type', $userType)
            ->where('user_id', $userId)
            ->where('platform', '<>', $unbindingPlatform)
            ->count();

        if ($bindingCount === 0) {
            $user = $this->findLocalUserById($userId, $userType);

            if (!$this->hasUsablePassword($user)) {
                throw new OAuthBindingException(
                    '解绑后将无法登录，请先设置密码或绑定其他平台',
                    0,
                    null,
                    $unbindingPlatform
                );
            }
        }
    }

    /**
     * 按 ID 读取本地用户（供登录方式保护校验使用）
     *
     * @param  int    $userId
     * @param  string $userType
     * @return Model|null
     */
    protected function findLocalUserById(int $userId, string $userType): ?Model
    {
        $userModelClass = $this->getUserModelClass($userType);
        return $userModelClass::find($userId);
    }

    /**
     * 判断本地用户是否真正拥有可用的登录密码
     *
     * 不能只看 password 字段是否非空：空值或可被空串校验通过的哈希
     * （password_verify('', $hash) === true）均视为「未设置可用密码」。
     *
     * @param  mixed $user 本地用户模型实例
     * @return bool
     */
    public function hasUsablePassword($user): bool
    {
        if (!is_object($user) || !method_exists($user, 'getData')) {
            return false;
        }

        $hash = (string) ($user->getData('password') ?? '');

        if ($hash === '') {
            return false;
        }

        return !password_verify('', $hash);
    }


    /**
     * 获取用户模型类 FQCN
     *
     * @param  string $userType
     * @return class-string<Model>
     * @throws OAuthException 不支持的用户类型
     */
    protected function getUserModelClass(string $userType): string
    {
        $models = config('wise-oauth.user_models', [
            'admin'  => \app\admin\model\Admin::class,
            'member' => \plugin\member\model\Member::class,
        ]);

        $class = $models[$userType] ?? null;

        if (!is_string($class) || $class === '') {
            throw new OAuthException("不支持的用户类型：{$userType}");
        }

        if (!class_exists($class) || !is_subclass_of($class, Model::class)) {
            throw new OAuthException(
                "用户类型 {$userType} 对应的模型不可用（提供该模型的包可能未安装或不是 Model 子类）：{$class}"
            );
        }

        return $class;
    }

    /**
     * 创建 Admin 用户
     *
     * @param  OAuthUserInfo $info
     * @return Model
     */
    protected function createAdmin(OAuthUserInfo $info): Model
    {
        $adminClass = $this->getUserModelClass('admin');

        $username = $this->generateUniqueUsername(
            $info->platform . '_' . substr(hash('sha256', $info->openid), 0, 10),
            $adminClass
        );

        $admin = new $adminClass();
        $admin->setAttr('username', $username);
        $this->setNoPassword($admin);
        $admin->setAttr('nickname', $info->nickname ?: $username);
        $admin->setAttr('email', $this->nullableString($info->email));
        $admin->setAttr('mobile', $this->nullableString($info->mobile));
        $admin->setAttr('avatar', $info->avatar ?? '');
        $admin->setAttr('status', 1);
        $admin->save();

        $defaultRoles = config('wise-oauth.default_admin_roles', []);
        if (!empty($defaultRoles) && method_exists($admin, 'assignRole')) {
            $admin->assignRole($defaultRoles);
        }

        return $admin;
    }

    /**
     * 创建 Member 用户
     *
     * @param  OAuthUserInfo $info
     * @return Model
     */
    protected function createMember(OAuthUserInfo $info): Model
    {
        $memberClass = $this->getUserModelClass('member');

        $username = $this->generateUniqueUsername(
            $info->platform . '_' . substr(hash('sha256', $info->openid), 0, 10),
            $memberClass
        );

        $member = new $memberClass();
        $member->setAttr('username', $username);
        $this->setNoPassword($member);
        $member->setAttr('nickname', $info->nickname ?: $username);
        $member->setAttr('email', $this->nullableString($info->email));
        $member->setAttr('mobile', $this->nullableString($info->mobile));
        $member->setAttr('avatar', $info->avatar ?? '');
        $member->setAttr('status', 1);
        $member->save();

        return $member;
    }

    /**
     * 写入「无密码」标记（空串），且避免宿主模型把空串哈希成合法空密码哈希
     *
     * 宿主模型若定义了密码修改器（Admin/Member::setPasswordAttr），对空串应原样返回；
     * 对未适配的第三方模型，这里检测是否被哈希成空密码哈希并通过 ThinkORM 原始数据
     * 接口回写空串，避免新账号产生 `password_verify('', $hash) === true` 的空密码哈希。
     *
     * @param  Model $user
     * @return void
     */
    protected function setNoPassword($user): void
    {
        if (!is_object($user) || !method_exists($user, 'setAttr')) {
            return;
        }

        $user->setAttr('password', '');

        if (!method_exists($user, 'getData')) {
            return;
        }

        $stored = (string) ($user->getData('password') ?? '');
        if ($stored === '') {
            return;
        }

        if (method_exists($user, 'appendData') && password_verify('', $stored)) {
            $user->appendData(['password' => ''], false);
        }
    }

    /**
     * 空串归一为 NULL（未提供的可选资料字段）
     *
     * @param  string|null $value
     * @return string|null
     */
    protected function nullableString(?string $value): ?string
    {
        return ($value === null || $value === '') ? null : $value;
    }

    /**
     * 生成唯一用户名
     *
     * @param  string $base       基础用户名
     * @param  string $modelClass 模型类 FQCN
     * @return string
     */
    protected function generateUniqueUsername(string $base, string $modelClass): string
    {
        $username = preg_replace('/[^a-zA-Z0-9_]/', '_', $base);
        $username = substr($username, 0, 50);

        $counter     = 1;
        $original    = $username;
        $maxAttempts = 100;
        $hasSoftDeleteScope = method_exists($modelClass, 'scopeWithTrashed');

        while ($this->usernameExists($modelClass, $username, $hasSoftDeleteScope)) {
            if ($counter > $maxAttempts) {
                throw new OAuthException(
                    "无法生成唯一用户名，已尝试 {$maxAttempts} 次，请检查用户名冲突"
                );
            }
            $username = $original . '_' . $counter;
            $counter++;
        }

        return $username;
    }

    /**
     * 用户名是否已被占用（软删除模型包含软删记录）
     *
     * @param  class-string<Model> $modelClass
     */
    protected function usernameExists(string $modelClass, string $username, bool $withTrashed): bool
    {
        if ($withTrashed) {
            return $modelClass::withTrashed()->where('username', $username)->find() !== null;
        }

        return $modelClass::where('username', $username)->find() !== null;
    }
}
