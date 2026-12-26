<?php
declare(strict_types=1);

namespace wise\oauth\tests\Unit;

use think\Model;
use wise\oauth\entity\OAuthUserInfo;
use wise\oauth\exception\OAuthBindingException;
use wise\oauth\OAuthUserResolver;
use wise\oauth\tests\TestCase;

/**
 * OAuthUserResolver 建号与登录方式保护回归测试
 */
class PlainOAuthUserModel extends Model
{
    public bool $saved = false;

    public function save(array|object $data = [], ?string $sequence = null): bool
    {
        $this->saved = true;
        return true;
    }
}

class HashingOAuthUserModel extends PlainOAuthUserModel
{
    public function setPasswordAttr(string $value): string
    {
        return password_hash($value, PASSWORD_DEFAULT);
    }
}

class TestableOAuthUserResolver extends OAuthUserResolver
{
    public string $modelClass = PlainOAuthUserModel::class;

    public ?Model $lookupUser = null;

    protected function getUserModelClass(string $userType): string
    {
        return $this->modelClass;
    }

    protected function generateUniqueUsername(string $base, string $modelClass): string
    {
        return 'oauth_' . substr(hash('sha256', $base), 0, 10);
    }

    protected function findLocalUserById(int $userId, string $userType): ?Model
    {
        return $this->lookupUser;
    }
}

class OAuthUserResolverTest extends TestCase
{
    private function makeInfo(): OAuthUserInfo
    {
        $info = new OAuthUserInfo();
        $info->platform    = 'github';
        $info->openid      = 'openid-1';
        $info->nickname    = null;
        $info->email       = null;
        $info->mobile      = null;
        $info->accessToken = '';
        return $info;
    }

    public function testCreateMemberWritesNullForMissingEmailAndMobile(): void
    {
        $resolver = new TestableOAuthUserResolver();
        $member   = $resolver->createLocalUser($this->makeInfo(), 'member');

        $this->assertSame(null, $member->getData('email'));
        $this->assertSame(null, $member->getData('mobile'));
        $this->assertSame('', $member->getData('password'));
        $this->assertSame(1, $member->getData('status'));
        $this->assertTrue($member->saved);
    }

    public function testCreateMemberHashingModelDoesNotStoreEmptyPasswordHash(): void
    {
        $resolver = new TestableOAuthUserResolver();
        $resolver->modelClass = HashingOAuthUserModel::class;

        $member = $resolver->createLocalUser($this->makeInfo(), 'member');

        $password = (string) $member->getData('password');
        $this->assertSame('', $password, '空密码必须保持空串，不能写入 password_hash("")');
        $this->assertFalse(password_verify('', $password));
    }

    public function testCreateAdminHashingModelDoesNotStoreEmptyPasswordHash(): void
    {
        $resolver = new TestableOAuthUserResolver();
        $resolver->modelClass = HashingOAuthUserModel::class;

        $admin = $resolver->createLocalUser($this->makeInfo(), 'admin');

        $this->assertSame('', (string) $admin->getData('password'));
        $this->assertSame(null, $admin->getData('email'));
        $this->assertSame(null, $admin->getData('mobile'));
        $this->assertTrue($admin->saved);
    }

    public function testHasUsablePasswordTreatsEmptyAndEmptyHashAsUnusable(): void
    {
        $resolver = new TestableOAuthUserResolver();

        $empty = new PlainOAuthUserModel();
        $empty->setAttr('password', '');
        $this->assertFalse($resolver->hasUsablePassword($empty));

        $legacyEmptyHash = new PlainOAuthUserModel();
        $legacyEmptyHash->appendData(['password' => password_hash('', PASSWORD_DEFAULT)], false);
        $this->assertFalse(
            $resolver->hasUsablePassword($legacyEmptyHash),
            '历史空串哈希（password_verify("", $hash)===true）不能视为可用密码'
        );

        $real = new PlainOAuthUserModel();
        $real->setAttr('password', 'secret123');
        $this->assertTrue($resolver->hasUsablePassword($real));

        $this->assertFalse($resolver->hasUsablePassword(null));
    }

    public function testEnsureLoginMethodAllowsAdminAlways(): void
    {
        $resolver = new TestableOAuthUserResolver();
        $resolver->ensureLoginMethod(1, 'admin', 'github', 0);
        $this->assertTrue(true);
    }

    public function testEnsureLoginMethodRejectsMemberWithoutUsablePasswordOrOtherBinding(): void
    {
        $resolver = new TestableOAuthUserResolver();
        $member   = new PlainOAuthUserModel();
        $member->setAttr('password', '');
        $resolver->lookupUser = $member;

        $this->expectException(OAuthBindingException::class);
        $resolver->ensureLoginMethod(1, 'member', 'github', 0);
    }

    public function testEnsureLoginMethodAllowsMemberWithOtherBinding(): void
    {
        $resolver = new TestableOAuthUserResolver();
        $resolver->lookupUser = new PlainOAuthUserModel();

        $resolver->ensureLoginMethod(1, 'member', 'github', 1);
        $this->assertTrue(true);
    }

    public function testEnsureLoginMethodAllowsMemberWithRealPassword(): void
    {
        $resolver = new TestableOAuthUserResolver();
        $member   = new PlainOAuthUserModel();
        $member->setAttr('password', 'secret123');
        $resolver->lookupUser = $member;

        $resolver->ensureLoginMethod(1, 'member', 'github', 0);
        $this->assertTrue(true);
    }
}
