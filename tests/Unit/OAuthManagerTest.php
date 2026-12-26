<?php
declare(strict_types=1);

namespace wise\oauth\tests\Unit;

use wise\oauth\driver\GithubDriver;
use wise\oauth\exception\OAuthDriverNotFoundException;
use wise\oauth\OAuthManager;
use wise\oauth\tests\TestCase;

/**
 * OAuthManager 状态校验与平台发现测试
 */
class OAuthManagerTest extends TestCase
{
    private function fakeUser(array $attrs): object
    {
        return new class($attrs) {
            public function __construct(private array $attrs)
            {
            }

            public function getAttr(string $name): mixed
            {
                return $this->attrs[$name] ?? null;
            }
        };
    }

    public function testIsUserActiveForAdminStatus(): void
    {
        $manager = new OAuthManager();

        $this->assertTrue($manager->isUserActive($this->fakeUser(['status' => 1]), 'admin'));
        $this->assertFalse($manager->isUserActive($this->fakeUser(['status' => 0]), 'admin'));
        $this->assertFalse($manager->isUserActive($this->fakeUser([]), 'admin'));
        $this->assertFalse($manager->isUserActive(null, 'admin'));
    }

    public function testIsUserActiveUsesIsActiveWhenAvailable(): void
    {
        $manager = new OAuthManager();
        $user    = new class {
            public function isActive(): bool
            {
                return false;
            }
            public function getAttr(string $name): mixed
            {
                return 1;
            }
        };

        $this->assertFalse($manager->isUserActive($user, 'admin'));
    }

    public function testIsUserActiveForMemberHonorsStatusConfig(): void
    {
        $this->mockConfig([
            'wise-auth' => [
                'member_status_field'  => 'state',
                'member_active_status' => 2,
            ],
        ]);

        $manager = new OAuthManager();

        $this->assertTrue($manager->isUserActive($this->fakeUser(['state' => 2]), 'member'));
        $this->assertFalse($manager->isUserActive($this->fakeUser(['state' => 1]), 'member'));
        $this->assertFalse($manager->isUserActive($this->fakeUser(['status' => 1]), 'member'));
    }

    public function testGetEnabledPlatformsSkipsDisabledAndMissingDrivers(): void
    {
        $this->mockConfig([
            'wise-oauth' => [
                'platforms' => [
                    'github' => ['driver' => GithubDriver::class, 'enabled' => true],
                    'wechat_open' => ['driver' => 'Missing\\Driver\\Class', 'enabled' => true],
                    'qq' => ['driver' => GithubDriver::class, 'enabled' => false],
                ],
            ],
        ]);

        $platforms = (new OAuthManager())->getEnabledPlatforms();

        $this->assertSame([['key' => 'github', 'name' => 'GitHub']], $platforms);
    }

    public function testHandleCallbackRejectsUnknownPlatformBeforeRateLimitCacheWrite(): void
    {
        $this->mockConfig([
            'wise-oauth' => [
                'platforms' => [],
                'rate_limit' => ['enabled' => true, 'max_attempts' => 10, 'decay_minutes' => 1, 'store' => ''],
            ],
        ]);

        try {
            (new OAuthManager())->handleCallback('unknown-platform', 'code', 'state');
            $this->fail('应抛出 OAuthDriverNotFoundException');
        } catch (OAuthDriverNotFoundException) {
            $this->assertNull(
                \think\facade\Cache::get('oauth_rate:unknown-platform:127.0.0.1'),
                '未知平台不应进入限流缓存键'
            );
        }
    }
}
