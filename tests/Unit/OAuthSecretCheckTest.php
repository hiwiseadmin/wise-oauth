<?php
declare(strict_types=1);

namespace wise\oauth\tests\Unit;

use think\Config;
use wise\oauth\config\OAuthSecretCheck;
use wise\oauth\tests\TestCase;

/**
 * OAuthSecretCheck 凭据字段别名兼容测试
 */
class OAuthSecretCheckTest extends TestCase
{
    private function checkWith(array $platforms, array $extra = []): \wise\support\config\CheckResult
    {
        $config = new Config();
        $config->set(['wise-oauth' => array_merge([
            'encrypt_tokens' => false,
            'platforms'      => $platforms,
        ], $extra)]);

        return (new OAuthSecretCheck($config))->check();
    }

    public function testDisabledPlatformsAreSkipped(): void
    {
        $result = $this->checkWith([
            'github' => ['enabled' => false, 'client_id' => '', 'client_secret' => ''],
        ]);

        $this->assertTrue($result->passed);
    }

    public function testNativeFieldsPass(): void
    {
        $result = $this->checkWith([
            'wechat_open' => ['enabled' => true, 'app_id' => 'wx-app', 'app_secret' => 'wx-secret'],
            'github'      => ['enabled' => true, 'client_id' => 'gh-id', 'client_secret' => 'gh-secret'],
            'dingtalk'    => ['enabled' => true, 'app_key' => 'ding-key', 'app_secret' => 'ding-secret'],
        ]);

        $this->assertTrue($result->passed, (string) $result->message);
    }

    public function testAliasFieldsPassForEveryPlatformFamily(): void
    {
        $result = $this->checkWith([
            'wechat_open' => ['enabled' => true, 'client_id' => 'wx-app', 'client_secret' => 'wx-secret'],
            'github'      => ['enabled' => true, 'app_id' => 'gh-id', 'app_secret' => 'gh-secret'],
            'weibo'       => ['enabled' => true, 'client_id' => 'wb-key', 'client_secret' => 'wb-secret'],
            'dingtalk'    => ['enabled' => true, 'client_id' => 'dt-key', 'client_secret' => 'dt-secret'],
        ]);

        $this->assertTrue($result->passed, (string) $result->message);
    }

    public function testMissingSecretFails(): void
    {
        $result = $this->checkWith([
            'github' => ['enabled' => true, 'client_id' => 'gh-id', 'client_secret' => ''],
        ]);

        $this->assertFalse($result->passed);
        $this->assertStringContainsString('GITHUB_CLIENT_SECRET', (string) $result->message);
    }

    public function testEncryptTokensWithoutKeyFails(): void
    {
        $config = new Config();
        $config->set(['wise-oauth' => [
            'encrypt_tokens' => true,
            'encrypt_key'    => null,
            'platforms'      => [],
        ], 'app' => ['app_key' => '']]);

        $result = (new OAuthSecretCheck($config))->check();

        $this->assertFalse($result->passed);
        $this->assertStringContainsString('encrypt_key', (string) $result->message);
    }
}
