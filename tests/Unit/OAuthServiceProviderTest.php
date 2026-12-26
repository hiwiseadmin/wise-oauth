<?php
declare(strict_types=1);

namespace wise\oauth\tests\Unit;

use wise\oauth\OAuthServiceProvider;
use wise\oauth\tests\TestCase;

/**
 * OAuthServiceProvider 元数据测试
 */
class OAuthServiceProviderTest extends TestCase
{
    public function testEnvSeedsIncludesEncryptKeyAndPlatformCredentials(): void
    {
        $seeds = OAuthServiceProvider::envSeeds();

        $this->assertArrayHasKey('OAUTH_ENCRYPT_KEY', $seeds);
        $this->assertSame('secret', $seeds['OAUTH_ENCRYPT_KEY']['type']);
        $this->assertSame('random_bytes_32', $seeds['OAUTH_ENCRYPT_KEY']['generator']);

        foreach ([
            'DINGTALK_APP_KEY', 'DINGTALK_APP_SECRET',
            'GITEE_CLIENT_ID', 'GITEE_CLIENT_SECRET',
            'GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET',
            'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET',
            'QQ_APP_ID', 'QQ_APP_SECRET',
            'WECHAT_MP_APP_ID', 'WECHAT_MP_APP_SECRET',
            'WECHAT_OPEN_APP_ID', 'WECHAT_OPEN_APP_SECRET',
            'WEIBO_APP_KEY', 'WEIBO_APP_SECRET',
        ] as $key) {
            $this->assertArrayHasKey($key, $seeds, "缺少 envSeeds 键 {$key}");
            $this->assertSame('external', $seeds[$key]['type']);
        }
    }
}
