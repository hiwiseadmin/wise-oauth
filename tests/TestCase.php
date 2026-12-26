<?php
declare(strict_types=1);

namespace wise\oauth\tests;

use PHPUnit\Framework\TestCase as PHPUnitTestCase;

/**
 * wise-oauth 测试基类
 *
 * 提供模拟 ThinkPHP Facade 的辅助方法。
 */
abstract class TestCase extends PHPUnitTestCase
{
    /**
     * Mock ThinkPHP config() 函数
     *
     * @param array $config
     */
    protected function mockConfig(array $config): void
    {
        $GLOBALS['__think_config'] = array_merge(
            $GLOBALS['__think_config'] ?? [],
            $config
        );
    }

    protected function setUp(): void
    {
        parent::setUp();
        $GLOBALS['__think_config']  = [];
        $GLOBALS['__oauth_cookies']        = [];
        $GLOBALS['__oauth_cookie_options'] = [];
        $GLOBALS['__oauth_headers']        = [];
        $this->clearMockCache();
    }

    protected function tearDown(): void
    {
        parent::tearDown();
        $GLOBALS['__think_config']  = [];
        $GLOBALS['__oauth_cookies']        = [];
        $GLOBALS['__oauth_cookie_options'] = [];
        $GLOBALS['__oauth_headers']        = [];
        $this->clearMockCache();
    }

    /**
     * 清空测试用 Cache 门面桩的内存数据
     */
    protected function clearMockCache(): void
    {
        if (method_exists(\think\facade\Cache::class, 'clear')) {
            \think\facade\Cache::clear();
        }
    }
}
