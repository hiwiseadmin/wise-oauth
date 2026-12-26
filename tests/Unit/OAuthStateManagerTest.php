<?php
declare(strict_types=1);

namespace wise\oauth\tests\Unit;

use wise\oauth\OAuthStateManager;
use wise\oauth\tests\TestCase;

/**
 * OAuthStateManager 单元测试
 *
 * 测试 CSRF state 生成、校验、一次性消费机制以及 PKCE 扩展。
 */
class OAuthStateManagerTest extends TestCase
{
    protected OAuthStateManager $manager;

    protected function setUp(): void
    {
        parent::setUp();
        $this->manager = new OAuthStateManager();
    }


    public function testGenerateReturnsString(): void
    {
        $state = $this->manager->generate();
        $this->assertIsString($state);
        $this->assertNotEmpty($state);
    }

    public function testGenerateReturnsHexString(): void
    {
        $state = $this->manager->generate();
        $this->assertMatchesRegularExpression('/^[0-9a-f]+$/', $state);
    }

    public function testGenerateReturns64CharacterString(): void
    {
        $state = $this->manager->generate();
        $this->assertEquals(64, strlen($state));
    }

    public function testGenerateReturnsUniqueValues(): void
    {
        $states = [];
        for ($i = 0; $i < 10; $i++) {
            $states[] = $this->manager->generate();
        }
        $this->assertCount(10, array_unique($states));
    }


    public function testValidateReturnsFalseForInvalidState(): void
    {
        $result = $this->manager->validate('non_existent_state');
        $this->assertFalse($result);
    }

    public function testValidateReturnsFalseForEmptyState(): void
    {
        $result = $this->manager->validate('');
        $this->assertFalse($result);
    }


    public function testGenerateWithPkceReturnsRequiredKeys(): void
    {
        $pkce = $this->manager->generateWithPkce();
        $this->assertArrayHasKey('state', $pkce);
        $this->assertArrayHasKey('code_verifier', $pkce);
        $this->assertArrayHasKey('code_challenge', $pkce);
    }

    public function testPkceStateIsHexString(): void
    {
        $pkce = $this->manager->generateWithPkce();
        $this->assertMatchesRegularExpression('/^[0-9a-f]+$/', $pkce['state']);
        $this->assertEquals(64, strlen($pkce['state']));
    }

    public function testPkceCodeVerifierIs128HexChars(): void
    {
        $pkce = $this->manager->generateWithPkce();
        $this->assertEquals(128, strlen($pkce['code_verifier']));
    }

    public function testPkceCodeChallengeIsBase64Url(): void
    {
        $pkce = $this->manager->generateWithPkce();
        $this->assertNotEmpty($pkce['code_challenge']);
        $this->assertMatchesRegularExpression('/^[A-Za-z0-9\-_]+$/', $pkce['code_challenge']);
    }

    public function testGetCodeVerifierReturnsCorrectValue(): void
    {
        $pkce = $this->manager->generateWithPkce();
        $verifier = $this->manager->getCodeVerifier($pkce['state']);
        $this->assertEquals($pkce['code_verifier'], $verifier);
    }

    public function testGetCodeVerifierReturnsNullForInvalidState(): void
    {
        $verifier = $this->manager->getCodeVerifier('invalid_state');
        $this->assertNull($verifier);
    }


    public function testValidateReturnsTrueForGeneratedState(): void
    {
        $state = $this->manager->generate();

        $this->assertTrue($this->manager->validate($state));
    }

    public function testValidateConsumesStateOnlyOnce(): void
    {
        $state = $this->manager->generate();

        $this->assertTrue($this->manager->validate($state));
        $this->assertFalse($this->manager->validate($state));
    }

    public function testPkceStateCanBeValidatedAndConsumedOnce(): void
    {
        $pkce = $this->manager->generateWithPkce();

        $this->assertTrue($this->manager->validate($pkce['state']));
        $this->assertFalse($this->manager->validate($pkce['state']));
    }

    public function testValidateRejectsStateBoundToAnotherSession(): void
    {
        $state = $this->manager->generate();
        $originalNonce = $GLOBALS['__oauth_cookies'][\wise\oauth\OAuthStateManager::BINDING_COOKIE] ?? '';
        $this->assertNotSame('', $originalNonce);

        $GLOBALS['__oauth_cookies'][\wise\oauth\OAuthStateManager::BINDING_COOKIE] = bin2hex(random_bytes(32));

        $this->assertFalse(
            $this->manager->validate($state),
            'state 必须绑定发起授权的浏览器 Cookie，跨会话校验应失败'
        );
    }

    public function testValidateRejectsWhenBindingCookieMissing(): void
    {
        $state = $this->manager->generate();
        unset($GLOBALS['__oauth_cookies'][\wise\oauth\OAuthStateManager::BINDING_COOKIE]);

        $this->assertFalse($this->manager->validate($state));
    }

    public function testGenerateWritesHttpOnlySameSiteBindingCookie(): void
    {
        $this->manager->generate();

        $options = $GLOBALS['__oauth_cookie_options'][\wise\oauth\OAuthStateManager::BINDING_COOKIE] ?? [];
        $this->assertTrue($options['httponly'] ?? false);
        $this->assertSame('Lax', $options['samesite'] ?? null);
        $this->assertSame('/', $options['path'] ?? null);
    }

    public function testMultipleStatesShareBrowserBindingCookie(): void
    {
        $stateA = $this->manager->generate();
        $stateB = $this->manager->generate();

        $this->assertTrue($this->manager->validate($stateA));
        $this->assertTrue($this->manager->validate($stateB));
    }
}
