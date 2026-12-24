<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\Core\Tests\Authorization;

use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\IgnoreDeprecations;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use Symfony\Component\Security\Core\Authentication\Token\NullToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\AccessDecision;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManagerInterface;
use Symfony\Component\Security\Core\Authorization\AuthorizationChecker;
use Symfony\Component\Security\Core\Authorization\Strategy\UnanimousStrategy;
use Symfony\Component\Security\Core\Authorization\TokenAuthorizationChecker;
use Symfony\Component\Security\Core\Authorization\TraceableAccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;

#[Group('legacy')]
#[IgnoreDeprecations]
class PublicAccessTest extends TestCase
{
    #[TestWith([false, false])]
    #[TestWith([false, true])]
    #[TestWith([true, false])]
    #[TestWith([true, true])]
    public function testEachExplicitCheckIsDeprecatedOnce(bool $custom, bool $traceable)
    {
        $manager = new AccessDecisionManager([new AuthenticatedVoter(new AuthenticationTrustResolver())]);
        if ($custom) {
            $manager = $this->createStub(AccessDecisionManagerInterface::class);
            $manager->method('decide')->willReturn(false);
        }
        if ($traceable) {
            $manager = new TraceableAccessDecisionManager($manager);
        }

        $storage = new TokenStorage();
        $checker = new AuthorizationChecker($storage, $manager);
        $token = new NullToken();
        $decision = new AccessDecision();
        $this->assertDeprecatedOnce(static fn () => $checker->isGranted('PUBLIC_ACCESS', null, $decision), !$custom);
        $this->assertDeprecatedOnce(static fn () => $checker->isGrantedForUser(null, 'PUBLIC_ACCESS', null, $decision), !$custom);

        foreach ([null, $storage] as $tokenStorage) {
            $tokenChecker = new TokenAuthorizationChecker($token, $manager, $checker, $tokenStorage);
            $this->assertDeprecatedOnce(static fn () => $tokenChecker->isGranted('PUBLIC_ACCESS'), !$custom);
        }
    }

    public function testDirectDecisionAndVoteAreDeprecatedOnce()
    {
        $voter = new AuthenticatedVoter(new AuthenticationTrustResolver());
        $manager = new AccessDecisionManager([$voter]);
        $token = new NullToken();

        $this->assertDeprecatedOnce(static fn () => $manager->decide($token, ['PUBLIC_ACCESS']), true);
        $this->assertDeprecatedOnce(static fn () => $manager->decide($token, ['PUBLIC_ACCESS'], null, true), true);
        $this->assertDeprecatedOnce(static fn () => $manager->decide($token, ['PUBLIC_ACCESS'], null, new AccessDecision(), true), true);
        $this->assertDeprecatedOnce(static fn () => $voter->vote($token, null, ['PUBLIC_ACCESS']), VoterInterface::ACCESS_GRANTED);
        $this->assertDeprecatedOnce(static fn () => $voter->vote($token, null, ['PUBLIC_ACCESS'], new Vote()), VoterInterface::ACCESS_GRANTED);
    }

    public function testUnanimousStrategyOnlyDeprecatesTheMultipleAttributes()
    {
        $manager = new AccessDecisionManager([new AuthenticatedVoter(new AuthenticationTrustResolver())], new UnanimousStrategy());
        $messages = [];
        set_error_handler(static function (int $type, string $message) use (&$messages) {
            $messages[] = $message;
        }, \E_USER_DEPRECATED);
        try {
            $this->assertTrue($manager->decide(new NullToken(), ['PUBLIC_ACCESS', 'ROLE_USER'], null, null, true));
        } finally {
            restore_error_handler();
        }

        $this->assertCount(1, $messages);
        $this->assertStringContainsString('Passing more than one Security attribute', $messages[0]);
    }

    public function testNestedCheckInsideAccessControlIsStillDeprecated()
    {
        $token = new UsernamePasswordToken(new InMemoryUser('user', null), 'main');
        $storage = new TokenStorage();
        $storage->setToken($token);
        $checker = new AuthorizationChecker($storage, new AccessDecisionManager([new AuthenticatedVoter(new AuthenticationTrustResolver())]));
        $voter = $this->createStub(VoterInterface::class);
        $voter->method('vote')->willReturnCallback(static fn () => $checker->isGranted('PUBLIC_ACCESS') ? VoterInterface::ACCESS_GRANTED : VoterInterface::ACCESS_DENIED);
        $decision = new AccessDecision();
        $decision->isAccessControl = true;

        $this->assertDeprecatedOnce(static fn () => (new AccessDecisionManager([$voter]))->decide($token, ['PUBLIC_ACCESS'], null, $decision, true), true);
    }

    public function testExceptionDoesNotSuppressTheNextCheck()
    {
        $token = new NullToken();
        $voter = $this->createStub(VoterInterface::class);
        $voter->method('vote')->willThrowException(new \RuntimeException('Vote failed.'));
        $manager = new AccessDecisionManager([$voter]);
        $this->assertDeprecatedOnce(static function () use ($manager, $token) {
            try {
                $manager->decide($token, ['PUBLIC_ACCESS']);
            } catch (\RuntimeException $e) {
                return 'Vote failed.' === $e->getMessage();
            }

            return false;
        }, true);

        $this->assertDeprecatedOnce(static fn () => (new AccessDecisionManager())->decide($token, ['PUBLIC_ACCESS']), false);
    }

    private function assertDeprecatedOnce(\Closure $check, bool|int $expected): void
    {
        $messages = [];
        set_error_handler(static function (int $type, string $message) use (&$messages) {
            $messages[] = $message;
        }, \E_USER_DEPRECATED);
        try {
            $result = $check();
        } finally {
            restore_error_handler();
        }

        $this->assertSame($expected, $result);
        $this->assertSame(['Since symfony/security-core 8.3: Checking the "PUBLIC_ACCESS" attribute is deprecated. Remove the check if access is unconditional or use a custom attribute if a voter can deny access.'], $messages);
    }
}
