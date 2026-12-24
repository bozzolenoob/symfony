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
use Symfony\Component\Security\Core\Authorization\AccessDecision;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManagerInterface;
use Symfony\Component\Security\Core\Authorization\AuthorizationChecker;
use Symfony\Component\Security\Core\Authorization\TokenAuthorizationChecker;
use Symfony\Component\Security\Core\Authorization\TraceableAccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;

#[Group('legacy')]
#[IgnoreDeprecations]
class PublicAccessTest extends TestCase
{
    private array $messages = [];

    protected function setUp(): void
    {
        set_error_handler(function (int $type, string $message) {
            $this->messages[] = $message;
        }, \E_USER_DEPRECATED);
    }

    protected function tearDown(): void
    {
        restore_error_handler();
    }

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

    public function testDirectDecisionsAndVotesDoNotTriggerCheckerDeprecations()
    {
        $voter = new AuthenticatedVoter(new AuthenticationTrustResolver());
        $manager = new AccessDecisionManager([$voter]);
        $token = new NullToken();

        $this->assertTrue($manager->decide($token, ['PUBLIC_ACCESS']));
        $this->assertTrue($manager->decide($token, ['PUBLIC_ACCESS'], null, new AccessDecision(), true));
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $voter->vote($token, null, ['PUBLIC_ACCESS']));
        $this->assertSame([], $this->messages);
    }

    private function assertDeprecatedOnce(\Closure $check, bool $expected): void
    {
        $this->messages = [];
        $this->assertSame($expected, $check());
        $this->assertSame(['Since symfony/security-core 8.3: Checking the "PUBLIC_ACCESS" attribute is deprecated. Remove the check if access is unconditional or use a custom attribute if a voter can deny access.'], $this->messages);
    }
}
