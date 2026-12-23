<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Authorization\Strategy;

use Symfony\Component\Security\Core\Authentication\Token\NullToken;
use Symfony\Component\Security\Core\Authorization\AccessDecision;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\Strategy\ConsensusStrategy;
use Symfony\Component\Security\Core\Authorization\Voter\CacheableVoterInterface;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Component\Security\Core\Test\AccessDecisionStrategyTestCase;

class ConsensusStrategyTest extends AccessDecisionStrategyTestCase
{
    public function testStopsAfterAnIrreversibleMajority()
    {
        $manager = new AccessDecisionManager([...self::getVoters(0, 0, 10), ...self::getVoters(0, 90, 0)], new ConsensusStrategy());

        $this->assertFalse($manager->decide(new NullToken(), ['EDIT'], null, $decision = new AccessDecision()));
        $this->assertCount(56, $decision->votes);
    }

    public function testFilteredVotersAreNotCountedAsVotes()
    {
        $excluded = $this->createMock(CacheableVoterInterface::class);
        $excluded->method('supportsAttribute')->willReturn(false);
        $excluded->expects($this->never())->method('vote');
        $manager = new AccessDecisionManager([...array_fill(0, 16, $excluded), ...self::getVoters(0, 4, 0)], new ConsensusStrategy());

        $this->assertFalse($manager->decide(new NullToken(), ['EDIT'], null, $decision = new AccessDecision()));
        $this->assertCount(4, $decision->votes);
        $this->assertFalse($manager->decide(new NullToken(), ['EDIT'], null, $decision = new AccessDecision()));
        $this->assertCount(4, $decision->votes);
    }

    public function testCachedExclusionsAfterTheDecidingVote()
    {
        $excluded = $this->createMock(CacheableVoterInterface::class);
        $excluded->expects($this->exactly(16))->method('supportsAttribute')->willReturn(true);
        $excluded->expects($this->exactly(16))->method('supportsType')->willReturn(false);
        $excluded->expects($this->never())->method('vote');
        $manager = new AccessDecisionManager([...self::getVoters(0, 4, 0), ...array_fill(0, 16, $excluded)], new ConsensusStrategy());

        foreach ([4, 4] as $expected) {
            $this->assertFalse($manager->decide(new NullToken(), ['EDIT'], null, $decision = new AccessDecision()));
            $this->assertCount($expected, $decision->votes);
        }
    }

    public function testDoesNotTrustAnArbitraryCountable()
    {
        $voters = new class(self::getVoters(1, 2, 0)) extends \ArrayIterator {
            public function count(): int
            {
                return 1;
            }
        };

        $this->assertFalse((new AccessDecisionManager($voters, new ConsensusStrategy()))->decide(new NullToken(), ['EDIT']));
    }

    public function testAnIncompleteSelectionIsNeverReused()
    {
        $changing = $this->createMock(VoterInterface::class);
        $changing->expects($this->exactly(4))->method('vote')->willReturn(VoterInterface::ACCESS_GRANTED, VoterInterface::ACCESS_GRANTED, VoterInterface::ACCESS_ABSTAIN, VoterInterface::ACCESS_ABSTAIN);
        $manager = new AccessDecisionManager([$changing, $changing, ...self::getVoters(1, 2, 0)], new ConsensusStrategy());
        $token = new NullToken();
        $this->assertTrue($manager->decide($token, ['EDIT'], null, $decision = new AccessDecision()));
        $this->assertCount(3, $decision->votes);

        $this->assertFalse($manager->decide($token, ['EDIT'], null, $decision = new AccessDecision()));
        $this->assertCount(5, $decision->votes);
    }

    public function testReferencedArrayElementsCanChangeBetweenDecisions()
    {
        $voter = self::getVoter(VoterInterface::ACCESS_DENIED);
        $manager = new AccessDecisionManager([&$voter], new ConsensusStrategy());
        $token = new NullToken();
        $this->assertFalse($manager->decide($token, ['EDIT']));
        $voter = self::getVoter(VoterInterface::ACCESS_GRANTED);
        $this->assertTrue($manager->decide($token, ['EDIT']));
    }

    public function testSelectionDependsOnTheAttributeAndSubjectType()
    {
        $voter = $this->createMock(CacheableVoterInterface::class);
        $voter->method('supportsAttribute')->willReturnMap([['EDIT', true], ['VIEW', false]]);
        $voter->method('supportsType')->willReturnMap([['string', false], ['int', true]]);
        $voter->expects($this->exactly(2))->method('vote')->willReturn(VoterInterface::ACCESS_GRANTED, VoterInterface::ACCESS_DENIED);

        $manager = new AccessDecisionManager([$voter], new ConsensusStrategy());
        $token = new NullToken();
        $this->assertFalse($manager->decide($token, ['VIEW'], 1));
        $this->assertFalse($manager->decide($token, ['EDIT'], 'subject'));
        $this->assertTrue($manager->decide($token, ['EDIT'], 1));
        $this->assertFalse($manager->decide($token, ['EDIT'], 2));
    }

    public static function provideStrategyTests(): iterable
    {
        $strategy = new ConsensusStrategy();

        yield [$strategy, self::getVoters(1, 0, 0), true];
        yield [$strategy, self::getVoters(1, 2, 0), false];
        yield [$strategy, self::getVoters(2, 1, 0), true];
        yield [$strategy, self::getVoters(0, 0, 1), false];

        yield [$strategy, self::getVoters(2, 2, 0), true];
        yield [$strategy, self::getVoters(2, 2, 1), true];

        $strategy = new ConsensusStrategy(true);

        yield [$strategy, self::getVoters(0, 0, 1), true];

        $strategy = new ConsensusStrategy(false, false);

        yield [$strategy, self::getVoters(2, 2, 0), false];
        yield [$strategy, self::getVoters(2, 2, 1), false];
    }
}
