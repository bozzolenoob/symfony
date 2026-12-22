<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\Core\Authorization;

use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Strategy\AccessDecisionStrategyInterface;
use Symfony\Component\Security\Core\Authorization\Strategy\AffirmativeStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\ConsensusStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\UnanimousStrategy;
use Symfony\Component\Security\Core\Authorization\Voter\CacheableVoterInterface;
use Symfony\Component\Security\Core\Authorization\Voter\TraceableVoter;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Component\Security\Core\Exception\InvalidArgumentException;

/**
 * AccessDecisionManager is the base class for all access decision managers
 * that use decision voters.
 *
 * @author Fabien Potencier <fabien@symfony.com>
 */
final class AccessDecisionManager implements AccessDecisionManagerInterface
{
    private const VALID_VOTES = [
        VoterInterface::ACCESS_GRANTED => true,
        VoterInterface::ACCESS_DENIED => true,
        VoterInterface::ACCESS_ABSTAIN => true,
    ];

    private array $votersCacheAttributes = [];
    private array $votersCacheObject = [];
    private AccessDecisionStrategyInterface $strategy;
    private array $accessDecisionStack = [];
    private ?int $consensusLimit = null;

    /**
     * @param iterable<mixed, VoterInterface> $voters An array or an iterator of VoterInterface instances
     */
    public function __construct(
        private iterable $voters = [],
        ?AccessDecisionStrategyInterface $strategy = null,
    ) {
        $this->strategy = $strategy ?? new AffirmativeStrategy();

        if ($strategy instanceof ConsensusStrategy) {
            // A custom countable iterator may yield more voters than it reports.
            if ($voters instanceof BoundedVoteIterator) {
                $this->consensusLimit = $voters->limit;
                $this->voters = $voters->iterator;
            } elseif (\is_array($voters)) {
                $this->consensusLimit = \count($voters);
            }
        }
    }

    /**
     * @param bool $allowMultipleAttributes Whether to allow passing multiple values to the $attributes array
     *                                      This argument is deprecated since Symfony 8.2 and will be removed in 9.0
     */
    public function decide(TokenInterface $token, array $attributes, mixed $object = null, bool|AccessDecision|null $accessDecision = null, bool $allowMultipleAttributes = false): bool
    {
        if (\is_bool($accessDecision)) {
            $allowMultipleAttributes = $accessDecision;
            $accessDecision = null;
        }

        // Special case for AccessListener, which passes all attributes of the matched access_control rule at once
        if (\count($attributes) > 1) {
            if (!$allowMultipleAttributes) {
                throw new InvalidArgumentException(\sprintf('Passing more than one Security attribute to "%s()" is not supported.', __METHOD__));
            }

            trigger_deprecation('symfony/security-core', '8.2', 'Passing more than one Security attribute to "%s()" is deprecated, pass a single attribute instead. For an "access_control" rule, move the roles to "allow_if" or to the role hierarchy. The "$allowMultipleAttributes" argument will be removed in 9.0.', __METHOD__);
        }

        $accessDecision ??= end($this->accessDecisionStack) ?: new AccessDecision();
        $this->accessDecisionStack[] = $accessDecision;

        $accessDecision->strategy = $this->strategy instanceof \Stringable ? $this->strategy : get_debug_type($this->strategy);

        try {
            $results = $this->collectResults($token, $attributes, $object, $accessDecision);
            if (null !== $this->consensusLimit) {
                $results = new BoundedVoteIterator($results, $this->consensusLimit);
            }

            return $accessDecision->isGranted = $this->strategy->decide($results, $accessDecision);
        } finally {
            array_pop($this->accessDecisionStack);
        }
    }

    /**
     * @return \Traversable<int, VoterInterface::ACCESS_*>
     */
    private function collectResults(TokenInterface $token, array $attributes, mixed $object, AccessDecision $accessDecision): \Traversable
    {
        // Voters are asked about each attribute separately so that the unanimous strategy denies access if any of them is denied
        if (\count($attributes) > 1 && $this->strategy instanceof UnanimousStrategy) {
            foreach ($attributes as $attribute) {
                yield from $this->collectResults($token, [$attribute], $object, $accessDecision);
            }

            return;
        }

        $singleAttribute = null;
        if (1 === \count($attributes) && \is_string($attribute = $attributes[array_key_first($attributes)])) {
            $singleAttribute = $attribute;
        }

        $keyObject = \is_object($object) ? $object::class : get_debug_type($object);

        foreach ($this->voters as $key => $voter) {
            if ($voter instanceof CacheableVoterInterface) {
                if (null !== $singleAttribute) {
                    if (!isset($attributeCache)) {
                        $attributeCache = &$this->votersCacheAttributes[$singleAttribute];
                    }
                    if (!($attributeCache[$key] ??= $voter->supportsAttribute($singleAttribute))) {
                        continue;
                    }
                } elseif (!$this->supportsAnyAttribute($voter, $key, $attributes)) {
                    continue;
                }

                if (!isset($typeCache)) {
                    $typeCache = &$this->votersCacheObject[$keyObject];
                }
                if (!($typeCache[$key] ??= $voter->supportsType($keyObject))) {
                    continue;
                }
            }

            $vote = new Vote();
            $result = $voter->vote($token, $object, $attributes, $vote);

            if (!\is_int($result) || !(self::VALID_VOTES[$result] ?? false)) {
                throw new \LogicException(\sprintf('"%s::vote()" must return one of "%s" constants ("ACCESS_GRANTED", "ACCESS_DENIED" or "ACCESS_ABSTAIN"), "%s" returned.', get_debug_type($voter), VoterInterface::class, var_export($result, true)));
            }

            $voter = $voter instanceof TraceableVoter ? $voter->getDecoratedVoter() : $voter;
            $vote->voter = $voter instanceof \Stringable ? $voter : get_debug_type($voter);
            $vote->result = $result;
            $accessDecision->votes[] = $vote;

            yield $result;
        }
    }

    // Non-string attributes cannot be filtered by supportsAttribute().
    private function supportsAnyAttribute(CacheableVoterInterface $voter, mixed $key, array $attributes): bool
    {
        foreach ($attributes as $attribute) {
            if (!\is_string($attribute) || ($this->votersCacheAttributes[$attribute][$key] ??= $voter->supportsAttribute($attribute))) {
                return true;
            }
        }

        return [] === $attributes;
    }
}
