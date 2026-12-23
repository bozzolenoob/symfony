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

/**
 * A fixed list of shared voters or the votes they produce after filtering.
 *
 * @internal
 *
 * @template T
 *
 * @implements \IteratorAggregate<int, T>
 */
final readonly class BoundedVoteIterator implements \IteratorAggregate
{
    /**
     * @param \Traversable<int, T> $iterator
     * @param int                  $limit    Upper bound on the number of votes
     */
    public function __construct(
        public \Traversable $iterator,
        public int $limit,
    ) {
    }

    public function getIterator(): \Traversable
    {
        return $this->iterator;
    }
}
