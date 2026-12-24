<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Bundle\SecurityBundle\Debug;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcherInterface;

/**
 * @internal
 */
final readonly class TraceableAccessControlMatcher implements RequestMatcherInterface
{
    public function __construct(
        private RequestMatcherInterface $matcher,
        private int $index,
        private \WeakMap $matches,
    ) {
    }

    public function matches(Request $request): bool
    {
        if (!$this->matcher->matches($request)) {
            return false;
        }

        $this->matches[$request] = $this->index;

        return true;
    }
}
