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
use Symfony\Component\Security\Http\AccessMapInterface;

/**
 * Records the lookup made by AccessListener independently of channel checks.
 *
 * @internal
 */
final readonly class TraceableAccessMap implements AccessMapInterface
{
    public function __construct(
        private AccessMapInterface $map,
        private \WeakMap $matches,
        private AccessRequirements $requirements,
    ) {
    }

    public function getPatterns(Request $request): array
    {
        unset($this->matches[$request]);
        $patterns = $this->map->getPatterns($request);

        $this->requirements->recordRule($request, $this->matches[$request] ?? null, $patterns[0]);

        return $patterns;
    }
}
