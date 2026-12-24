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
final class TraceableAccessMap implements AccessMapInterface
{
    private \WeakMap $rules;

    public function __construct(
        private readonly AccessMapInterface $map,
        private readonly \WeakMap $matches,
    ) {
        $this->rules = new \WeakMap();
    }

    public function getPatterns(Request $request): array
    {
        unset($this->matches[$request], $this->rules[$request]);
        $patterns = $this->map->getPatterns($request);

        if (isset($this->matches[$request])) {
            $this->rules[$request] = [$this->matches[$request], $patterns[0]];
        }

        return $patterns;
    }

    public function getRule(Request $request): ?array
    {
        return $this->rules[$request] ?? null;
    }
}
