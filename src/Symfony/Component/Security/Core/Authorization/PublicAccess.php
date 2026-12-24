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

/**
 * Report an explicit check once, even when it goes through a decorator, a decision manager and a voter.
 * A nested call to an authorization checker starts a new check.
 *
 * @internal
 */
final class PublicAccess
{
    /** @var \WeakMap<TokenInterface, true>|null */
    private static ?\WeakMap $active = null;

    public static function check(TokenInterface $token, \Closure $decide): bool
    {
        self::deprecate();

        return self::delegate($token, $decide);
    }

    public static function decide(TokenInterface $token, AccessDecision $decision, \Closure $decide): bool
    {
        if (!$decision->isAccessControl) {
            self::deprecate($token);
        }

        return self::delegate($token, $decide);
    }

    public static function delegate(TokenInterface $token, \Closure $decide): bool
    {
        if (isset(self::$active[$token])) {
            return $decide();
        }

        self::$active ??= new \WeakMap();
        self::$active[$token] = true;

        try {
            return $decide();
        } finally {
            unset(self::$active[$token]);
        }
    }

    public static function deprecate(?TokenInterface $token = null): void
    {
        if (null !== $token && isset(self::$active[$token])) {
            return;
        }

        trigger_deprecation('symfony/security-core', '8.3', 'Checking the "PUBLIC_ACCESS" attribute is deprecated. Remove the check if access is unconditional or use a custom attribute if a voter can deny access.');
    }
}
