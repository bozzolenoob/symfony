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

use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * @internal
 */
final readonly class IsGrantedDeclaration
{
    public IsGranted $check;
    private bool $resolved;

    public function __construct(
        public string $source,
        \ReflectionAttribute $reflection,
    ) {
        if (IsGranted::class !== $reflection->getName()) {
            $this->resolved = false;
            $this->check = new IsGranted($reflection->getName().' (unavailable)');

            return;
        }

        // getArguments() evaluates every initializer, even when only the HTTP methods are needed.
        // Read literal arguments independently from PHP's non-evaluating reflection output.
        $arguments = [];
        preg_match_all('/^    Argument #(\d+) \[ (?:(\w+) = )?(.*) \]$/m', (string) $reflection, $matches, \PREG_SET_ORDER);
        foreach ($matches as [, $index, $name, $value]) {
            $name = $name ?: match ($index) {
                '0' => 'attribute',
                '1' => 'subject',
                '5' => 'methods',
                default => null,
            };
            if (\in_array($name, ['attribute', 'subject', 'methods'], true)) {
                $arguments[$name] = self::readLiteral($value);
            }
        }

        $methods = $arguments['methods'] ?? [];
        $this->resolved = \is_string($arguments['attribute'] ?? null) && false !== ($arguments['subject'] ?? null) && false !== $methods;
        $this->check = new IsGranted(
            $this->resolved ? $arguments['attribute'] : 'Unavailable',
            $this->resolved ? ($arguments['subject'] ?? null) : null,
            methods: false === $methods ? [] : $methods,
        );
    }

    public function matches(IsGranted $check): bool
    {
        // setController() can supply attributes unrelated to this declaration.
        return $this->check === $check || $this->resolved
            && IsGranted::class === $check::class
            && $this->check->attribute === $check->attribute
            && $this->check->subject === $check->subject
            && $this->check->methods === $check->methods;
    }

    private static function readLiteral(string $value): string|array|false|null
    {
        if ('NULL' === $value) {
            return null;
        }
        if (preg_match("/^'([^']*)'$/D", $value, $match)) {
            return $match[1];
        }
        if (!str_starts_with($value, '[') || !str_ends_with($value, ']')) {
            return false;
        }

        $items = [];
        $offset = 1;
        while ($offset < \strlen($value) - 1) {
            if (!preg_match("/\G(?:(?:'([^']*)'|\d+) => )?'([^']*)'(?:, |(?=\]$))/", $value, $match, 0, $offset)) {
                return false;
            }
            if ('' !== $match[1]) {
                $items[$match[1]] = $match[2];
            } else {
                $items[] = $match[2];
            }
            $offset += \strlen($match[0]);
        }

        return $items;
    }
}
