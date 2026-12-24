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
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * @internal
 */
final readonly class AccessRequirements
{
    /**
     * @param array<string, class-string> $controllerClasses
     */
    public function __construct(
        private array $controllerClasses,
        private ?TraceableAccessMap $map = null,
    ) {
    }

    /**
     * @return list<array{source: string, attribute: string, subject: ?string}>
     */
    public function collect(Request $request): array
    {
        $requirements = [];
        if ($rule = $this->map?->getRule($request)) {
            [$index, $attributes] = $rule;
            $requirements[] = ['source' => 'access_control #'.$index, 'attribute' => $attributes ? implode(', ', $attributes) : '-', 'subject' => 'Request'];
        }

        $controller = $request->attributes->get('_controller');
        if (!$controller) {
            return $requirements;
        }

        try {
            [$class, $method] = $this->reflectController($controller);
            $instances = array_values(array_filter($request->attributes->get('_controller_attributes') ?? [], static fn ($attribute) => $attribute instanceof IsGranted));
            $position = 0;
            foreach ([$class, $method] as $reflector) {
                if (!$reflector) {
                    continue;
                }

                $source = $reflector instanceof \ReflectionMethod ? $reflector->getDeclaringClass()->name.'::'.$reflector->name : $reflector->name;
                foreach ($reflector->getAttributes(IsGranted::class, \ReflectionAttribute::IS_INSTANCEOF) as $reflection) {
                    $check = $instances[$position++] ?? null;
                    if (!$check || $check::class !== $reflection->getName()) {
                        // Do not run a custom attribute constructor on a controller the firewall blocked.
                        if (IsGranted::class !== $reflection->getName()) {
                            $requirements[] = ['source' => $source, 'attribute' => $reflection->getName().' (unavailable)', 'subject' => null];
                            continue;
                        }

                        $check = $reflection->newInstance();
                    }

                    if ($check->methods && !\in_array($request->getMethod(), $check->methods, true)) {
                        continue;
                    }

                    $requirements[] = [
                        'source' => $source,
                        'attribute' => self::describe($check->attribute),
                        'subject' => \is_array($check->subject) ? implode(', ', array_map(self::describe(...), $check->subject)) : self::describe($check->subject),
                    ];
                }
            }
        } catch (\Throwable) {
            // A controller that the firewall never reached may not be resolvable.
            $requirements[] = ['source' => 'Controller', 'attribute' => 'Unavailable', 'subject' => null];
        }

        return $requirements;
    }

    /**
     * @return array{?\ReflectionClass, \ReflectionFunctionAbstract}
     */
    private function reflectController(mixed $controller): array
    {
        if ($controller instanceof \Closure || \is_string($controller) && \function_exists($controller)) {
            $function = new \ReflectionFunction($controller);

            return [$function->isAnonymous() ? null : $function->getClosureCalledClass(), $function];
        }

        if (\is_string($controller)) {
            $controller = explode('::', $controller, 2);
        } elseif (\is_object($controller)) {
            $controller = [$controller];
        }

        if (!isset($controller[0])) {
            throw new \ReflectionException('Missing controller class.');
        }

        $class = $controller[0];
        if (\is_string($class)) {
            $class = ltrim($class, '\\');
            $class = $this->controllerClasses[$class] ?? $class;
        }
        $class = new \ReflectionClass($class);

        return [$class, $class->getMethod($controller[1] ?? '__invoke')];
    }

    private static function describe(mixed $value): ?string
    {
        return match (true) {
            null === $value => null,
            $value instanceof \Closure => 'Closure',
            default => (string) $value,
        };
    }
}
