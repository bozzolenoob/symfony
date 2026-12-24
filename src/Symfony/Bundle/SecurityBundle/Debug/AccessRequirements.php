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
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * @internal
 */
final readonly class AccessRequirements
{
    /** @var \WeakMap<Request, \WeakReference<ControllerEvent>> */
    private \WeakMap $controllers;
    private \WeakMap $rules;

    /**
     * @param array<string, class-string> $controllerClasses
     */
    public function __construct(
        private array $controllerClasses,
    ) {
        $this->controllers = new \WeakMap();
        $this->rules = new \WeakMap();
    }

    public function recordRule(Request $request, ?int $index, ?array $attributes): void
    {
        $this->rules[$request] = null === $index ? null : [$index, $attributes];
    }

    public function onKernelController(ControllerEvent $event): void
    {
        // Listeners can replace the controller until the arguments have been resolved.
        $this->controllers[$event->getRequest()] = \WeakReference::create($event);
    }

    /**
     * @return list<array{source: string, attribute: string, subject: ?string}>
     */
    public function collect(Request $request): array
    {
        $requirements = [];
        if (isset($this->rules[$request])) {
            [$index, $attributes] = $this->rules[$request];
            $requirements[] = ['source' => 'access_control #'.$index, 'attribute' => $attributes ? implode(', ', $attributes) : '-', 'subject' => 'Request'];
        }

        $event = ($this->controllers[$request] ?? null)?->get();
        $controller = $event?->getController() ?? $request->attributes->get('_controller');
        if (!$controller) {
            return $requirements;
        }

        try {
            $attributes = $request->attributes->get('_controller_attributes');
            $checks = null === $attributes ? null : array_values(array_filter($attributes, static fn ($attribute) => $attribute instanceof IsGranted));
            if ([] === $checks) {
                return $requirements;
            }

            $declarations = $this->getDeclarations($controller);
            if (null !== $checks && \count($checks) !== \count($declarations)) {
                foreach ($checks as $check) {
                    $this->append($requirements, $request, 'Controller', $check);
                }

                return $requirements;
            }

            foreach ($declarations as $i => [$source, $reflection]) {
                $check = $checks[$i] ?? null;
                if (!$check) {
                    if (IsGranted::class !== $reflection->getName()) {
                        $requirements[] = ['source' => $source, 'attribute' => $reflection->getName().' (unavailable)', 'subject' => null];
                        continue;
                    }
                    if (self::hasInitializer($reflection)) {
                        $requirements[] = ['source' => $source, 'attribute' => 'Unavailable', 'subject' => null];
                        continue;
                    }

                    $check = $reflection->newInstance();
                } elseif (!self::matchesDeclaration($check, $reflection)) {
                    $source = 'Controller';
                }

                $this->append($requirements, $request, $source, $check);
            }
        } catch (\Throwable) {
            // A controller that the firewall never reached may not be resolvable.
            $requirements[] = ['source' => 'Controller', 'attribute' => 'Unavailable', 'subject' => null];
        }

        return $requirements;
    }

    private function getDeclarations(mixed $controller): array
    {
        $declarations = [];
        foreach ($this->reflectController($controller) as $reflector) {
            if (!$reflector) {
                continue;
            }

            $source = $reflector instanceof \ReflectionMethod ? $reflector->getDeclaringClass()->name.'::'.$reflector->name : $reflector->name;
            foreach ($reflector->getAttributes(IsGranted::class, \ReflectionAttribute::IS_INSTANCEOF) as $reflection) {
                $declarations[] = [$source, $reflection];
            }
        }

        return $declarations;
    }

    private static function hasInitializer(\ReflectionAttribute $reflection): bool
    {
        // Only the textual representation exposes "new" without evaluating the arguments.
        return str_contains((string) $reflection, 'new ');
    }

    private static function matchesDeclaration(IsGranted $check, \ReflectionAttribute $reflection): bool
    {
        if ($check::class !== $reflection->getName()) {
            return false;
        }
        if (IsGranted::class !== $check::class || self::hasInitializer($reflection)) {
            return true;
        }

        $arguments = $reflection->getArguments();

        return $check->attribute === ($arguments['attribute'] ?? $arguments[0] ?? null)
            && $check->subject === ($arguments['subject'] ?? $arguments[1] ?? null);
    }

    private function append(array &$requirements, Request $request, string $source, IsGranted $check): void
    {
        if ($check->methods && !\in_array($request->getMethod(), $check->methods, true)) {
            return;
        }

        $requirements[] = [
            'source' => $source,
            'attribute' => self::describe($check->attribute),
            'subject' => \is_array($check->subject) ? implode(', ', array_map(self::describe(...), $check->subject)) : self::describe($check->subject),
        ];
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
