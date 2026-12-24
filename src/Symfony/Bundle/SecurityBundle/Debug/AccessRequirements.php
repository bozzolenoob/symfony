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

        $attributes = $request->attributes->get('_controller_attributes');
        $checks = null === $attributes ? null : array_values(array_filter($attributes, static fn ($attribute) => $attribute instanceof IsGranted));
        if ([] === $checks) {
            return $requirements;
        }

        try {
            $declarations = $this->getDeclarations($controller);
        } catch (\Throwable) {
            if (null === $checks) {
                $requirements[] = ['source' => 'Controller', 'attribute' => 'Unavailable', 'subject' => null];
            }
            $declarations = [];
        }

        if (null !== $checks && \count($checks) !== \count($declarations)) {
            $declarations = [];
        }

        foreach ($checks ?? array_column($declarations, 'check') as $i => $check) {
            if ($check->methods && !\in_array($request->getMethod(), $check->methods, true)) {
                continue;
            }

            $declaration = $declarations[$i] ?? null;
            $requirements[] = [
                'source' => $declaration?->matches($check) ? $declaration->source : 'Controller',
                'attribute' => self::describe($check->attribute),
                'subject' => \is_array($check->subject) ? implode(', ', array_map(self::describe(...), $check->subject)) : self::describe($check->subject),
            ];
        }

        return $requirements;
    }

    /**
     * @return list<IsGrantedDeclaration>
     */
    private function getDeclarations(mixed $controller): array
    {
        $declarations = [];
        foreach ($this->reflectController($controller) as $reflector) {
            if (!$reflector) {
                continue;
            }

            $source = $reflector instanceof \ReflectionMethod ? $reflector->getDeclaringClass()->name.'::'.$reflector->name : $reflector->name;
            foreach ($reflector->getAttributes(IsGranted::class, \ReflectionAttribute::IS_INSTANCEOF) as $reflection) {
                $declarations[] = new IsGrantedDeclaration($source, $reflection);
            }
        }

        return $declarations;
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
        if (null === $value || \is_string($value)) {
            return $value;
        }

        try {
            return $value instanceof \Closure ? 'Closure' : (string) $value;
        } catch (\Throwable) {
            return 'Unavailable';
        }
    }
}
