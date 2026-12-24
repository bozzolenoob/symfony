<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Bundle\SecurityBundle\DependencyInjection\Compiler;

use Symfony\Bundle\SecurityBundle\Debug\AccessRequirements;
use Symfony\Bundle\SecurityBundle\Debug\TraceableAccessControlMatcher;
use Symfony\Bundle\SecurityBundle\Debug\TraceableAccessMap;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\Security\Http\AccessMap;
use Symfony\Component\Security\Http\Firewall\AccessListener;

/**
 * @internal
 */
final class RegisterAccessRequirementsPass implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        if (!$container->hasDefinition('profiler') || !$container->hasDefinition('debug.security.firewall') || !$container->hasDefinition('data_collector.security')) {
            return;
        }

        $classes = [];
        foreach ($container->getDefinitions() as $id => $definition) {
            if ($definition->isPublic() && ($class = $definition->getClass()) && $id !== $class) {
                $classes[$id] = $class;
            }
        }
        foreach ($container->getAliases() as $id => $alias) {
            if ($alias->isPublic() && ($class = $container->findDefinition($id)->getClass())) {
                $classes[$id] = $class;
            }
        }

        $container->register('debug.security.access_requirements', AccessRequirements::class)
            ->setArguments([$classes])
            ->addTag('kernel.event_listener', ['event' => 'kernel.controller', 'method' => 'onKernelController', 'priority' => 256]);
        $requirements = new Reference('debug.security.access_requirements');
        $container->getDefinition('data_collector.security')->addArgument($requirements);

        if (!$container->hasDefinition('security.access_map') || !$container->hasDefinition('security.access_listener')) {
            return;
        }

        $listener = $container->getDefinition('security.access_listener');
        $reference = $listener->getArguments()[2] ?? null;
        if (AccessListener::class !== $listener->getClass() || !$reference instanceof Reference || 'security.access_map' !== (string) $reference) {
            return;
        }

        $map = $container->getDefinition('security.access_map');
        if (AccessMap::class !== $map->getClass() || $map->getFactory() || $map->getConfigurator()) {
            return;
        }

        if (!$calls = $map->getMethodCalls()) {
            return;
        }

        foreach ($calls as [$method, $arguments]) {
            if ('add' !== $method || !isset($arguments[0])) {
                return;
            }
        }

        $container->register('debug.security.access_matches', \WeakMap::class);
        $matches = new Reference('debug.security.access_matches');
        foreach ($calls as $index => $call) {
            $calls[$index][1][0] = new Definition(TraceableAccessControlMatcher::class, [$call[1][0], $index + 1, $matches]);
        }
        $map->setMethodCalls($calls);

        $container->register('debug.security.access_map', TraceableAccessMap::class)
            ->setArguments([new Reference('security.access_map'), $matches, $requirements]);
        $listener->replaceArgument(2, new Reference('debug.security.access_map'));
    }
}
