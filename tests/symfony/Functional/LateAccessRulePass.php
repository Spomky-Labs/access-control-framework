<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\HttpFoundation\RequestMatcher\PathRequestMatcher;

/**
 * Adds its rules to the map of Security, as a bundle that protects its own pages does.
 */
final class LateAccessRulePass implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        $container->getDefinition('security.access_map')
            ->addMethodCall('add', [new Definition(PathRequestMatcher::class, ['^/page/late']), ['ROLE_ADMIN'], null])
            ->addMethodCall('add', [new Definition(PathRequestMatcher::class, ['^/page/channel']), [], 'https']);
    }
}
