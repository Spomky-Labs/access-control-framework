<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use AccessControl\Bundle\AccessControlBundle;
use Psr\Log\NullLogger;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Core\User\InMemoryUser;

/**
 * An application whose security.access_control names more paths than its firewalls cover, with and
 * without this bundle: a firewall that has its security turned off, and a path no firewall matches.
 */
class SecurityRulesScopeKernel extends Kernel
{
    use MicroKernelTrait;

    public function __construct(
        private readonly bool $withAccessControl,
    ) {
        parent::__construct('test', true);
    }

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new SecurityBundle();

        if ($this->withAccessControl) {
            yield new AccessControlBundle();
        }
    }

    public function page(): Response
    {
        return new Response('reached');
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-rules-scope/' . ($this->withAccessControl ? 'both' : 'security');
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-rules-scope/log';
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->add('page', '/{path}')
            ->requirements([
                'path' => '.+',
            ])
            ->controller($this->page(...));
    }

    protected function configureContainer(ContainerBuilder $container, LoaderInterface $loader): void
    {
        $container->loadFromExtension('framework', [
            'secret' => 'foo-secret',
            'router' => [
                'utf8' => true,
            ],
            'test' => true,
        ]);

        $container->loadFromExtension('security', [
            'password_hashers' => [
                InMemoryUser::class => 'plaintext',
            ],
            'providers' => [
                'main' => [
                    'memory' => [
                        'users' => [
                            'alice' => [
                                'password' => 'pa$$word',
                                'roles' => ['ROLE_ADMIN'],
                            ],
                            'bob' => [
                                'password' => 'pa$$word',
                                'roles' => ['ROLE_USER'],
                            ],
                        ],
                    ],
                ],
            ],
            'firewalls' => [
                'assets' => [
                    'pattern' => '^/assets/',
                    'security' => false,
                ],
                'main' => [
                    'pattern' => '^/app/',
                    'http_basic' => null,
                    'provider' => 'main',
                ],
            ],
            'access_control' => [
                [
                    'path' => '/secure$',
                    'roles' => 'PUBLIC_ACCESS',
                    'requires_channel' => 'https',
                ],
                [
                    'path' => '^/',
                    'roles' => 'ROLE_ADMIN',
                ],
            ],
        ]);
    }

    protected function build(ContainerBuilder $container): void
    {
        $container->register('logger', NullLogger::class);
    }
}
