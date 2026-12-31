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
use Symfony\Component\ExpressionLanguage\Expression;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use function md5;
use function serialize;

/**
 * An application whose controllers and rules are met by visitors it does not know.
 */
class AnonymousRequesterKernel extends Kernel
{
    use MicroKernelTrait;

    /**
     * @param array<mixed> $decisionManager the security.access_decision_manager block
     */
    public function __construct(
        private readonly bool $withAccessControl,
        private readonly array $decisionManager,
        private readonly bool $withTheApplicationClosed,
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

    #[IsGranted('IS_AUTHENTICATED_FULLY')]
    public function authenticated(): Response
    {
        return new Response('answered');
    }

    #[IsGranted('EDIT')]
    public function voted(): Response
    {
        return new Response('answered');
    }

    #[IsGranted(new Expression('1 == 1'))]
    public function expression(): Response
    {
        return new Response('answered');
    }

    public function rule(): Response
    {
        return new Response('answered');
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->add('authenticated', '/authenticated')
            ->controller($this->authenticated(...));
        $routes->add('voted', '/voted')
            ->controller($this->voted(...));
        $routes->add('expression', '/expression')
            ->controller($this->expression(...));
        $routes->add('rule', '/rule')
            ->controller($this->rule(...));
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
                                'roles' => ['ROLE_USER'],
                            ],
                        ],
                    ],
                ],
            ],
            'firewalls' => [
                'main' => [
                    'pattern' => '^/',
                    'http_basic' => null,
                    'provider' => 'main',
                ],
            ],
            'access_decision_manager' => $this->decisionManager,
            'access_control' => [
                [
                    'path' => '^/rule',
                    'roles' => 'IS_AUTHENTICATED_FULLY',
                ],
            ],
        ]);

        $container->register(KnownUserVoter::class)
            ->addTag('security.voter');

        if ($this->withTheApplicationClosed) {
            $container->register(ClosedApplicationVoter::class)
                ->addTag('security.voter');
        }
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-anonymous/' . md5(serialize([$this->withAccessControl, $this->decisionManager, $this->withTheApplicationClosed]));
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-anonymous/log';
    }

    protected function build(ContainerBuilder $container): void
    {
        $container->register('logger', NullLogger::class);
    }
}
