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
use Symfony\Component\Security\Core\Authentication\Token\NullToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManagerInterface;
use Symfony\Component\Security\Core\Authorization\Strategy\UnanimousStrategy;
use Symfony\Component\Security\Core\User\InMemoryUser;
use function md5;
use function serialize;

/**
 * One rule of security.access_control that names several attributes, asked by a user who holds
 * ROLE_USER alone. THING is granted by a voter that comes after those of Security.
 */
class SeveralAttributesKernel extends Kernel
{
    use MicroKernelTrait;

    /**
     * @param array<string, mixed> $rule            the rule, without its path
     * @param array<mixed>         $decisionManager the security.access_decision_manager block
     */
    public function __construct(
        private readonly bool $withAccessControl,
        private readonly array $rule,
        private readonly array $decisionManager,
    ) {
        parent::__construct('test', false);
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
        return new Response('answered');
    }

    /**
     * The same attributes, asked of the decision manager the way the firewall asks it.
     */
    public function ask(AccessDecisionManagerInterface $accessDecisionManager, TokenStorageInterface $tokenStorage): Response
    {
        $attributes = $this->rule['roles'];
        if (isset($this->rule['allow_if'])) {
            $attributes[] = new Expression($this->rule['allow_if']);
        }

        $granted = $accessDecisionManager->decide($tokenStorage->getToken() ?? new NullToken(), $attributes, null, null, true);

        return new Response(status: $granted ? 200 : 403);
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->add('page', '/page')
            ->controller($this->page(...));
        $routes->add('ask', '/ask')
            ->controller($this->ask(...));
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
                    'path' => '^/page',
                ] + $this->rule,
            ],
        ]);

        $container->register('test.voter', FixedVoter::class)
            ->setArguments([true])
            ->addTag('security.voter');
        $container->register(AlwaysDenyingStrategy::class);
        $container->register(UnanimousStrategy::class)
            ->setArguments([false]);
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-several-attributes/' . md5(serialize([$this->withAccessControl, $this->rule, $this->decisionManager]));
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-several-attributes/log';
    }

    protected function build(ContainerBuilder $container): void
    {
        $container->register('logger', NullLogger::class);
    }
}
