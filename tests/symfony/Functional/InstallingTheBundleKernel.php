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
use Symfony\Component\Security\Core\Authorization\AuthorizationCheckerInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Security\Http\Attribute\IsGrantedContext;
use function md5;
use function serialize;
use function sprintf;

/**
 * What an application may ask Security, asked by a user who holds ROLE_USER alone.
 */
class InstallingTheBundleKernel extends Kernel
{
    use MicroKernelTrait;

    /**
     * @param array<mixed> $decisionManager      the security.access_decision_manager block
     * @param list<bool>   $votersOfSecurity     whether each voter written for Security grants THING or denies it
     * @param list<bool>   $votersOfTheComponent the same for those written for the component
     */
    public function __construct(
        private readonly bool $withAccessControl,
        private readonly array $decisionManager,
        private readonly array $votersOfSecurity,
        private readonly array $votersOfTheComponent,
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

    #[IsGranted('THING')]
    public function thing(): Response
    {
        return new Response('answered');
    }

    #[IsGranted('IS_AUTHENTICATED_RECENTLY')]
    public function recently(): Response
    {
        return new Response('answered');
    }

    #[IsGranted(new Expression('office_is_open()'))]
    public function expressionFunction(): Response
    {
        return new Response('answered');
    }

    public function closure(AuthorizationCheckerInterface $authorizationChecker): Response
    {
        $granted = $authorizationChecker->isGranted(
            static fn (IsGrantedContext $context, mixed $subject): bool => $subject === 'mine' && $context->isGranted('ROLE_USER'),
            'mine',
        );

        return new Response(status: $granted ? 200 : 403);
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->add('rule', '/rule/{path}')
            ->controller($this->page(...));
        $routes->add('thing', '/thing')
            ->controller($this->thing(...));
        $routes->add('recently', '/recently')
            ->controller($this->recently(...));
        $routes->add('expression_function', '/expression-function')
            ->controller($this->expressionFunction(...));
        $routes->add('closure', '/closure')
            ->controller($this->closure(...));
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
                    'path' => '^/rule/public-or-a-role',
                    'roles' => ['PUBLIC_ACCESS', 'ROLE_ADMIN'],
                ],
                [
                    'path' => '^/rule/public-under-a-condition',
                    'roles' => 'PUBLIC_ACCESS',
                    'allow_if' => 'false',
                ],
            ],
        ]);

        $container->register(OfficeHoursExpressionProvider::class)
            ->addTag('security.expression_language_provider');

        foreach ($this->votersOfSecurity as $index => $granting) {
            $container->register(sprintf('test.voter.security.%d', $index), FixedVoter::class)
                ->setArguments([$granting])
                ->addTag('security.voter');
        }

        foreach ($this->votersOfTheComponent as $index => $granting) {
            $container->register(sprintf('test.voter.component.%d', $index), FixedAccessControlVoter::class)
                ->setArguments([$granting])
                ->addTag('access_control.voter');
        }
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-installing/' . md5(serialize([$this->withAccessControl, $this->decisionManager, $this->votersOfSecurity, $this->votersOfTheComponent]));
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-installing/log';
    }

    protected function build(ContainerBuilder $container): void
    {
        $container->register('logger', NullLogger::class);
    }
}
