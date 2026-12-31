<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use AccessControl\Attribute\AccessPolicy;
use AccessControl\Bundle\AccessControlBundle;
use Psr\Log\NullLogger;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Twig\Environment;
use function is_a;
use function md5;
use function serialize;

/**
 * An application that put something of its own in the place of a service of Security, or around it.
 */
class CustomisedSecurityKernel extends Kernel
{
    use MicroKernelTrait;

    /**
     * @param array<string, class-string> $decorators      what the application puts around a service of Security
     * @param array<string, class-string> $replacements    what it puts in its place, tagged as a voter when it is one
     * @param array<mixed>                $decisionManager the security.access_decision_manager block
     */
    public function __construct(
        private readonly bool $withAccessControl,
        private readonly array $decorators = [],
        private readonly array $replacements = [],
        private readonly array $decisionManager = [],
        private readonly bool $withALateRule = false,
        bool $debug = false,
    ) {
        parent::__construct('test', $debug);
    }

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new TwigBundle();
        yield new SecurityBundle();

        if ($this->withAccessControl) {
            yield new AccessControlBundle();
        }
    }

    #[IsGranted('ROLE_USER')]
    public function heldRole(): Response
    {
        return new Response('answered');
    }

    #[IsGranted('ROLE_ADMIN')]
    public function missingRole(): Response
    {
        return new Response('answered');
    }

    #[IsGranted('IS_AUTHENTICATED_FULLY')]
    public function state(): Response
    {
        return new Response('answered');
    }

    #[AccessPolicy('ROLE_USER')]
    public function heldRoleOfTheComponent(): Response
    {
        return new Response('answered');
    }

    #[AccessPolicy('IS_AUTHENTICATED_FULLY')]
    public function stateOfTheComponent(): Response
    {
        return new Response('answered');
    }

    public function page(): Response
    {
        return new Response('answered');
    }

    public function template(Environment $twig): Response
    {
        return new Response($twig->createTemplate("{{ is_granted('ROLE_USER') ? 'granted' : 'denied' }} {{ is_granted('ROLE_ADMIN') ? 'granted' : 'denied' }}")->render());
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->add('held_role', '/held-role')
            ->controller($this->heldRole(...));
        $routes->add('missing_role', '/missing-role')
            ->controller($this->missingRole(...));
        $routes->add('state', '/state')
            ->controller($this->state(...));
        $routes->add('held_role_of_the_component', '/component/held-role')
            ->controller($this->heldRoleOfTheComponent(...));
        $routes->add('state_of_the_component', '/component/state')
            ->controller($this->stateOfTheComponent(...));
        $routes->add('template', '/template')
            ->controller($this->template(...));
        $routes->add('page', '/page/{path}')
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
                    'path' => '^/page/member',
                    'roles' => 'ROLE_USER',
                ],
                [
                    'path' => '^/page/admin',
                    'roles' => 'ROLE_ADMIN',
                ],
            ],
        ]);

        foreach ($this->decorators as $id => $class) {
            $container->register('app.around.' . $id, $class)
                ->setDecoratedService($id)
                ->setArguments([new Reference('.inner')]);
        }

        foreach ($this->replacements as $id => $class) {
            $definition = $container->register($id, $class);

            if (is_a($class, VoterInterface::class, true)) {
                $definition->addTag('security.voter');
            }
        }

        $container->register(AlwaysDenyingDecisionManager::class);
        $container->register(AlwaysGrantingDecisionManager::class);
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-customised/' . md5(serialize([$this->withAccessControl, $this->decorators, $this->replacements, $this->decisionManager, $this->withALateRule, $this->debug]));
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-customised/log';
    }

    protected function build(ContainerBuilder $container): void
    {
        $container->register('logger', NullLogger::class);

        if ($this->withALateRule) {
            $container->addCompilerPass(new LateAccessRulePass(), PassConfig::TYPE_BEFORE_OPTIMIZATION, 50);
        }
    }
}
