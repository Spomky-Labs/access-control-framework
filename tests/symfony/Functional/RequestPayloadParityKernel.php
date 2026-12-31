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
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Core\User\InMemoryUser;

/**
 * An #[IsGranted] that votes on a #[MapRequestPayload] argument, under the three shapes a
 * migration goes through, and the attributes of the component on the same argument.
 */
class RequestPayloadParityKernel extends Kernel
{
    use MicroKernelTrait;

    public const SECURITY = 'security';

    public const BOTH = 'both';

    public const ACCESS_CONTROL = 'access_control';

    /**
     * @param self::* $shape which bundles are registered
     */
    public function __construct(
        private readonly string $shape,
    ) {
        parent::__construct('test', true);
    }

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();

        if ($this->shape !== self::ACCESS_CONTROL) {
            yield new SecurityBundle();
        }

        if ($this->shape !== self::SECURITY) {
            yield new AccessControlBundle();
        }
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->add('subject_named_after_the_argument', '/subject-named-after-the-argument')
            ->controller([RequestPayloadParityController::class, 'subjectNamedAfterTheArgument'])
            ->methods(['POST']);
        $routes->add('subject_from_an_expression', '/subject-from-an-expression')
            ->controller([RequestPayloadParityController::class, 'subjectFromAnExpression'])
            ->methods(['POST']);
        $routes->add('no_subject', '/no-subject')
            ->controller([RequestPayloadParityController::class, 'noSubject'])
            ->methods(['POST']);

        foreach ([
            'subject' => 'subject',
            'nestedSubject' => 'nested-subject',
            'conditionOnTheArguments' => 'condition-on-the-arguments',
            'conditionOnTheArgs' => 'condition-on-the-args',
            'noArgument' => 'no-argument',
            'conditionOnTheRequest' => 'condition-on-the-request',
        ] as $method => $path) {
            $routes->add('policy_' . $method, '/policy/' . $path)
                ->controller([AccessPolicyRequestPayloadController::class, $method])
                ->methods(['POST']);
        }
    }

    protected function configureContainer(ContainerBuilder $container, LoaderInterface $loader): void
    {
        $container->loadFromExtension('framework', [
            'secret' => 'foo-secret',
            'router' => [
                'utf8' => true,
            ],
            'test' => true,
            'serializer' => [
                'enabled' => true,
            ],
            'validation' => [
                'enabled' => true,
            ],
        ]);

        if ($this->shape !== self::ACCESS_CONTROL) {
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
            ]);
            $container->register(SecurityPublishVoter::class)
                ->addTag('security.voter');
        }

        if ($this->shape !== self::SECURITY) {
            $container->loadFromExtension('access_control', []);
        }

        if ($this->shape === self::ACCESS_CONTROL) {
            $container->register('test.requester_provider', HeaderRequesterProvider::class)
                ->setArguments([new Reference('request_stack')]);
            $container->setAlias('access_control.requester_provider', 'test.requester_provider');
            $container->register(PublishVoter::class)
                ->addTag('access_control.voter');
        }

        $container->register(RequestPayloadParityController::class)
            ->setPublic(true)
            ->addTag('controller.service_arguments');
        $container->register(AccessPolicyRequestPayloadController::class)
            ->setPublic(true)
            ->addTag('controller.service_arguments');
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-request-payload/' . $this->shape;
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir() . '/access-control-bundle-request-payload/log';
    }

    protected function build(ContainerBuilder $container): void
    {
        $container->register('logger', NullLogger::class);
    }
}
