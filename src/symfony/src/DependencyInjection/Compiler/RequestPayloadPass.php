<?php

declare(strict_types=1);

namespace AccessControl\Bundle\DependencyInjection\Compiler;

use Closure;
use ReflectionMethod;
use ReflectionParameter;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\Security\Http\EventListener\IsGrantedAttributeListener;
use function array_any;
use function class_exists;

/**
 * Lets the listeners that read controller attributes have the request payload mapped first.
 *
 * Until the payload is mapped, a #[MapRequestPayload] argument holds the attribute itself. The
 * attributes of the component always have it mapped when they read it. #[IsGranted] belongs to
 * Security, which maps it since Symfony 8.2: the component follows whatever the installed Security
 * does, so the mapping is only handed over when Security's own listener takes it too.
 *
 * The closure is lazy: without the Serializer the resolver is a service that throws as soon as it
 * is built, and a controller that maps nothing has to keep working there.
 *
 * A compiler pass rather than the extension, as the resolver belongs to another bundle.
 *
 * @internal
 */
final class RequestPayloadPass implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        if (! $container->has('argument_resolver.request_payload')) {
            return;
        }

        $listeners = self::securityMapsTheRequestPayload() ? ['access_control.listener.access_policy', 'access_control.listener.is_granted'] : ['access_control.listener.access_policy'];

        foreach ($listeners as $id) {
            if ($container->hasDefinition($id)) {
                $container->getDefinition($id)
                    ->setArgument(3, self::mapping());
            }
        }
    }

    private static function mapping(): Definition
    {
        return new Definition(Closure::class)
            ->setLazy(true)
            ->setFactory([Closure::class, 'fromCallable'])
            ->setArguments([[new Reference('argument_resolver.request_payload'), 'onKernelControllerArguments']]);
    }

    private static function securityMapsTheRequestPayload(): bool
    {
        return class_exists(IsGrantedAttributeListener::class) && array_any(
            new ReflectionMethod(IsGrantedAttributeListener::class, '__construct')->getParameters(),
            static fn (ReflectionParameter $parameter): bool => $parameter->name === 'mapRequestPayload',
        );
    }
}
