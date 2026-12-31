<?php

declare(strict_types=1);

namespace AccessControl\Listener;

use AccessControl\AccessEnvironment;
use AccessControl\AccessPolicyContext;
use AccessControl\AccessPolicyEvaluator;
use AccessControl\Attribute\AccessPolicyInterface;
use AccessControl\DecisionVote;
use AccessControl\Exception\AccessDeniedException;
use AccessControl\Requester\RequesterProviderInterface;
use Closure;
use LogicException;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\ExpressionLanguage\ExpressionLanguage;
use Symfony\Component\HttpKernel\Event\ControllerArgumentsEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use function is_array;
use function is_object;
use function is_string;
use function sprintf;

/**
 * Denials are reported with the component's own exception: Security's exception listener catches
 * the marker interface, so a firewall still answers 403 or redirects to the login page, and an
 * application without one gets the 403 the exception carries.
 *
 * @internal
 */
final readonly class AccessPolicyListener implements EventSubscriberInterface
{
    /**
     * @param (Closure(ControllerArgumentsEvent): void)|null $mapRequestPayload Maps the arguments that #[MapRequestPayload], #[MapQueryString] or #[MapUploadedFile] did not map yet
     */
    public function __construct(
        private RequesterProviderInterface $requesterProvider,
        private AccessPolicyEvaluator $accessPolicyEvaluator,
        private ?ExpressionLanguage $expressionLanguage = null,
        private ?Closure $mapRequestPayload = null,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::CONTROLLER_ARGUMENTS => ['onKernelControllerArguments', 20],
        ];
    }

    public function onKernelControllerArguments(ControllerArgumentsEvent $event): void
    {
        foreach ($event->getAttributes() as $attributes) {
            foreach ($attributes as $attribute) {
                if ($attribute instanceof AccessPolicyInterface) {
                    $this->enforce($attribute, $event);
                }
            }
        }
    }

    /**
     * The payload is mapped policy by policy, and only for one that reads it: a requester refused by
     * the policy before never gets that far.
     */
    private function enforce(AccessPolicyInterface $accessPolicy, ControllerArgumentsEvent $event): void
    {
        $origin = self::originOf($event->getController());

        if (new UnmappedArguments($event, $this->expressionLanguage)->areReadBy($accessPolicy)) {
            if ($this->mapRequestPayload === null) {
                throw new LogicException(sprintf('An access policy of "%s" reads a controller argument that is not mapped from the request yet, and nothing was given to map it.', $origin));
            }

            ($this->mapRequestPayload)($event);
        }

        $context = new AccessPolicyContext(
            $this->requesterProvider->getRequester(),
            $event->getNamedArguments(),
            [
                AccessEnvironment::REQUEST => $event->getRequest(),
                'args' => $event->getArguments(),
            ],
            $origin,
        );

        if ($this->accessPolicyEvaluator->evaluate($accessPolicy, $context)->decision !== DecisionVote::ACCESS_DENIED) {
            return;
        }

        throw new AccessDeniedException($accessPolicy->message ?? 'Access Denied.');
    }

    /**
     * Names the controller for the profiler, a flat log of decisions being unreadable without it.
     */
    private static function originOf(mixed $controller): string
    {
        return match (true) {
            is_string($controller) => $controller,
            is_array($controller) => (is_object($controller[0]) ? $controller[0]::class : $controller[0]) . '::' . $controller[1],
            default => get_debug_type($controller) . '::__invoke',
        };
    }
}
