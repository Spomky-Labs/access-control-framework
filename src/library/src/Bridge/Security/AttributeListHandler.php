<?php

declare(strict_types=1);

namespace AccessControl\Bridge\Security;

use AccessControl\AccessEnvironment;
use AccessControl\AccessOutcome;
use AccessControl\AccessPolicyContext;
use AccessControl\AccessPolicyEvaluator;
use AccessControl\Attribute\AccessPolicyInterface;
use AccessControl\Handler\AccessPolicyHandlerInterface;
use function assert;

/**
 * @internal
 */
final readonly class AttributeListHandler implements AccessPolicyHandlerInterface
{
    public function __construct(
        private AttributeListDecider $decider,
    ) {
    }

    public function supports(AccessPolicyInterface $accessPolicy): bool
    {
        return $accessPolicy instanceof AttributeList;
    }

    public function handle(AccessPolicyInterface $accessPolicy, AccessPolicyContext $context, AccessPolicyEvaluator $evaluator): AccessOutcome
    {
        assert($accessPolicy instanceof AttributeList);

        $accessDecision = $this->decider->decide(
            $context->requester,
            $accessPolicy->attributes,
            $context->resolve($accessPolicy->subject),
            new AccessEnvironment($context->environment),
        );

        return new AccessOutcome($accessDecision->decision, $accessDecision->reason === null ? [] : [$accessDecision->reason]);
    }
}
