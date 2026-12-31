<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\AccessDecision;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManagerInterface;

/**
 * The counterpart of AlwaysDenyingDecisionManager: nothing that asks another engine can be confused
 * with it either.
 */
final class AlwaysGrantingDecisionManager implements AccessDecisionManagerInterface
{
    public function decide(TokenInterface $token, array $attributes, mixed $object = null, ?AccessDecision $accessDecision = null): bool
    {
        return true;
    }
}
