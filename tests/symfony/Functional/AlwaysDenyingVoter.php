<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use function array_intersect;

/**
 * Refuses a role and an authentication state everybody holds, so that a grant can only come from the
 * voter it stands in for.
 */
final class AlwaysDenyingVoter implements VoterInterface
{
    public function vote(TokenInterface $token, mixed $subject, array $attributes, ?Vote $vote = null): int
    {
        return array_intersect(['ROLE_USER', 'IS_AUTHENTICATED_FULLY'], $attributes) === [] ? self::ACCESS_ABSTAIN : self::ACCESS_DENIED;
    }
}
