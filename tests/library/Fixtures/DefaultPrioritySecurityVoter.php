<?php

declare(strict_types=1);

namespace AccessControl\Tests\Fixtures;

use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;

/**
 * A voter of the application, written against Security, that asks to be consulted at the priority its static getDefaultPriority() gives.
 */
final class DefaultPrioritySecurityVoter implements VoterInterface
{
    public static function getDefaultPriority(): int
    {
        return 50;
    }

    public function vote(TokenInterface $token, mixed $subject, array $attributes, ?Vote $vote = null): int
    {
        return self::ACCESS_ABSTAIN;
    }
}
