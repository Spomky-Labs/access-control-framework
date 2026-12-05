<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use function in_array;

/**
 * PublishVoter, written against Security.
 */
final class SecurityPublishVoter implements VoterInterface
{
    public function vote(TokenInterface $token, mixed $subject, array $attributes, ?Vote $vote = null): int
    {
        if (! in_array('PUBLISH', $attributes, true)) {
            return self::ACCESS_ABSTAIN;
        }

        if (! $subject instanceof Article || $subject->title === 'Classified') {
            return self::ACCESS_DENIED;
        }

        return self::ACCESS_GRANTED;
    }
}
