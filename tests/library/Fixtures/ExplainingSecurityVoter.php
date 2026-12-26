<?php

declare(strict_types=1);

namespace AccessControl\Tests\Fixtures;

use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;

/**
 * A voter of the application, written against Security, that explains itself the way Symfony 7.4 allows: several
 * reasons through addReason(), and data for the combining algorithm in Vote::$extraData.
 */
final readonly class ExplainingSecurityVoter implements VoterInterface
{
    /**
     * @param list<string>         $reasons
     * @param array<string, mixed> $extraData
     */
    public function __construct(
        private int $verdict,
        private array $reasons,
        private array $extraData,
    ) {
    }

    public function vote(TokenInterface $token, mixed $subject, array $attributes, ?Vote $vote = null): int
    {
        foreach ($this->reasons as $reason) {
            $vote?->addReason($reason);
        }

        if ($vote !== null) {
            $vote->extraData = $this->extraData;
        }

        return $this->verdict;
    }
}
