<?php

declare(strict_types=1);

namespace AccessControl\Tests\Fixtures;

use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;

/**
 * A voter of an application that keeps the tokens it was handed.
 */
final class TokenRecordingSecurityVoter implements VoterInterface
{
    /**
     * @var list<TokenInterface>
     */
    public array $tokens = [];

    public function __construct(
        private readonly int $verdict,
    ) {
    }

    public function vote(TokenInterface $token, mixed $subject, array $attributes, ?Vote $vote = null): int
    {
        $this->tokens[] = $token;

        return $this->verdict;
    }
}
