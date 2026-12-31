<?php

declare(strict_types=1);

namespace AccessControl\Bridge\Security;

use AccessControl\AccessRequest;
use AccessControl\DecisionVote;
use AccessControl\VoterInterface;
use Stringable;
use Symfony\Component\Security\Core\Authentication\Token\NullToken;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\CacheableVoterInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;

/**
 * Lets a voter written for this component answer questions asked to Security.
 *
 * The counterpart of VoterAdapter. Security decides #[IsGranted], is_granted() and its own URL
 * rules, so a voter moved to this component would stop being consulted there: one that grants would
 * lock its page, and one that refuses would open it.
 *
 * It is a Stringable because that is how Security lets a voter say its name in the votes of a
 * decision, where the application expects the voter it wrote.
 *
 * @internal
 */
final readonly class AccessControlVoterAdapter implements CacheableVoterInterface, Stringable
{
    public function __construct(
        private VoterInterface $voter,
    ) {
    }

    public function __toString(): string
    {
        return $this->voter::class;
    }

    public function supportsAttribute(string $attribute): bool
    {
        return $this->voter->supportsAttribute($attribute);
    }

    /**
     * The voter is asked about the subject itself, which is not known here.
     */
    public function supportsType(string $subjectType): bool
    {
        return true;
    }

    /**
     * Security hands over all the attributes of a URL rule at once. They are answered as its own
     * Voter answers them: a grant on one of them is the answer, a denial is when there is none.
     *
     * The voter is given the requester this component would give it, which is nobody when Security
     * stands in a NullToken for the missing one.
     *
     * @param array<mixed> $attributes
     */
    public function vote(TokenInterface $token, mixed $subject, array $attributes, ?Vote $vote = null): int
    {
        $requester = $token instanceof NullToken ? null : $token;
        $result = self::ACCESS_ABSTAIN;

        foreach ($attributes as $attribute) {
            if (! $this->voter->supportsAttribute($attribute) || ! $this->voter->supportsSubject($subject)) {
                continue;
            }

            $outcome = $this->voter->vote(new AccessRequest($requester, $attribute, $subject));

            if ($vote !== null) {
                $vote->reasons = [...$vote->reasons, ...$outcome->reasons];
                $vote->extraData = $outcome->extraData + $vote->extraData;
            }

            if ($outcome->decision === DecisionVote::ACCESS_GRANTED) {
                return self::ACCESS_GRANTED;
            }

            if ($outcome->decision === DecisionVote::ACCESS_DENIED) {
                $result = self::ACCESS_DENIED;
            }
        }

        return $result;
    }
}
