<?php

declare(strict_types=1);

namespace AccessControl\Bridge\Security;

use AccessControl\AccessOutcome;
use AccessControl\AccessRequest;
use AccessControl\DecisionVote;
use AccessControl\VoterInterface;
use Symfony\Component\Security\Core\Authentication\Token\AbstractToken;
use Symfony\Component\Security\Core\Authentication\Token\NullToken;
use Symfony\Component\Security\Core\Authentication\Token\OfflineTokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\CacheableVoterInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface as SecurityVoterInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use function array_values;
use function is_object;
use function is_string;
use function sprintf;

/**
 * Lets a voter written against Security answer questions asked to this component.
 *
 * This is the piece the whole migration rests on. Every application has voters extending
 * Security's Voter, and without this they would simply stop being consulted the day the decision
 * manager is pointed at the component: no error, no deprecation, just access rules that quietly no
 * longer apply. Which is the worst failure an access control system can have.
 */
final readonly class VoterAdapter implements VoterInterface
{
    public function __construct(
        /**
         * Public so that the profiler can name it. Wrapped, an application voter would appear as
         * five identical adapters in the panel, and "are my voters still consulted" is the one
         * question a migration asks.
         */
        public SecurityVoterInterface $voter,
    ) {
    }

    /**
     * Security answers this on strings only. Anything else has to be offered to the voter, which
     * decides for itself inside vote().
     */
    public function supportsAttribute(mixed $attribute): bool
    {
        if (! $this->voter instanceof CacheableVoterInterface || ! is_string($attribute)) {
            return true;
        }

        return $this->voter->supportsAttribute($attribute);
    }

    public function supportsSubject(mixed $subject): bool
    {
        if (! $this->voter instanceof CacheableVoterInterface) {
            return true;
        }

        return $this->voter->supportsType(is_object($subject) ? $subject::class : get_debug_type($subject));
    }

    /**
     * A voter of Security is typed on a token and cannot be handed anything else, so a requester that
     * has no counterpart there leaves it with nothing to say rather than with an error.
     *
     * Each reason the voter added stays apart, and what it wrote in Vote::$extraData is carried
     * over for the combining algorithm, which reads it back through StrategyAdapter.
     */
    public function vote(AccessRequest $accessRequest): AccessOutcome
    {
        $token = self::tokenOf($accessRequest->requester);

        if ($token === null) {
            return AccessOutcome::abstain(sprintf('"%s" only votes on a security token.', $this->voter::class));
        }

        $vote = new Vote();
        $result = $this->voter->vote($token, $accessRequest->subject, [$accessRequest->attribute], $vote);
        $decision = match ($result) {
            SecurityVoterInterface::ACCESS_GRANTED => DecisionVote::ACCESS_GRANTED,
            SecurityVoterInterface::ACCESS_DENIED => DecisionVote::ACCESS_DENIED,
            default => DecisionVote::ACCESS_ABSTAIN,
        };

        return new AccessOutcome($decision, array_values($vote->reasons), extraData: $vote->extraData);
    }

    /**
     * The token Security would have handed the voter for the same requester.
     *
     * It always has one: a NullToken when nobody is logged in, an offline token for a user it is
     * asked about. Handing nothing over in those two cases would turn a voter that refuses into one
     * that abstains, and the combining algorithms do not read the two alike.
     */
    private static function tokenOf(mixed $requester): ?TokenInterface
    {
        if ($requester === null) {
            return new NullToken();
        }

        if ($requester instanceof UserInterface) {
            $token = new class($requester->getRoles()) extends AbstractToken implements OfflineTokenInterface {};
            $token->setUser($requester);

            return $token;
        }

        return $requester instanceof TokenInterface ? $requester : null;
    }
}
