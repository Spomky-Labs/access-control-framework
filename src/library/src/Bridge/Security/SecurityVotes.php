<?php

declare(strict_types=1);

namespace AccessControl\Bridge\Security;

use AccessControl\CastVote;
use AccessControl\DecisionVote;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;

/**
 * The votes of this component, said again as Security's Vote objects, for whatever reads Security's AccessDecision:
 * a template, IsGrantedAttributeListener, or a combining algorithm written against Security.
 *
 * Each vote keeps everything it can carry across: its verdict, each of its reasons on its own, and the data the voter
 * gave the combining algorithm. The voter is named by the class the application wrote rather than by the adapter this
 * bridge wrapped it in, which is what Security reported before the switch and what a template asking who refused
 * expects to read.
 *
 * @internal
 */
final class SecurityVotes
{
    /**
     * @param iterable<CastVote> $votes
     *
     * @return list<Vote>
     */
    public static function of(iterable $votes): array
    {
        $translated = [];

        foreach ($votes as $cast) {
            $voter = $cast->voter;
            $vote = new Vote();
            $vote->voter = $voter instanceof VoterAdapter ? $voter->voter::class : $voter::class;
            $vote->result = match ($cast->outcome->decision) {
                DecisionVote::ACCESS_GRANTED => VoterInterface::ACCESS_GRANTED,
                DecisionVote::ACCESS_DENIED => VoterInterface::ACCESS_DENIED,
                DecisionVote::ACCESS_ABSTAIN => VoterInterface::ACCESS_ABSTAIN,
            };
            $vote->reasons = $cast->outcome->reasons;
            $vote->extraData = $cast->outcome->extraData;
            $translated[] = $vote;
        }

        return $translated;
    }
}
