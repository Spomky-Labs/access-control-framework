<?php

declare(strict_types=1);

namespace AccessControl\Bridge\Security;

use AccessControl\AccessControlManagerInterface;
use AccessControl\AccessDecision;
use AccessControl\AccessEnvironment;
use AccessControl\AccessOutcome;
use AccessControl\AccessRequest;
use AccessControl\CastVote;
use AccessControl\DecisionVote;
use AccessControl\Exception\InvalidStrategyException;
use AccessControl\Strategy\DenyOverridesStrategy;
use AccessControl\Strategy\StrategyInterface;
use AccessControl\VoterInterface;
use Symfony\Component\Security\Core\Authorization\Strategy\UnanimousStrategy;
use function array_map;
use function array_merge;
use function in_array;
use function iterator_to_array;
use function spl_object_id;
use function sprintf;
use const PHP_INT_MAX;

/**
 * One verdict for several attributes, which is what Security gives a rule naming more than one role.
 *
 * Its "unanimous" algorithm counts a vote per voter and per attribute, so that a single attribute
 * denied refuses. Any other sees each voter once, whatever the number of attributes: a grant on one
 * of them is the voter's answer, a denial is when there is no grant.
 *
 * The manager is asked about one attribute at a time and the votes are combined here. Whether nobody
 * answering ends in a grant is therefore a question for the whole list, never for one attribute.
 *
 * @internal
 */
final readonly class AttributeListDecider
{
    /**
     * @param iterable<StrategyInterface> $strategies
     * @param iterable<VoterInterface>    $voters     those of the manager, in the order it asks them
     */
    public function __construct(
        private AccessControlManagerInterface $accessControlManager,
        private iterable $strategies,
        private iterable $voters,
        private string $defaultStrategy,
        private bool $allowIfAllAbstain = false,
    ) {
    }

    /**
     * @param array<mixed> $attributes
     *
     * @throws InvalidStrategyException
     */
    public function decide(mixed $requester, array $attributes, mixed $subject = null, AccessEnvironment $environment = new AccessEnvironment(), ?string $strategy = null): AccessDecision
    {
        $strategy = $this->strategyNamed($strategy ?? $this->defaultStrategy);

        $votes = [];
        foreach ($attributes as $attribute) {
            $accessRequest = new AccessRequest($requester, $attribute, $subject, $environment, false);
            $votes = [...$votes, ...$this->accessControlManager->decide($accessRequest, $strategy->getName())->votes];
        }

        if (! self::countsEachAttribute($strategy)) {
            $votes = $this->onePerVoter($votes);
        }

        $accessRequest = new AccessRequest($requester, $attributes, $subject, $environment);
        $accessDecision = $strategy->evaluate($accessRequest, $votes);

        if ($accessDecision->decision !== DecisionVote::ACCESS_ABSTAIN) {
            return $accessDecision;
        }

        return $this->allowIfAllAbstain
            ? AccessDecision::grant($accessRequest, $votes, $accessDecision->reason)
            : AccessDecision::deny($accessRequest, $votes, $accessDecision->reason);
    }

    private function strategyNamed(string $name): StrategyInterface
    {
        foreach ($this->strategies as $strategy) {
            if ($strategy->getName() === $name) {
                return $strategy;
            }
        }

        throw new InvalidStrategyException(sprintf('Strategy "%s" is not registered.', $name));
    }

    private static function countsEachAttribute(StrategyInterface $strategy): bool
    {
        return $strategy instanceof DenyOverridesStrategy
            || ($strategy instanceof StrategyAdapter && $strategy->strategy instanceof UnanimousStrategy);
    }

    /**
     * The order is that of the voters, which "priority" depends on, not that of the attributes.
     *
     * @param list<CastVote> $votes
     *
     * @return list<CastVote>
     */
    private function onePerVoter(array $votes): array
    {
        $byVoter = [];
        foreach ($votes as $vote) {
            $byVoter[spl_object_id($vote->voter)][] = $vote;
        }

        $positions = array_flip(array_map(spl_object_id(...), iterator_to_array($this->voters, false)));
        uksort($byVoter, static fn (int $one, int $other): int => ($positions[$one] ?? PHP_INT_MAX) <=> ($positions[$other] ?? PHP_INT_MAX));

        return array_map(self::merge(...), array_values($byVoter));
    }

    /**
     * The reasons and the data kept are those of the answers that make the verdict: why a role is
     * missing says nothing once another one granted.
     *
     * @param non-empty-list<CastVote> $votes what one voter answered, attribute after attribute
     */
    private static function merge(array $votes): CastVote
    {
        $decisions = array_map(static fn (CastVote $vote): DecisionVote => $vote->outcome->decision, $votes);
        $decision = match (true) {
            in_array(DecisionVote::ACCESS_GRANTED, $decisions, true) => DecisionVote::ACCESS_GRANTED,
            in_array(DecisionVote::ACCESS_DENIED, $decisions, true) => DecisionVote::ACCESS_DENIED,
            default => DecisionVote::ACCESS_ABSTAIN,
        };

        $outcomes = [];
        foreach ($votes as $vote) {
            if ($vote->outcome->decision === $decision) {
                $outcomes[] = $vote->outcome;
            }
        }

        return new CastVote($votes[0]->voter, new AccessOutcome(
            $decision,
            array_merge(...array_map(static fn (AccessOutcome $outcome): array => $outcome->reasons, $outcomes)),
            $outcomes[0]->weight ?? 1,
            array_merge(...array_map(static fn (AccessOutcome $outcome): array => $outcome->extraData, $outcomes)),
        ));
    }
}
