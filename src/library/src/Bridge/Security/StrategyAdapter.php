<?php

declare(strict_types=1);

namespace AccessControl\Bridge\Security;

use AccessControl\AccessDecision;
use AccessControl\AccessRequest;
use AccessControl\Strategy\StrategyInterface;
use Stringable;
use Symfony\Component\Security\Core\Authorization\AccessDecision as SecurityAccessDecision;
use Symfony\Component\Security\Core\Authorization\Strategy\AccessDecisionStrategyInterface;
use function get_debug_type;
use function is_array;
use function sprintf;

/**
 * Lets a combining algorithm written against Security decide for this component.
 *
 * The counterpart of VoterAdapter, for the applications that named a strategy_service rather than
 * one of the four Symfony ships. Without it, installing the bundle would replace their algorithm
 * with this component's default and quietly grant what they used to refuse.
 *
 * Whether all voters abstaining ends in a grant is settled inside the adapted strategy, which is
 * where Security settles it, so the manager never sees an abstention from here.
 *
 * The strategy is handed the decision Security's own manager hands it since Symfony 8.0, its votes
 * carrying the reasons and the data the voters gave, so that an algorithm reading
 * $accessDecision->votes, which is what Vote::$extraData was written for, does not read nothing
 * once the bundle is installed. The verdict is written back on it, as that manager does.
 *
 * @internal
 */
final readonly class StrategyAdapter implements StrategyInterface
{
    public function __construct(
        public AccessDecisionStrategyInterface $strategy,
        private string $name = 'security',
    ) {
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function evaluate(AccessRequest $accessRequest, iterable $votes): AccessDecision
    {
        $votes = is_array($votes) ? $votes : iterator_to_array($votes, false);
        $securityVotes = SecurityVotes::of($votes);
        $accessDecision = new SecurityAccessDecision();
        $accessDecision->strategy = $this->strategy instanceof Stringable ? (string) $this->strategy : get_debug_type($this->strategy);
        $accessDecision->votes = $securityVotes;

        $granted = $accessDecision->isGranted = $this->strategy->decide((static function () use ($securityVotes) {
            foreach ($securityVotes as $vote) {
                yield $vote->result;
            }
        })(), $accessDecision);

        return $granted
            ? AccessDecision::grant($accessRequest, $votes, sprintf('"%s" granted access.', $this->strategy::class))
            : AccessDecision::deny($accessRequest, $votes, sprintf('"%s" denied access.', $this->strategy::class));
    }
}
