<?php

declare(strict_types=1);

namespace AccessControl\Tests\Migration;

use AccessControl\AccessOutcome;
use AccessControl\AccessRequest;
use AccessControl\Bridge\Security\StrategyAdapter;
use AccessControl\Bridge\Security\VoterAdapter;
use AccessControl\CastVote;
use AccessControl\DecisionVote;
use AccessControl\Tests\Fixtures\ExplainingSecurityVoter;
use AccessControl\Tests\Fixtures\FakeToken;
use AccessControl\Tests\Fixtures\FakeUser;
use AccessControl\Tests\Fixtures\FixedOutcomeVoter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Authorization\AccessDecision as SecurityAccessDecision;
use Symfony\Component\Security\Core\Authorization\Strategy\AccessDecisionStrategyInterface;
use Symfony\Component\Security\Core\Authorization\Strategy\AffirmativeStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\ConsensusStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\PriorityStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\UnanimousStrategy;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface as SecurityVoterInterface;
use Traversable;
use function array_map;
use function get_debug_type;

/**
 * An application may have named a combining algorithm of its own, which the bridge wraps rather
 * than replaces, exactly as it wraps the voters. Without this, installing the bundle would silently
 * put the component's own default in its place.
 */
final class StrategyAdapterTest extends TestCase
{
    /**
     * @return iterable<string, array{0: AccessDecisionStrategyInterface, 1: bool}>
     */
    public static function provideStrategies(): iterable
    {
        yield 'affirmative, one grant is enough' => [new AffirmativeStrategy(), true];
        yield 'unanimous, one denial is enough' => [new UnanimousStrategy(), false];
        yield 'consensus, the denials weigh more' => [new ConsensusStrategy(), false];
        yield 'priority, the first to speak decides' => [new PriorityStrategy(), false];
    }

    /**
     * Two refusing against one granting, the shape that separates the four algorithms Symfony
     * ships. Voters that agree say nothing about the algorithm combining them.
     */
    #[DataProvider('provideStrategies')]
    public function testTheFourAlgorithmsOfSecurityAnswerThroughTheAdapter(AccessDecisionStrategyInterface $strategy, bool $granted)
    {
        $decision = new StrategyAdapter($strategy)
            ->evaluate(new AccessRequest(null, 'THING'), [
                self::cast(AccessOutcome::deny('no')),
                self::cast(AccessOutcome::deny('no')),
                self::cast(AccessOutcome::grant('yes')),
            ]);

        static::assertSame($granted ? DecisionVote::ACCESS_GRANTED : DecisionVote::ACCESS_DENIED, $decision->decision);
    }

    public function testAnAbstentionIsSaidInSecurityTerms()
    {
        $seen = [];
        $strategy = new class($seen) implements AccessDecisionStrategyInterface {
            public function __construct(
                private array &$seen
            ) {
            }

            public function decide(Traversable $results, ?SecurityAccessDecision $accessDecision = null): bool
            {
                $this->seen = iterator_to_array($results, false);

                return true;
            }
        };

        new StrategyAdapter($strategy)
            ->evaluate(new AccessRequest(null, 'THING'), [
                self::cast(AccessOutcome::grant('yes')),
                self::cast(AccessOutcome::abstain('nothing to say')),
                self::cast(AccessOutcome::deny('no')),
            ]);

        static::assertSame([
            SecurityVoterInterface::ACCESS_GRANTED,
            SecurityVoterInterface::ACCESS_ABSTAIN,
            SecurityVoterInterface::ACCESS_DENIED,
        ], $seen);
    }

    /**
     * Since Symfony 8.0 a strategy may read the votes rather than a stream of integers, which is what
     * Vote::$extraData was written for. The adapter hands it the decision Security's manager would,
     * every vote rebuilt with its voter, its verdict, its reasons and its data, and writes the verdict
     * back as that manager does.
     */
    public function testTheAdaptedStrategyReadsTheVotes()
    {
        $seen = null;
        $strategy = new class($seen) implements AccessDecisionStrategyInterface {
            public function __construct(
                private ?SecurityAccessDecision &$seen
            ) {
            }

            public function decide(Traversable $results, ?SecurityAccessDecision $accessDecision = null): bool
            {
                $this->seen = $accessDecision;

                return false;
            }
        };
        $request = new AccessRequest(new FakeToken(new FakeUser()), 'EDIT');
        $bridged = new VoterAdapter(new ExplainingSecurityVoter(SecurityVoterInterface::ACCESS_DENIED, ['Not the author.', 'Not an editor.'], [
            'score' => 3,
        ]));
        $native = new FixedOutcomeVoter(AccessOutcome::grant('yes'));

        new StrategyAdapter($strategy)
            ->evaluate($request, [new CastVote($bridged, $bridged->vote($request)), new CastVote($native, $native->vote($request))]);

        static::assertInstanceOf(SecurityAccessDecision::class, $seen);
        static::assertSame(get_debug_type($strategy), $seen->strategy);
        static::assertFalse($seen->isGranted);
        static::assertSame([ExplainingSecurityVoter::class, FixedOutcomeVoter::class], array_map(static fn (Vote $vote): string => $vote->voter, $seen->votes));
        static::assertSame([SecurityVoterInterface::ACCESS_DENIED, SecurityVoterInterface::ACCESS_GRANTED], array_map(static fn (Vote $vote): int => $vote->result, $seen->votes));
        static::assertSame([['Not the author.', 'Not an editor.'], ['yes']], array_map(static fn (Vote $vote): array => $vote->reasons, $seen->votes));
        static::assertSame([[
            'score' => 3,
        ], []], array_map(static fn (Vote $vote): array => $vote->extraData, $seen->votes));
    }

    /**
     * The manager keys its algorithms by name and refuses two under the same one, so the adapter
     * carries the name the bridge registers it under.
     */
    private static function cast(AccessOutcome $outcome): CastVote
    {
        return new CastVote(new FixedOutcomeVoter($outcome), $outcome);
    }

    public function testItCarriesTheNameItIsRegisteredUnder()
    {
        static::assertSame('security', new StrategyAdapter(new AffirmativeStrategy())->getName());
        static::assertSame('the_application', new StrategyAdapter(new AffirmativeStrategy(), 'the_application')->getName());
    }

    /**
     * Whether an all abstaining vote ends in a grant is settled inside the adapted strategy, which
     * is where Security settles it, so the manager never sees an abstention coming from here.
     */
    public function testWhetherAllAbstainingGrantsIsLeftToTheAdaptedStrategy()
    {
        $votes = [self::cast(AccessOutcome::abstain('nothing to say'))];

        static::assertSame(DecisionVote::ACCESS_DENIED, new StrategyAdapter(new AffirmativeStrategy(false))->evaluate(new AccessRequest(null, 'THING'), $votes)->decision);
        static::assertSame(DecisionVote::ACCESS_GRANTED, new StrategyAdapter(new AffirmativeStrategy(true))->evaluate(new AccessRequest(null, 'THING'), $votes)->decision);
    }
}
