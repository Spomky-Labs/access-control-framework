<?php

declare(strict_types=1);

namespace AccessControl\Tests\Migration;

use AccessControl\AccessControlManager;
use AccessControl\AccessEnvironment;
use AccessControl\AccessOutcome;
use AccessControl\AccessRequest;
use AccessControl\Bridge\Security\AttributeListDecider;
use AccessControl\CastVote;
use AccessControl\DecisionVote;
use AccessControl\Exception\InvalidStrategyException;
use AccessControl\Strategy\DenyOverridesStrategy;
use AccessControl\Strategy\FirstApplicableStrategy;
use AccessControl\Strategy\MajorityStrategy;
use AccessControl\Strategy\PermitOverridesStrategy;
use AccessControl\Tests\Fixtures\OutcomePerAttributeVoter;
use AccessControl\VoterInterface;
use PHPUnit\Framework\TestCase;
use stdClass;
use function array_map;

/**
 * What the votes become when several attributes are asked at once. SeveralAttributesTest compares
 * the answers with those of Security.
 */
final class AttributeListDeciderTest extends TestCase
{
    public function testAVoterThatGrantsOneAttributeGrantsTheList()
    {
        $voter = new OutcomePerAttributeVoter([
            'A' => new AccessOutcome(DecisionVote::ACCESS_DENIED, ['Not A.'], 1, [
                'score' => 0,
            ]),
            'B' => new AccessOutcome(DecisionVote::ACCESS_GRANTED, ['B, really.', 'And twice.'], 2, [
                'score' => 3,
            ]),
        ]);

        $decision = $this->decider([$voter], 'majority')
            ->decide(null, ['A', 'B']);

        static::assertSame(DecisionVote::ACCESS_GRANTED, $decision->decision);
        static::assertEquals([
            new CastVote($voter, new AccessOutcome(DecisionVote::ACCESS_GRANTED, ['B, really.', 'And twice.'], 2, [
                'score' => 3,
            ])),
        ], $decision->votes);
    }

    public function testAVoterThatDeniesThemAllGivesEachOfItsReasons()
    {
        $voter = new OutcomePerAttributeVoter([
            'A' => AccessOutcome::deny('Not A.'),
            'B' => AccessOutcome::deny('Not B.'),
        ]);

        $decision = $this->decider([$voter], 'permit_overrides')
            ->decide(null, ['A', 'B']);

        static::assertSame(DecisionVote::ACCESS_DENIED, $decision->decision);
        static::assertEquals([
            new CastVote($voter, new AccessOutcome(DecisionVote::ACCESS_DENIED, ['Not A.', 'Not B.'])),
        ], $decision->votes);
    }

    public function testAnAbstentionDoesNotHideADenial()
    {
        $voter = new OutcomePerAttributeVoter([
            'A' => AccessOutcome::abstain('Not mine.'),
            'B' => AccessOutcome::deny('Not B.'),
        ]);

        $decision = $this->decider([$voter], 'permit_overrides', true)
            ->decide(null, ['A', 'B']);

        static::assertSame(DecisionVote::ACCESS_DENIED, $decision->decision);
        static::assertEquals([new CastVote($voter, AccessOutcome::deny('Not B.'))], $decision->votes);
    }

    /**
     * The first voter answers the last attribute only, and still speaks first.
     */
    public function testTheVotersSpeakInTheirOwnOrder()
    {
        $first = new OutcomePerAttributeVoter([
            'B' => AccessOutcome::deny('Not B.'),
        ]);
        $second = new OutcomePerAttributeVoter([
            'A' => AccessOutcome::grant('A.'),
        ]);

        $decision = $this->decider([$first, $second], 'first_applicable')
            ->decide(null, ['A', 'B']);

        static::assertSame(DecisionVote::ACCESS_DENIED, $decision->decision);
        static::assertSame([$first, $second], array_map(static fn (CastVote $vote): VoterInterface => $vote->voter, $decision->votes));
    }

    /**
     * A voter the container builds anew for each service that lists it is not the one the manager
     * asked. Its vote counts all the same.
     */
    public function testTheVoteOfAVoterOutsideTheListIsKept()
    {
        $voter = new OutcomePerAttributeVoter([
            'A' => AccessOutcome::grant('A.'),
        ]);
        $strategies = [new PermitOverridesStrategy()];

        $decision = new AttributeListDecider(new AccessControlManager($strategies, [$voter]), $strategies, [], 'permit_overrides')
            ->decide(null, ['A', 'B']);

        static::assertSame(DecisionVote::ACCESS_GRANTED, $decision->decision);
        static::assertCount(1, $decision->votes);
    }

    public function testUnanimityIsAskedOfEachAttribute()
    {
        $voter = new OutcomePerAttributeVoter([
            'A' => AccessOutcome::grant('A.'),
            'B' => AccessOutcome::deny('Not B.'),
        ]);

        $decision = $this->decider([$voter], 'deny_overrides')
            ->decide(null, ['A', 'B']);

        static::assertSame(DecisionVote::ACCESS_DENIED, $decision->decision);
        static::assertCount(2, $decision->votes);
    }

    public function testNobodyAnsweringIsADenial()
    {
        $decision = $this->decider([], 'permit_overrides')
            ->decide(null, ['A', 'B']);

        static::assertSame(DecisionVote::ACCESS_DENIED, $decision->decision);
        static::assertSame('All voters abstained from voting.', $decision->reason);
    }

    public function testNobodyAnsweringIsAGrantWhenTheApplicationSaysSo()
    {
        $decision = $this->decider([], 'permit_overrides', true)
            ->decide(null, ['A', 'B']);

        static::assertSame(DecisionVote::ACCESS_GRANTED, $decision->decision);
        static::assertSame('All voters abstained from voting.', $decision->reason);
    }

    public function testEveryAttributeIsAskedWithTheWholeQuestion()
    {
        $voter = new OutcomePerAttributeVoter([
            'A' => AccessOutcome::deny(),
            'B' => AccessOutcome::deny(),
        ]);
        $requester = new stdClass();
        $subject = new stdClass();
        $environment = new AccessEnvironment([
            'reason' => 'audit',
        ]);

        $decision = $this->decider([$voter], 'permit_overrides')
            ->decide($requester, ['A', 'B'], $subject, $environment);

        static::assertEquals([
            new AccessRequest($requester, 'A', $subject, $environment, false),
            new AccessRequest($requester, 'B', $subject, $environment, false),
        ], $voter->requests);
        static::assertSame(['A', 'B'], $decision->accessRequest->attribute);
        static::assertSame($environment, $decision->accessRequest->environment);
    }

    public function testTheAlgorithmMayBeNamedForOneQuestion()
    {
        $voter = new OutcomePerAttributeVoter([
            'A' => AccessOutcome::grant(),
            'B' => AccessOutcome::deny(),
        ]);

        $decision = $this->decider([$voter], 'permit_overrides')
            ->decide(null, ['A', 'B'], strategy: 'deny_overrides');

        static::assertSame(DecisionVote::ACCESS_DENIED, $decision->decision);
    }

    public function testAnUnknownAlgorithmIsRefused()
    {
        $this->expectException(InvalidStrategyException::class);
        $this->expectExceptionMessageIs('Strategy "unheard_of" is not registered.');

        $this->decider([], 'permit_overrides')
            ->decide(null, ['A', 'B'], strategy: 'unheard_of');
    }

    /**
     * @param list<VoterInterface> $voters
     */
    private function decider(array $voters, string $strategy, bool $allowIfAllAbstain = false): AttributeListDecider
    {
        $strategies = [new PermitOverridesStrategy(), new DenyOverridesStrategy(), new MajorityStrategy(), new FirstApplicableStrategy()];

        return new AttributeListDecider(new AccessControlManager($strategies, $voters), $strategies, $voters, $strategy, $allowIfAllAbstain);
    }
}
