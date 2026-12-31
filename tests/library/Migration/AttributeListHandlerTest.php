<?php

declare(strict_types=1);

namespace AccessControl\Tests\Migration;

use AccessControl\AccessControlManager;
use AccessControl\AccessOutcome;
use AccessControl\AccessPolicyContext;
use AccessControl\Attribute\Argument;
use AccessControl\Bridge\Security\AttributeList;
use AccessControl\Bridge\Security\AttributeListDecider;
use AccessControl\Bridge\Security\AttributeListHandler;
use AccessControl\DecisionVote;
use AccessControl\Handler\AccessPolicyHandlerInterface;
use AccessControl\Strategy\PermitOverridesStrategy;
use AccessControl\Test\AccessPolicyHandlerTestTrait;
use AccessControl\Tests\Fixtures\OutcomePerAttributeVoter;
use PHPUnit\Framework\TestCase;
use stdClass;

final class AttributeListHandlerTest extends TestCase
{
    use AccessPolicyHandlerTestTrait;

    private OutcomePerAttributeVoter $voter;

    protected function setUp(): void
    {
        $this->voter = new OutcomePerAttributeVoter([
            'A' => AccessOutcome::deny('Not A.'),
            'B' => AccessOutcome::grant('B.'),
        ]);
    }

    public static function provideSupportedPolicies(): iterable
    {
        yield [new AttributeList(['A', 'B'])];
    }

    public function testTheOutcomeIsTheVerdictOnTheList()
    {
        $outcome = $this->evaluate(new AttributeList(['A', 'B']));

        static::assertSame(DecisionVote::ACCESS_GRANTED, $outcome->decision);
        static::assertSame(['At least one voter granted access. B.'], $outcome->reasons);
    }

    public function testTheContextReachesTheVoters()
    {
        $requester = new stdClass();
        $subject = new stdClass();

        $this->evaluate(new AttributeList(['A', 'B'], new Argument('request')), new AccessPolicyContext($requester, [
            'request' => $subject,
        ], [
            'reason' => 'audit',
        ]));

        static::assertCount(2, $this->voter->requests);
        static::assertSame($requester, $this->voter->requests[0]->requester);
        static::assertSame($subject, $this->voter->requests[0]->subject);
        static::assertSame([
            'reason' => 'audit',
        ], iterator_to_array($this->voter->requests[0]->environment));
    }

    protected function createHandler(): AccessPolicyHandlerInterface
    {
        $strategies = [new PermitOverridesStrategy()];

        return new AttributeListHandler(new AttributeListDecider(new AccessControlManager($strategies, [$this->voter]), $strategies, [$this->voter], 'permit_overrides'));
    }
}
