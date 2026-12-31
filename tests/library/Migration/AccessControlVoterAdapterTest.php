<?php

declare(strict_types=1);

namespace AccessControl\Tests\Migration;

use AccessControl\AccessOutcome;
use AccessControl\Bridge\Security\AccessControlVoterAdapter;
use AccessControl\DecisionVote;
use AccessControl\Tests\Fixtures\FakeToken;
use AccessControl\Tests\Fixtures\FakeUser;
use AccessControl\Tests\Fixtures\FixedOutcomeVoter;
use AccessControl\Tests\Fixtures\OutcomePerAttributeVoter;
use AccessControl\Tests\Fixtures\Post;
use AccessControl\Tests\Fixtures\PostVoter;
use AccessControl\Tests\Fixtures\PublishedPostVoter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\ExpressionLanguage\Expression;
use Symfony\Component\Security\Core\Authentication\Token\NullToken;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\AccessDecision;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\Strategy\UnanimousStrategy;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface as SecurityVoterInterface;

/**
 * A voter moved to the contract of this component, answering what is asked to Security.
 *
 * Security decides #[IsGranted], is_granted() and its own URL rules, so without this adapter a voter
 * would stop being consulted there the day it moves: the page it grants would lock, and the one it
 * refuses would open.
 */
final class AccessControlVoterAdapterTest extends TestCase
{
    /**
     * @return iterable<string, array{0: DecisionVote, 1: int}>
     */
    public static function provideVerdicts(): iterable
    {
        yield 'granted' => [DecisionVote::ACCESS_GRANTED, SecurityVoterInterface::ACCESS_GRANTED];
        yield 'denied' => [DecisionVote::ACCESS_DENIED, SecurityVoterInterface::ACCESS_DENIED];
        yield 'nothing to say' => [DecisionVote::ACCESS_ABSTAIN, SecurityVoterInterface::ACCESS_ABSTAIN];
    }

    #[DataProvider('provideVerdicts')]
    public function testTheVerdictIsCarriedOver(DecisionVote $verdict, int $expected)
    {
        $adapter = new AccessControlVoterAdapter(new FixedOutcomeVoter(new AccessOutcome($verdict)));

        static::assertSame($expected, $adapter->vote($this->token(), null, ['EDIT']));
    }

    public function testTheReasonsAndTheExtraDataAreCarriedOver()
    {
        $adapter = new AccessControlVoterAdapter(new FixedOutcomeVoter(new AccessOutcome(
            DecisionVote::ACCESS_DENIED,
            ['Not the author.', 'Not an editor.'],
            extraData: [
                'score' => 3,
            ],
        )));
        $vote = new Vote();

        $adapter->vote($this->token(), null, ['EDIT'], $vote);

        static::assertSame(['Not the author.', 'Not an editor.'], $vote->reasons);
        static::assertSame([
            'score' => 3,
        ], $vote->extraData);
    }

    /**
     * The voter gets what the component would give it: the token as the requester, and the question
     * as it was asked.
     */
    public function testTheQuestionIsHandedOverUntouched()
    {
        $voter = new OutcomePerAttributeVoter([
            'EDIT' => AccessOutcome::grant(),
        ]);
        $token = $this->token();
        $post = new Post('Hello');

        new AccessControlVoterAdapter($voter)
            ->vote($token, $post, ['EDIT']);

        static::assertCount(1, $voter->requests);
        static::assertSame($token, $voter->requests[0]->requester);
        static::assertSame('EDIT', $voter->requests[0]->attribute);
        static::assertSame($post, $voter->requests[0]->subject);
    }

    /**
     * Security stands a NullToken in for the missing one, and the component has no requester then.
     */
    public function testTheNullTokenOfSecurityIsNoRequester()
    {
        $voter = new OutcomePerAttributeVoter([
            'EDIT' => AccessOutcome::deny(),
        ]);

        new AccessControlVoterAdapter($voter)
            ->vote(new NullToken(), null, ['EDIT']);

        static::assertCount(1, $voter->requests);
        static::assertNull($voter->requests[0]->requester);
    }

    /**
     * A URL rule hands over all its attributes at once. The voter answers them as one of Security
     * does: a grant on one of them is enough, and what comes after it is not asked.
     *
     * @param list<string> $attributes
     * @param list<string> $asked
     */
    #[DataProvider('provideSeveralAttributes')]
    public function testSeveralAttributesAreAnsweredAsOneOfSecurityDoes(array $attributes, int $expected, array $asked)
    {
        $voter = new OutcomePerAttributeVoter([
            'GRANTED' => AccessOutcome::grant(),
            'DENIED' => AccessOutcome::deny(),
            'ABSTAINED' => AccessOutcome::abstain(),
        ]);

        static::assertSame($expected, new AccessControlVoterAdapter($voter)->vote($this->token(), null, $attributes));

        $received = [];
        foreach ($voter->requests as $request) {
            $received[] = $request->attribute;
        }

        static::assertSame($asked, $received);
    }

    /**
     * @return iterable<string, array{0: list<string>, 1: int, 2: list<string>}>
     */
    public static function provideSeveralAttributes(): iterable
    {
        yield 'a denial then a grant' => [['DENIED', 'GRANTED'], SecurityVoterInterface::ACCESS_GRANTED, ['DENIED', 'GRANTED']];
        yield 'a grant then a denial' => [['GRANTED', 'DENIED'], SecurityVoterInterface::ACCESS_GRANTED, ['GRANTED']];
        yield 'a denial then nothing to say' => [['DENIED', 'ABSTAINED'], SecurityVoterInterface::ACCESS_DENIED, ['DENIED', 'ABSTAINED']];
        yield 'one it does not know, then a denial' => [['UNKNOWN', 'DENIED'], SecurityVoterInterface::ACCESS_DENIED, ['DENIED']];
        yield 'none it knows' => [['UNKNOWN', 'NOR_THIS'], SecurityVoterInterface::ACCESS_ABSTAIN, []];
        yield 'none at all' => [[], SecurityVoterInterface::ACCESS_ABSTAIN, []];
    }

    /**
     * Security has no contract to ask a voter about a subject, only about its type, so the voter is
     * asked about it here before it votes.
     */
    public function testAVoterIsNotAskedAboutASubjectItDoesNotSupport()
    {
        $adapter = new AccessControlVoterAdapter(new PublishedPostVoter());

        static::assertTrue($adapter->supportsType('string'));
        static::assertSame(SecurityVoterInterface::ACCESS_ABSTAIN, $adapter->vote($this->token(), 'not a post', ['read']));
    }

    public function testTheFilteringOnTheAttributeIsKept()
    {
        $adapter = new AccessControlVoterAdapter(new PostVoter());

        static::assertTrue($adapter->supportsAttribute('read'));
        static::assertFalse($adapter->supportsAttribute('deploy'));
    }

    /**
     * An expression or a closure reaches every voter of Security, whatever it supports.
     */
    public function testAnAttributeThatIsNotAStringIsLeftToTheVotersThatKnowIt()
    {
        $adapter = new AccessControlVoterAdapter(new PostVoter());

        static::assertSame(SecurityVoterInterface::ACCESS_ABSTAIN, $adapter->vote($this->token(), new Post('Hello'), [new Expression('true')]));
    }

    /**
     * The point of the whole thing: the voter decides next to those of Security, and a decision
     * names the class the application wrote rather than the adapter.
     */
    public function testAVoterOfTheComponentDecidesInsideSecurity()
    {
        $manager = new AccessDecisionManager([
            new AccessControlVoterAdapter(new FixedOutcomeVoter(AccessOutcome::deny('Closed for the night.'), ['EDIT'])),
        ], new UnanimousStrategy(true));
        $decision = new AccessDecision();

        static::assertFalse($manager->decide($this->token(), ['EDIT'], null, $decision));
        static::assertTrue($manager->decide($this->token(), ['READ']));
        static::assertSame(FixedOutcomeVoter::class, $decision->votes[0]->voter ?? null);
        static::assertSame(['Closed for the night.'], $decision->votes[0]->reasons ?? null);
    }

    private function token(): TokenInterface
    {
        return new FakeToken(new FakeUser(roles: ['ROLE_ADMIN']));
    }
}
