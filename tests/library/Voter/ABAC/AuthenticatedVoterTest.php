<?php

declare(strict_types=1);

namespace AccessControl\Tests\Voter\ABAC;

use AccessControl\AccessRequest;
use AccessControl\DecisionVote;
use AccessControl\Requester\Actor;
use AccessControl\Requester\DelegatedRequesterInterface;
use AccessControl\Tests\Fixtures\DelegatedRequester;
use AccessControl\Tests\Fixtures\FakeToken;
use AccessControl\Tests\Fixtures\FakeUser;
use AccessControl\Tests\Fixtures\StandaloneRequester;
use AccessControl\Voter\ABAC\AuthenticatedVoter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolverInterface;
use Symfony\Component\Security\Core\Authentication\Token\AbstractToken;
use Symfony\Component\Security\Core\Authentication\Token\NullToken;
use Symfony\Component\Security\Core\Authentication\Token\OfflineTokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\SwitchUserToken;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\InvalidArgumentException;
use Symfony\Component\Security\Core\User\InMemoryUser;

final class AuthenticatedVoterTest extends TestCase
{
    public function testPublicAccessIsGrantedWithoutAnyRequester(): void
    {
        $outcome = $this->createVoter()
            ->vote(new AccessRequest(null, 'PUBLIC_ACCESS'));

        static::assertSame(DecisionVote::ACCESS_GRANTED, $outcome->decision);
    }

    public function testPublicAccessIsGrantedToAnUnknownRequester(): void
    {
        $outcome = $this->createVoter()
            ->vote(new AccessRequest('an-api-key', 'PUBLIC_ACCESS'));

        static::assertSame(DecisionVote::ACCESS_GRANTED, $outcome->decision);
    }

    public function testUnknownRequesterMakesTheVoterAbstain(): void
    {
        $outcome = $this->createVoter()
            ->vote(new AccessRequest('an-api-key', 'IS_AUTHENTICATED_FULLY'));

        static::assertSame(DecisionVote::ACCESS_ABSTAIN, $outcome->decision);
        static::assertSame(['The requester is not an instance of TokenInterface.'], $outcome->reasons);
    }

    /**
     * Nobody at all is nobody authenticated, which is an answer rather than nothing to say. Security
     * answers it the same way, off the NullToken it stands in for the missing one.
     */
    #[DataProvider('provideAuthenticationStates')]
    public function testAMissingRequesterIsDeniedEveryAuthenticationState(string $state): void
    {
        $outcome = $this->createVoter()
            ->vote(new AccessRequest(null, $state));

        static::assertSame(DecisionVote::ACCESS_DENIED, $outcome->decision);
        static::assertSame(['There is no requester.'], $outcome->reasons);
    }

    /**
     * @return iterable<string, array{0: string}>
     */
    public static function provideAuthenticationStates(): iterable
    {
        yield 'fully authenticated' => ['IS_AUTHENTICATED_FULLY'];
        yield 'authenticated or remembered' => ['IS_AUTHENTICATED_REMEMBERED'];
        yield 'authenticated' => ['IS_AUTHENTICATED'];
        yield 'remembered' => ['IS_REMEMBERED'];
        yield 'impersonator' => ['IS_IMPERSONATOR'];
        yield 'recently authenticated' => ['IS_AUTHENTICATED_RECENTLY'];
        yield 'very recently authenticated' => ['IS_AUTHENTICATED_VERY_RECENTLY'];
    }

    public function testUnknownAttributeMakesTheVoterAbstain(): void
    {
        $outcome = $this->createVoter()
            ->vote(new AccessRequest(new FakeToken(new FakeUser()), 'ROLE_ADMIN'));

        static::assertSame(DecisionVote::ACCESS_ABSTAIN, $outcome->decision);
    }

    public function testFullyAuthenticatedRequesterIsGranted(): void
    {
        $outcome = $this->createVoter()
            ->vote(new AccessRequest(new FakeToken(new FakeUser()), 'IS_AUTHENTICATED_FULLY'));

        static::assertSame(DecisionVote::ACCESS_GRANTED, $outcome->decision);
    }

    public function testRequesterWithoutTheAuthenticationStateIsDenied(): void
    {
        $outcome = $this->createVoter()
            ->vote(new AccessRequest(new NullToken(), 'IS_AUTHENTICATED_FULLY'));

        static::assertSame(DecisionVote::ACCESS_DENIED, $outcome->decision);
    }

    /**
     * Somebody a cookie remembers is authenticated, but not fully, and somebody who has just logged
     * in is not remembered.
     */
    #[DataProvider('provideDegreesOfAuthentication')]
    public function testEachStateIsADegreeOfAuthentication(string $state, bool $remembered, bool $fully): void
    {
        $user = new InMemoryUser('alice', null, ['ROLE_USER']);
        $voter = $this->createVoter();

        static::assertSame($remembered, $voter->vote(new AccessRequest(new RememberMeToken($user, 'main'), $state))->decision === DecisionVote::ACCESS_GRANTED);
        static::assertSame($fully, $voter->vote(new AccessRequest(new UsernamePasswordToken($user, 'main', ['ROLE_USER']), $state))->decision === DecisionVote::ACCESS_GRANTED);
    }

    /**
     * @return iterable<string, array{0: string, 1: bool, 2: bool}>
     */
    public static function provideDegreesOfAuthentication(): iterable
    {
        yield 'authenticated' => ['IS_AUTHENTICATED', true, true];
        yield 'authenticated or remembered' => ['IS_AUTHENTICATED_REMEMBERED', true, true];
        yield 'remembered' => ['IS_REMEMBERED', true, false];
        yield 'fully authenticated' => ['IS_AUTHENTICATED_FULLY', false, true];
    }

    /**
     * The trust resolver of Symfony 8.2 tells a recent authentication, and its interface does not
     * require it before 9.0. One that cannot tell has the state refused: having nothing to say would
     * grant it where nobody answering is a grant.
     */
    #[DataProvider('provideRecentStates')]
    public function testARecentAuthenticationNobodyCanTellIsDenied(string $state): void
    {
        $trustResolver = static::createStub(AuthenticationTrustResolverInterface::class);
        $trustResolver->method('isAuthenticated')
            ->willReturn(true);
        $trustResolver->method('isFullFledged')
            ->willReturn(true);

        $outcome = new AuthenticatedVoter($trustResolver)
            ->vote(new AccessRequest(new UsernamePasswordToken(new InMemoryUser('alice', null), 'main'), $state));

        static::assertSame(DecisionVote::ACCESS_DENIED, $outcome->decision);
    }

    /**
     * A cookie is no proof that somebody still holds the credentials, so a remembered user is not
     * recently authenticated even if the trust resolver of the application says so.
     */
    #[DataProvider('provideRecentStates')]
    public function testARememberedUserIsNeverRecentlyAuthenticated(string $state): void
    {
        $trustResolver = new class() implements AuthenticationTrustResolverInterface {
            public function isAuthenticated(?TokenInterface $token = null): bool
            {
                return true;
            }

            public function isRememberMe(?TokenInterface $token = null): bool
            {
                return true;
            }

            public function isFullFledged(?TokenInterface $token = null): bool
            {
                return false;
            }

            public function isAuthenticatedRecently(?TokenInterface $token = null): bool
            {
                return true;
            }

            public function isAuthenticatedVeryRecently(?TokenInterface $token = null): bool
            {
                return true;
            }
        };

        $outcome = new AuthenticatedVoter($trustResolver)
            ->vote(new AccessRequest(new RememberMeToken(new InMemoryUser('alice', null), 'main'), $state));

        static::assertSame(DecisionVote::ACCESS_DENIED, $outcome->decision);
    }

    /**
     * @return iterable<string, array{0: string}>
     */
    public static function provideRecentStates(): iterable
    {
        yield 'recently' => ['IS_AUTHENTICATED_RECENTLY'];
        yield 'very recently' => ['IS_AUTHENTICATED_VERY_RECENTLY'];
    }

    /**
     * PUBLIC_ACCESS is the commonest attribute of an access rule and it is decided before any trust
     * resolver is consulted, which is what lets the voter be registered in an application that has
     * no Security at all.
     */
    public function testPublicAccessIsGrantedWithoutAnyTrustResolver(): void
    {
        $outcome = new AuthenticatedVoter()
            ->vote(new AccessRequest(null, 'PUBLIC_ACCESS'));

        static::assertSame(DecisionVote::ACCESS_GRANTED, $outcome->decision);
    }

    /**
     * Every state below PUBLIC_ACCESS is a degree of authentication, and nothing authenticates
     * without Security. Refusing rather than abstaining is what keeps that fail-closed.
     */
    public function testAnAuthenticationStateIsRefusedWithoutATrustResolver(): void
    {
        $outcome = new AuthenticatedVoter()
            ->vote(new AccessRequest(new FakeToken(new FakeUser()), 'IS_AUTHENTICATED_FULLY'));

        static::assertSame(DecisionVote::ACCESS_DENIED, $outcome->decision);
        static::assertSame(['No authentication trust resolver is available.'], $outcome->reasons);
    }

    /**
     * The delegation is read through the component's own contract rather than through Security's
     * SwitchUserToken, which is what makes IS_IMPERSONATOR decidable where there is no token at all.
     */
    public function testImpersonationIsReadThroughTheComponentContract(): void
    {
        $requester = new DelegatedRequester(new StandaloneRequester(['ROLE_ADMIN']));

        static::assertSame(DecisionVote::ACCESS_GRANTED, $this->createVoter()->vote(new AccessRequest($requester, 'IS_IMPERSONATOR'))->decision);
    }

    public function testARequesterNobodyIsActingAsIsNotAnImpersonator(): void
    {
        $outcome = $this->createVoter()
            ->vote(new AccessRequest(new StandaloneRequester(['ROLE_ADMIN']), 'IS_IMPERSONATOR'));

        static::assertSame(DecisionVote::ACCESS_ABSTAIN, $outcome->decision);
    }

    /**
     * An offline token still raises rather than being answered, the parity with Security holding on
     * that too: an offline requester is nobody's actor, so the branch above steps aside first.
     */
    public function testAnOfflineTokenStillRaisesOnImpersonation(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->createVoter()
            ->vote(new AccessRequest(new class(['ROLE_USER']) extends AbstractToken implements OfflineTokenInterface {}, 'IS_IMPERSONATOR'));
    }

    /**
     * Security's impersonation is read where it stands, its token being none of this component's
     * business to change. Both ways of saying it meet in Actor and nowhere else, so the two stacks
     * answer alike without a line of Security having been touched.
     */
    public function testSecuritysImpersonationIsReadWhereItStands(): void
    {
        $token = new SwitchUserToken(new InMemoryUser('alice', null), 'main', ['ROLE_USER'], $original = new UsernamePasswordToken(new InMemoryUser('root', null), 'main', ['ROLE_ADMIN']));

        static::assertNotInstanceOf(DelegatedRequesterInterface::class, $token, 'Security is left untouched.');
        static::assertSame($original, Actor::of($token));
        static::assertSame(DecisionVote::ACCESS_GRANTED, $this->createVoter()->vote(new AccessRequest($token, 'IS_IMPERSONATOR'))->decision);
    }

    private function createVoter(): AuthenticatedVoter
    {
        return new AuthenticatedVoter(new AuthenticationTrustResolver());
    }
}
