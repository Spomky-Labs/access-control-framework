<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use AccessControl\Bridge\Security\RoleHierarchyAdapter;
use AccessControl\Bundle\Test\AccessControlAssertionsTrait;
use AccessControl\Voter\RBAC\RoleVoter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\KernelInterface;
use function sprintf;

/**
 * The same application with and without this bundle registered.
 *
 * Security answers what is asked to it in both, so installing the bundle must change no answer.
 * And with the bundle, #[AccessPolicy] must answer what #[IsGranted] answers, or a controller could
 * not move from the one to the other.
 */
final class SecurityParityTest extends WebTestCase
{
    use AccessControlAssertionsTrait;

    private static bool $withAccessControl = true;

    protected static function createKernel(array $options = []): KernelInterface
    {
        return new SecurityParityKernel(self::$withAccessControl);
    }

    public static function provideQuestions(): iterable
    {
        yield 'a role the user holds' => ['held-role', 'bob', 200];
        yield 'a role reached through the hierarchy' => ['held-role', 'alice', 200];
        yield 'a role out of reach' => ['unreachable-role', 'alice', 403];
        yield 'an authentication state' => ['authenticated', 'bob', 200];
        yield 'public access' => ['public', 'bob', 200];
        yield 'an application voter, allowed' => ['application-voter', 'alice', 200];
        yield 'an application voter, refused' => ['application-voter', 'bob', 403];
    }

    /**
     * The heart of it: an untouched #[IsGranted] controller answers the same before and after the
     * bundle is installed.
     */
    #[DataProvider('provideQuestions')]
    public function testAnIsGrantedControllerAnswersAlikeBeforeAndAfter(string $route, string $user, int $expected)
    {
        $before = $this->statusOf(false, '/security/' . $route, $user);
        $after = $this->statusOf(true, '/security/' . $route, $user);

        static::assertSame($expected, $before, sprintf('Security answered %d on "%s".', $before, $route));
        static::assertSame($before, $after, sprintf('Installing the bundle changed the answer on "%s" for "%s".', $route, $user));
    }

    /**
     * And within the application that has both, the two ways of writing the requirement agree: the
     * first is answered by Security, the second by the component.
     */
    #[DataProvider('provideQuestions')]
    public function testTheTwoAttributesAgree(string $route, string $user, int $expected)
    {
        $isGranted = $this->statusOf(true, '/security/' . $route, $user);
        $accessPolicy = $this->statusOf(true, '/access-control/' . $route, $user);

        static::assertSame($expected, $isGranted);
        static::assertSame($isGranted, $accessPolicy, sprintf('The two attributes disagree on "%s" for "%s".', $route, $user));
    }

    /**
     * The cases are grouped by what they exercise. First what reaches the decision manager: single
     * roles, then "roles: [ROLE_ADMIN, ROLE_MANAGER]" where either one is enough and both branches
     * are walked, since testing only the first would let a broken second go unnoticed, then
     * allow_if, which travels as an Expression among the attributes. Last the matching side, which
     * never reaches the decision manager.
     */
    public static function provideFirewallRules(): iterable
    {
        yield 'an admin path, held' => ['/dashboard/admin', 'alice', 200];
        yield 'an admin path, refused' => ['/dashboard/admin', 'bob', 403];
        yield 'a path on an inherited role' => ['/dashboard', 'alice', 200];
        yield 'a path on a directly held role' => ['/dashboard', 'bob', 200];
        yield 'a public path' => ['/anonymous', 'bob', 200];

        yield 'two roles, the first held' => ['/either', 'alice', 200];
        yield 'two roles, the second held' => ['/either', 'carol', 200];
        yield 'two roles, neither held' => ['/either', 'bob', 403];

        yield 'an expression that holds' => ['/allow-if', 'alice', 200];
        yield 'an expression that does not' => ['/allow-if', 'bob', 403];

        yield 'an ip rule that does not match' => ['/by-ip', 'bob', 200];
        yield 'a host rule that does not match' => ['/by-host', 'bob', 200];
        yield 'a method rule that does not match' => ['/by-method', 'bob', 200];
    }

    public static function provideMatchingRules(): iterable
    {
        yield 'a method rule that matches' => ['POST', '/by-method', [], 403];
        yield 'an ip rule that matches' => ['GET', '/by-ip', [
            'REMOTE_ADDR' => '10.0.0.1',
        ], 403];
        yield 'a host rule that matches' => ['GET', '/by-host', [
            'HTTP_HOST' => 'forbidden.example.com',
        ], 403];
        yield 'a channel rule that matches' => ['GET', '/secure-channel', [], 301];
    }

    /**
     * The matching side of a rule: method, ip, host, channel. None of it goes through the decision
     * manager.
     */
    #[DataProvider('provideMatchingRules')]
    public function testTheMatchingSideOfARuleIsUntouched(string $method, string $path, array $server, int $expected)
    {
        $before = $this->statusOf(false, $path, 'bob', $method, $server);
        $after = $this->statusOf(true, $path, 'bob', $method, $server);

        static::assertSame($expected, $before, sprintf('Security answered %d on "%s".', $before, $path));
        static::assertSame($before, $after, sprintf('Installing the bundle changed the answer on "%s".', $path));
    }

    /**
     * The most used feature of the lot, and the one no attribute is involved in: the controllers
     * behind these paths carry nothing at all, security.access_control alone guards them.
     */
    #[DataProvider('provideFirewallRules')]
    public function testTheFirewallRulesAnswerAlikeBeforeAndAfter(string $path, string $user, int $expected)
    {
        $before = $this->statusOf(false, $path, $user);
        $after = $this->statusOf(true, $path, $user);

        static::assertSame($expected, $before, sprintf('Security answered %d on "%s".', $before, $path));
        static::assertSame($before, $after, sprintf('Installing the bundle changed the answer on "%s" for "%s".', $path, $user));
    }

    /**
     * The rules of the firewall are Security's to decide: the refusal is its own, and the log of the
     * component holds nothing about it.
     */
    public function testAFirewallRuleIsDecidedBySecurity()
    {
        $client = $this->clientFor(true);
        $client->request('GET', '/dashboard/admin', [], [], $this->credentials('bob'));

        static::assertSame(403, $client->getResponse()->getStatusCode());
        static::assertSame([], self::getAccessEventLog()->getDecisions());
    }

    private function statusOf(bool $withAccessControl, string $path, string $user, string $method = 'GET', array $server = []): int
    {
        $client = $this->clientFor($withAccessControl);
        $client->request($method, $path, [], [], $server + $this->credentials($user));

        return $client->getResponse()
            ->getStatusCode();
    }

    /**
     * Two applications in one test, so the previous kernel has to go before the next boots.
     */
    private function clientFor(bool $withAccessControl): KernelBrowser
    {
        static::ensureKernelShutdown();
        self::$withAccessControl = $withAccessControl;

        return static::createClient();
    }

    /**
     * Proves the compiler pass really handed the role hierarchy to the AccessControl role voter:
     * alice holds ROLE_ADMIN only, and reaches ROLE_USER through security.role_hierarchy.
     */
    public function testTheRoleHierarchyReachesTheAccessControlVoter()
    {
        $client = $this->clientFor(true);
        $client->request('GET', '/access-control/held-role', [], [], $this->credentials('alice'));

        static::assertSame(200, $client->getResponse()->getStatusCode());
        $this->assertAccessWasGrantedOn('ROLE_USER');
    }

    /**
     * The component reports denials with its own exception, and this is what proves the firewall
     * still handles them: an anonymous visitor is sent to the entry point, a 401 challenge here,
     * rather than answered 403. Only the firewall's exception listener does that, and it only sees
     * the denial because the bridge listener says it again in Security's own terms first.
     *
     * Both attributes are asked, since a divergence here would be a migration trap.
     */
    #[TestWith(['/security/held-role'])]
    #[TestWith(['/access-control/held-role'])]
    public function testAnAnonymousDenialIsSentToTheFirewallEntryPoint(string $path)
    {
        $client = $this->clientFor(true);
        $client->request('GET', $path);

        static::assertSame(401, $client->getResponse()->getStatusCode());
        static::assertSame('Basic realm="Secured Area"', $client->getResponse()->headers->get('WWW-Authenticate'));
    }

    /**
     * And that it reaches it through Security's very own service, wrapped in the adapter that makes
     * it answer this component's contract: an application declares its hierarchy once, in
     * security.yaml, and one tree answers both stacks.
     */
    public function testTheTwoStacksShareOneRoleHierarchy()
    {
        $client = $this->clientFor(true);
        $container = $client->getContainer()
            ->get('test.service_container');

        static::assertInstanceOf(RoleHierarchyAdapter::class, $container->get('access_control.role_hierarchy'));
        static::assertSame(
            array_values($container->get('security.role_hierarchy')
                ->getReachableRoleNames(['ROLE_ADMIN'])),
            $container->get('access_control.role_hierarchy')
                ->getReachableRoleNames(['ROLE_ADMIN']),
        );
        static::assertSame(['ROLE_ADMIN', 'ROLE_USER'], $container->get('access_control.role_hierarchy')->getReachableRoleNames(['ROLE_ADMIN']));
    }

    /**
     * And that the diagnostic the response withholds is available to the test.
     */
    public function testTheDenialNamesItsVoter()
    {
        $client = $this->clientFor(true);
        $client->request('GET', '/access-control/unreachable-role', [], [], $this->credentials('alice'));

        static::assertSame(403, $client->getResponse()->getStatusCode());
        $this->assertAccessWasDeniedOn('ROLE_SUPER_ADMIN');
        $this->assertAccessWasDeniedBy(RoleVoter::class);
    }

    private function credentials(string $user): array
    {
        return [
            'PHP_AUTH_USER' => $user,
            'PHP_AUTH_PW' => 'pa$$word',
        ];
    }
}
