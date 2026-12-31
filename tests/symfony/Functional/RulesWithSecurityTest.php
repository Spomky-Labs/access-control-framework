<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use AccessControl\Bundle\Test\AccessControlAssertionsTrait;
use AccessControl\Twig\AccessControlExtension;
use Symfony\Bridge\Twig\Extension\SecurityExtension;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\KernelInterface;
use Twig\TwigFunction;
use function array_intersect;
use function array_map;

/**
 * An application migrating will hold both kinds of rule for a while, so they have to work side by
 * side rather than one replacing the other.
 */
final class RulesWithSecurityTest extends WebTestCase
{
    use AccessControlAssertionsTrait;

    protected static function createKernel(array $options = []): KernelInterface
    {
        return new RulesWithSecurityKernel();
    }

    /**
     * The requester of a component rule is the token the firewall put in place, which only holds
     * because the rule listener runs below the firewall on kernel.request.
     */
    public function testAComponentRuleReadsTheTokenTheFirewallEstablished()
    {
        $client = static::createClient();
        $client->request('GET', '/rules/admin', server: $this->credentials('alice'));

        static::assertSame(200, $client->getResponse()->getStatusCode());
        $this->assertAccessWasGrantedOn('ROLE_ADMIN');

        static::ensureKernelShutdown();
        $client = static::createClient();
        $client->request('GET', '/rules/admin', server: $this->credentials('bob'));

        static::assertSame(403, $client->getResponse()->getStatusCode());
        $this->assertAccessWasDeniedOn('ROLE_ADMIN');
    }

    /**
     * A plain role rule, on the key this application declares them all on. Declaring some here and
     * some under security.access_control is refused: that would be the union of the two rather than
     * one of them, and a rule moved across without the original being deleted would quietly yield
     * the intersection of the two permissions.
     */
    public function testEveryRuleIsEnforcedFromTheOneKeyTheyAreDeclaredOn()
    {
        $client = static::createClient();
        $client->request('GET', '/rules/staff', server: $this->credentials('alice'));

        static::assertSame(200, $client->getResponse()->getStatusCode());

        static::ensureKernelShutdown();
        $client = static::createClient();
        $client->request('GET', '/rules/staff', server: $this->credentials('bob'));

        static::assertSame(403, $client->getResponse()->getStatusCode());
    }

    /**
     * An allow_if of ours reaches the very same is_granted() a security.yaml expression uses, the
     * expression voter being handed Security's trust resolver once there is a firewall.
     */
    public function testAnAllowIfOfOursCallsIsGranted()
    {
        $client = static::createClient();
        $client->request('GET', '/rules/local', server: $this->credentials('alice'));

        static::assertSame(200, $client->getResponse()->getStatusCode());

        static::ensureKernelShutdown();
        $client = static::createClient();
        $client->request('GET', '/rules/local', server: $this->credentials('bob'));

        static::assertSame(403, $client->getResponse()->getStatusCode());
    }

    /**
     * The channel goes with the rules rather than with the firewall. Stepping aside on the mere
     * existence of the firewall's channel listener was a silent hole: measured, requires_channel
     * declared on this key with SecurityBundle registered served the page in the clear, ours removed
     * and Security's with an empty map to enforce.
     */
    public function testTheChannelIsEnforcedByWhoeverHoldsTheRules()
    {
        $client = static::createClient();
        $client->request('GET', 'http://localhost/rules/secure', server: $this->credentials('alice'));

        static::assertSame(301, $client->getResponse()->getStatusCode());
        static::assertSame('https://localhost/rules/secure', $client->getResponse()->headers->get('Location'));
        static::assertTrue(static::getContainer()->has('access_control.listener.channel'));
    }

    /**
     * Twig keeps whichever is_granted() was initialised last and says nothing, so one of the two has
     * to go. Security's stays, and the question does not reach the component.
     */
    public function testTheTwigFunctionsAreAnsweredBySecurity()
    {
        $client = static::createClient();
        $client->request('GET', '/rules/twig/template', server: $this->credentials('alice'));

        static::assertSame('admin|not-super', trim($client->getResponse()->getContent()));
        $this->assertAccessDecisionCount(0);
    }

    /**
     * A template has the functions of both, each published once.
     */
    public function testTheTwigFunctionsOfBothArePublished()
    {
        static::createClient();
        $twig = static::getContainer()->get('twig');
        $names = static fn (string $extension): array => array_map(
            static fn (TwigFunction $function): string => $function->getName(),
            $twig->getExtension($extension)
                ->getFunctions(),
        );

        $security = $names(SecurityExtension::class);
        $component = $names(AccessControlExtension::class);

        static::assertContains('is_granted', $security);
        static::assertContains('access_decision', $security);
        static::assertContains('access_control_decision', $component);
        static::assertSame([], array_intersect($security, $component));
    }

    public function testTheInjectedCheckerWorksWithAFirewallToo()
    {
        $client = static::createClient();
        $client->request('GET', '/rules/twig/injected', server: $this->credentials('bob'));

        static::assertSame('denied', $client->getResponse()->getContent());
    }

    /**
     * With a firewall, #[IsGranted] is read by Security and the component's own listener steps
     * aside: two listeners would ask the same question twice, which costs a full round of voters.
     */
    public function testTheAttributeIsReadBySecurityAlone()
    {
        $client = static::createClient();
        $client->request('GET', '/rules/helper/is-granted-attribute', server: $this->credentials('alice'));

        static::assertSame('reached', $client->getResponse()->getContent());
        static::assertFalse(static::getContainer()->has('access_control.listener.is_granted'));
        static::assertTrue(static::getContainer()->has('controller.is_granted_attribute_listener'));
        $this->assertAccessDecisionCount(0);
    }

    private function credentials(string $user): array
    {
        return [
            'PHP_AUTH_USER' => $user,
            'PHP_AUTH_PW' => 'pa$$word',
        ];
    }
}
