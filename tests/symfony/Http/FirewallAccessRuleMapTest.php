<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Http;

use AccessControl\Bundle\Http\FirewallAccessRuleMap;
use AccessControl\Http\AccessRule;
use AccessControl\Http\AccessRuleMap;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\Security\FirewallConfig;
use Symfony\Bundle\SecurityBundle\Security\FirewallContext;
use Symfony\Bundle\SecurityBundle\Security\FirewallMap;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcher\PathRequestMatcher;
use Symfony\Component\Security\Http\FirewallMapInterface;

final class FirewallAccessRuleMapTest extends TestCase
{
    /**
     * @return iterable<string, array{0: string, 1: bool}>
     */
    public static function provideRequests(): iterable
    {
        yield 'a firewall whose security is on' => ['/app', true];
        yield 'a firewall whose security is off' => ['/assets', false];
        yield 'no firewall' => ['/elsewhere', false];
    }

    #[DataProvider('provideRequests')]
    public function testARuleHoldsInAFirewallWhoseSecurityIsOn(string $path, bool $expected)
    {
        $container = new Container();
        $container->set('app', new FirewallContext([], config: new FirewallConfig('app', 'user_checker', securityEnabled: true)));
        $container->set('assets', new FirewallContext([], config: new FirewallConfig('assets', 'user_checker', securityEnabled: false)));
        $rule = $this->rule();

        $map = new FirewallAccessRuleMap(new AccessRuleMap([$rule]), new FirewallMap($container, [
            'app' => new PathRequestMatcher('^/app'),
            'assets' => new PathRequestMatcher('^/assets'),
        ]));

        static::assertSame($expected ? $rule : null, $map->getRule(Request::create($path)));
    }

    /**
     * Such a map cannot say which firewall covers a request, and a rule that is wrongly enforced is
     * noticed where one that is wrongly skipped is not.
     */
    public function testEveryRuleHoldsBehindAFirewallMapOfTheApplication()
    {
        $rule = $this->rule();
        $map = new FirewallAccessRuleMap(new AccessRuleMap([$rule]), static::createStub(FirewallMapInterface::class));

        static::assertSame($rule, $map->getRule(Request::create('/elsewhere')));
    }

    private function rule(): AccessRule
    {
        return new AccessRule(new PathRequestMatcher('^/'), null, null);
    }
}
