<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Http;

use AccessControl\Attribute\AccessPolicy;
use AccessControl\Attribute\Argument;
use AccessControl\Bridge\Security\AttributeList;
use AccessControl\Bundle\Http\SecurityAccessRuleMap;
use AccessControl\Http\AccessRule;
use PHPUnit\Framework\TestCase;
use Symfony\Component\ExpressionLanguage\Expression;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcher\PathRequestMatcher;
use Symfony\Component\Security\Http\AccessMap;

final class SecurityAccessRuleMapTest extends TestCase
{
    public function testARuleNamingOneRoleIsOnePolicyOnTheRequest()
    {
        $rule = $this->ruleFor(['ROLE_USER'], null);

        static::assertEquals(new AccessPolicy('ROLE_USER', new Argument('request')), $rule?->accessPolicy);
        static::assertNull($rule->channel);
    }

    /**
     * Security asks about them together, the allow_if of the rule among them, and its algorithm
     * decides what a denial of one of them is worth.
     */
    public function testARuleNamingSeveralIsOnePolicyOnTheWholeList()
    {
        $expression = new Expression('request.isSecure()');

        $rule = $this->ruleFor(['ROLE_ADMIN', $expression], 'https');

        static::assertEquals(new AttributeList(['ROLE_ADMIN', $expression], new Argument('request')), $rule?->accessPolicy);
        static::assertSame('https', $rule->channel);
    }

    public function testARuleThatOnlyAsksForAChannelHasNoPolicy()
    {
        $rule = $this->ruleFor([], 'https');

        static::assertNull($rule?->accessPolicy);
        static::assertSame('https', $rule?->channel);
    }

    public function testARuleMatchesTheRequestItWasFoundFor()
    {
        static::assertTrue($this->ruleFor(['ROLE_USER'], null)?->requestMatcher->matches(Request::create('/admin')));
    }

    public function testARequestNoRuleCoversHasNone()
    {
        $accessMap = new AccessMap();
        $accessMap->add(new PathRequestMatcher('^/admin'), ['ROLE_ADMIN']);

        static::assertNull(new SecurityAccessRuleMap($accessMap)->getRule(Request::create('/elsewhere')));
    }

    /**
     * @param list<mixed> $attributes
     */
    private function ruleFor(array $attributes, ?string $channel): ?AccessRule
    {
        $accessMap = new AccessMap();
        $accessMap->add(new PathRequestMatcher('^/admin'), $attributes, $channel);

        return new SecurityAccessRuleMap($accessMap)->getRule(Request::create('/admin'));
    }
}
