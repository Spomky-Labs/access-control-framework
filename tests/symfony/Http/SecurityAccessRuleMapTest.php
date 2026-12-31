<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Http;

use AccessControl\Attribute\AccessPolicy;
use AccessControl\Attribute\Argument;
use AccessControl\Attribute\AtLeastOneOf;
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
     * "roles: [A, B]" has always meant either of them, on whichever key, and an allow_if joins them.
     */
    public function testARuleNamingSeveralIsSatisfiedByEither()
    {
        $expression = new Expression('request.isSecure()');

        $rule = $this->ruleFor(['ROLE_ADMIN', $expression], 'https');

        static::assertEquals(new AtLeastOneOf([
            new AccessPolicy('ROLE_ADMIN', new Argument('request')),
            new AccessPolicy($expression, new Argument('request')),
        ]), $rule?->accessPolicy);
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
