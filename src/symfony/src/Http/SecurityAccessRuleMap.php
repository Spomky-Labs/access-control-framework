<?php

declare(strict_types=1);

namespace AccessControl\Bundle\Http;

use AccessControl\Attribute\AccessPolicy;
use AccessControl\Attribute\AccessPolicyInterface;
use AccessControl\Attribute\Argument;
use AccessControl\Attribute\AtLeastOneOf;
use AccessControl\Http\AccessRule;
use AccessControl\Http\AccessRuleMapInterface;
use Symfony\Component\HttpFoundation\ChainRequestMatcher;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Http\AccessMapInterface;
use function count;

/**
 * The rules of security.access_control, asked of the map Security itself asks.
 *
 * Asked on every request rather than copied once, so that whatever ends up in that map holds here
 * too: a rule another bundle adds while the container is built, or a map of the application's own
 * around the one of Security.
 *
 * Only the attributes are translated, into the very shape the component's own key produces: one
 * AccessPolicy per attribute, the request as its subject, and AtLeastOneOf above them, which is what
 * "roles: [A, B]" has always meant on either key. The matching is already done, so the rule matches
 * whatever it is asked about.
 *
 * @internal
 */
final readonly class SecurityAccessRuleMap implements AccessRuleMapInterface
{
    public function __construct(
        private AccessMapInterface $accessMap,
    ) {
    }

    public function getRule(Request $request): ?AccessRule
    {
        [$attributes, $channel] = $this->accessMap->getPatterns($request);

        $accessPolicy = self::policyOf($attributes ?? []);

        if ($accessPolicy === null && $channel === null) {
            return null;
        }

        return new AccessRule(new ChainRequestMatcher([]), $accessPolicy, $channel);
    }

    /**
     * @param array<mixed> $attributes the roles of the rule, plus its allow_if expression
     */
    private static function policyOf(array $attributes): ?AccessPolicyInterface
    {
        $accessPolicies = [];

        foreach ($attributes as $attribute) {
            $accessPolicies[] = new AccessPolicy($attribute, new Argument('request'));
        }

        return match (count($accessPolicies)) {
            0 => null,
            1 => $accessPolicies[0],
            default => new AtLeastOneOf($accessPolicies),
        };
    }
}
