<?php

declare(strict_types=1);

namespace AccessControl\Bundle\Http;

use AccessControl\Http\AccessRule;
use AccessControl\Http\AccessRuleMapInterface;
use Symfony\Bundle\SecurityBundle\Security\FirewallMap;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Http\FirewallMapInterface;

/**
 * The rules taken over from security.access_control, which only hold where a firewall would have
 * enforced them: neither outside every firewall, nor in one whose security is off.
 *
 * A firewall map of the application's own does not say which firewall covers a request, so every
 * rule holds there: a request is refused rather than let through by mistake.
 *
 * @internal
 */
final readonly class FirewallAccessRuleMap implements AccessRuleMapInterface
{
    public function __construct(
        private AccessRuleMapInterface $accessRuleMap,
        private FirewallMapInterface $firewallMap,
    ) {
    }

    public function getRule(Request $request): ?AccessRule
    {
        if ($this->firewallMap instanceof FirewallMap && $this->firewallMap->getFirewallConfig($request)?->isSecurityEnabled() !== true) {
            return null;
        }

        return $this->accessRuleMap->getRule($request);
    }
}
