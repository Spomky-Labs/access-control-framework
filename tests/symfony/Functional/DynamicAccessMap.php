<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Http\AccessMapInterface;
use function str_starts_with;

/**
 * Rules an application reads somewhere else than in security.yaml, on top of those it wrote there.
 */
final readonly class DynamicAccessMap implements AccessMapInterface
{
    public function __construct(
        private AccessMapInterface $accessMap,
    ) {
    }

    public function getPatterns(Request $request): array
    {
        return str_starts_with($request->getPathInfo(), '/page/dynamic') ? [['ROLE_ADMIN'], null] : $this->accessMap->getPatterns($request);
    }
}
