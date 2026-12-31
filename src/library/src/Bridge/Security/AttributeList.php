<?php

declare(strict_types=1);

namespace AccessControl\Bridge\Security;

use AccessControl\Attribute\AccessPolicyInterface;
use AccessControl\Attribute\Argument;

/**
 * The attributes one rule of security.access_control names, asked together as Security asks them.
 *
 * Not AtLeastOneOf, which grants as soon as one of its policies does whatever the algorithm.
 *
 * @internal
 */
final readonly class AttributeList implements AccessPolicyInterface
{
    /**
     * @param list<mixed> $attributes
     */
    public function __construct(
        public array $attributes,
        public ?Argument $subject = null,
        public ?string $message = null,
    ) {
    }
}
