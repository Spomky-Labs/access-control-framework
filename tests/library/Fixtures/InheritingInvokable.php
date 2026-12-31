<?php

declare(strict_types=1);

namespace AccessControl\Tests\Fixtures;

use AccessControl\Attribute\AccessPolicy;

/**
 * A command that declares its own policy and takes what it runs from its parent.
 */
#[AccessPolicy('ROLE_SUPER_ADMIN', message: 'Nope.')]
final class InheritingInvokable extends PlainInvokable
{
}
