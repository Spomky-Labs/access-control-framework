<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use AccessControl\AccessOutcome;
use AccessControl\AccessRequest;
use AccessControl\VoterInterface;

/**
 * What GrantingEverythingVoter becomes once an application has moved to the component's contract.
 */
final class GrantingEverythingAccessControlVoter implements VoterInterface
{
    public function supportsAttribute(mixed $attribute): bool
    {
        return true;
    }

    public function supportsSubject(mixed $subject): bool
    {
        return true;
    }

    public function vote(AccessRequest $accessRequest): AccessOutcome
    {
        return AccessOutcome::grant('Granting everything.');
    }
}
