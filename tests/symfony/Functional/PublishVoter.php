<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use AccessControl\AccessOutcome;
use AccessControl\AccessRequest;
use AccessControl\VoterInterface;

/**
 * Answers on the article alone, so that only a mapped payload can be granted.
 */
final class PublishVoter implements VoterInterface
{
    public function supportsAttribute(mixed $attribute): bool
    {
        return $attribute === 'PUBLISH';
    }

    public function supportsSubject(mixed $subject): bool
    {
        return true;
    }

    public function vote(AccessRequest $accessRequest): AccessOutcome
    {
        if (! $accessRequest->subject instanceof Article) {
            return AccessOutcome::deny('Only an article can be published.');
        }

        return $accessRequest->subject->title === 'Classified'
            ? AccessOutcome::deny('A classified article stays unpublished.')
            : AccessOutcome::grant('Any other article can be published.');
    }
}
