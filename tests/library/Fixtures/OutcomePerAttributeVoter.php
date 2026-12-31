<?php

declare(strict_types=1);

namespace AccessControl\Tests\Fixtures;

use AccessControl\AccessOutcome;
use AccessControl\AccessRequest;
use AccessControl\VoterInterface;
use function is_string;

/**
 * Answers what it was given for each attribute, and has nothing to say about any other.
 */
final class OutcomePerAttributeVoter implements VoterInterface
{
    /**
     * @var list<AccessRequest>
     */
    public array $requests = [];

    /**
     * @param array<string, AccessOutcome> $outcomes
     */
    public function __construct(
        private readonly array $outcomes,
    ) {
    }

    public function supportsAttribute(mixed $attribute): bool
    {
        return is_string($attribute) && isset($this->outcomes[$attribute]);
    }

    public function supportsSubject(mixed $subject): bool
    {
        return true;
    }

    public function vote(AccessRequest $accessRequest): AccessOutcome
    {
        $this->requests[] = $accessRequest;

        return $this->outcomes[$accessRequest->attribute];
    }
}
