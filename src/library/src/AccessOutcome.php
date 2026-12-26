<?php

declare(strict_types=1);

namespace AccessControl;

/**
 * What a voter or a policy answered, and why.
 *
 * The factories take one reason, which is what nearly every voter gives. Several reasons, or data for the combining
 * algorithm, go through the constructor: a voter bridged from Security hands over each reason it added and its
 * Vote::$extraData that way, so that neither is lost at the boundary.
 */
final readonly class AccessOutcome
{
    /**
     * @param list<string>         $reasons   each reason on its own, in the order it was given
     * @param array<string, mixed> $extraData what the voter hands the combining algorithm, as Security's Vote::$extraData
     */
    public function __construct(
        public DecisionVote $decision,
        public array $reasons = [],
        public int|float $weight = 1,
        public array $extraData = [],
    ) {
    }

    public static function grant(?string $reason = null, int|float $weight = 1): self
    {
        return new self(DecisionVote::ACCESS_GRANTED, self::reasonsOf($reason), $weight);
    }

    public static function deny(?string $reason = null, int|float $weight = 1): self
    {
        return new self(DecisionVote::ACCESS_DENIED, self::reasonsOf($reason), $weight);
    }

    public static function abstain(?string $reason = null, int|float $weight = 1): self
    {
        return new self(DecisionVote::ACCESS_ABSTAIN, self::reasonsOf($reason), $weight);
    }

    /**
     * @return list<string>
     */
    private static function reasonsOf(?string $reason): array
    {
        return $reason === null ? [] : [$reason];
    }
}
