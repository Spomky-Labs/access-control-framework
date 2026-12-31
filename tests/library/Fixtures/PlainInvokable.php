<?php

declare(strict_types=1);

namespace AccessControl\Tests\Fixtures;

use Symfony\Component\Console\Command\Command;

/**
 * Runs, and declares no policy.
 */
class PlainInvokable
{
    public function __invoke(): int
    {
        return Command::SUCCESS;
    }
}
