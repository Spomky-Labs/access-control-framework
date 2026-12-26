<?php

declare(strict_types=1);

namespace AccessControl\Tests\Fixtures;

use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Security's attribute with a status code, each method refusing a requester who only holds ROLE_ADMIN.
 */
class StatusCodeController
{
    #[IsGranted('ROLE_SUPER_ADMIN', statusCode: 404)]
    public function notFound(): void
    {
    }

    #[IsGranted('ROLE_SUPER_ADMIN', statusCode: 403)]
    public function forbidden(): void
    {
    }

    #[IsGranted('ROLE_SUPER_ADMIN', message: 'Gone for good.', statusCode: 410, exceptionCode: 7)]
    public function goneWithAMessageAndACode(): void
    {
    }

    #[IsGranted('ROLE_SUPER_ADMIN', statusCode: 418)]
    public function aStatusWithoutItsOwnClass(): void
    {
    }

    #[IsGranted('ROLE_ADMIN', statusCode: 404)]
    public function granted(): void
    {
    }
}
