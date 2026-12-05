<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use Symfony\Component\ExpressionLanguage\Expression;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\MapRequestPayload;
use Symfony\Component\Security\Http\Attribute\IsGranted;

final class RequestPayloadParityController
{
    #[IsGranted('PUBLISH', subject: 'article')]
    public function subjectNamedAfterTheArgument(#[MapRequestPayload] Article $article): Response
    {
        return new Response($article->title);
    }

    #[IsGranted('PUBLISH', subject: new Expression('args["article"]'))]
    public function subjectFromAnExpression(#[MapRequestPayload] Article $article): Response
    {
        return new Response($article->title);
    }

    #[IsGranted('PUBLISH')]
    public function noSubject(#[MapRequestPayload] Article $article): Response
    {
        return new Response($article->title);
    }
}
