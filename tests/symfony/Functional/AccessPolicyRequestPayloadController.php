<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use AccessControl\Attribute\AccessPolicy;
use AccessControl\Attribute\All;
use AccessControl\Attribute\Argument;
use AccessControl\Attribute\When;
use Symfony\Component\ExpressionLanguage\Expression;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\MapRequestPayload;

/**
 * The attributes of the component on controllers whose argument is mapped from the request payload.
 */
final class AccessPolicyRequestPayloadController
{
    #[AccessPolicy('PUBLISH', new Argument('article'))]
    public function subject(#[MapRequestPayload] Article $article): Response
    {
        return new Response($article->title);
    }

    #[All([new AccessPolicy('ROLE_USER'), new AccessPolicy('PUBLISH', new Argument('article'))])]
    public function nestedSubject(#[MapRequestPayload] Article $article): Response
    {
        return new Response($article->title);
    }

    #[When(new Expression('arguments["article"].title == "Classified"'), [new AccessPolicy('ROLE_ADMIN')])]
    public function conditionOnTheArguments(#[MapRequestPayload] Article $article): Response
    {
        return new Response($article->title);
    }

    #[When(new Expression('args[0].title == "Classified"'), [new AccessPolicy('ROLE_ADMIN')])]
    public function conditionOnTheArgs(#[MapRequestPayload] Article $article): Response
    {
        return new Response($article->title);
    }

    #[AccessPolicy('ROLE_ADMIN')]
    public function noArgument(#[MapRequestPayload] Article $article): Response
    {
        return new Response($article->title);
    }

    #[When(new Expression('request.isMethod("POST")'), [new AccessPolicy('ROLE_ADMIN')])]
    public function conditionOnTheRequest(#[MapRequestPayload] Article $article): Response
    {
        return new Response($article->title);
    }
}
