<?php

declare(strict_types=1);

namespace AccessControl\Tests\Listener;

use AccessControl\Attribute\AccessPolicy;
use AccessControl\Attribute\AccessPolicyInterface;
use AccessControl\Attribute\All;
use AccessControl\Attribute\Argument;
use AccessControl\Attribute\AtLeastOneOf;
use AccessControl\Attribute\When;
use AccessControl\ExpressionLanguage;
use AccessControl\Listener\UnmappedArguments;
use AccessControl\Tests\Fixtures\Not;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use stdClass;
use Symfony\Component\ExpressionLanguage\Expression;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\MapQueryString;
use Symfony\Component\HttpKernel\Attribute\MapRequestPayload;
use Symfony\Component\HttpKernel\Attribute\MapUploadedFile;
use Symfony\Component\HttpKernel\Event\ControllerArgumentsEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

final class UnmappedArgumentsTest extends TestCase
{
    /**
     * @return iterable<string, array{0: AccessPolicyInterface}>
     */
    public static function providePoliciesThatReadThePayload(): iterable
    {
        yield 'the subject' => [new AccessPolicy('EDIT', new Argument('payload'))];
        yield 'one of several subjects' => [new AccessPolicy('EDIT', [
            'slug' => new Argument('slug'),
            'payload' => new Argument('payload'),
        ])];
        yield 'the attribute' => [new AccessPolicy(new Argument('payload'))];
        yield 'an expression on the environment' => [new AccessPolicy(new Expression('environment.get("args")[1].draft'))];
        yield 'a closure' => [new AccessPolicy(static fn (): bool => true)];
        yield 'a condition on the arguments' => [new When(new Expression('arguments["payload"].draft'), [])];
        yield 'a condition on the args' => [new When(new Expression('args[1].draft'), [])];
        yield 'under a condition that does not' => [new When(new Expression('request.isMethod("POST")'), [new AccessPolicy('EDIT', new Argument('payload'))])];
        yield 'nested in a conjunction' => [new All([new AccessPolicy('ROLE_USER'), new AccessPolicy('EDIT', new Argument('payload'))])];
        yield 'nested in a disjunction' => [new AtLeastOneOf([new AccessPolicy('ROLE_USER'), new AccessPolicy('EDIT', new Argument('payload'))])];
        yield 'a policy of the application' => [new Not([new AccessPolicy('ROLE_USER')])];
    }

    #[DataProvider('providePoliciesThatReadThePayload')]
    public function testAPolicyThatReadsThePayloadIsRecognised(AccessPolicyInterface $accessPolicy): void
    {
        static::assertTrue(new UnmappedArguments($this->event(new MapRequestPayload()), new ExpressionLanguage())->areReadBy($accessPolicy));
    }

    /**
     * @return iterable<string, array{0: AccessPolicyInterface}>
     */
    public static function providePoliciesThatDoNotReadThePayload(): iterable
    {
        yield 'no subject' => [new AccessPolicy('ROLE_USER')];
        yield 'another argument' => [new AccessPolicy('EDIT', new Argument('slug'))];
        yield 'an argument that holds a list' => [new AccessPolicy('EDIT', new Argument('tags'))];
        yield 'several subjects' => [new AccessPolicy('EDIT', [
            'slug' => new Argument('slug'),
            'tags' => new Argument('tags'),
        ])];
        yield 'an expression on the requester' => [new AccessPolicy(new Expression('is_granted("ROLE_USER") and user !== null'))];
        yield 'a condition on the request' => [new When(new Expression('request.isMethod("POST")'), [new AccessPolicy('ROLE_USER')])];
        yield 'a condition on the requester' => [new When(new Expression('requester === null'), [new AccessPolicy('ROLE_USER')])];
        yield 'a conjunction' => [new All([new AccessPolicy('ROLE_USER'), new AccessPolicy('EDIT', new Argument('slug'))])];
        yield 'a disjunction' => [new AtLeastOneOf([new AccessPolicy('ROLE_USER'), new AccessPolicy('EDIT', new Argument('slug'))])];
    }

    #[DataProvider('providePoliciesThatDoNotReadThePayload')]
    public function testAPolicyThatDoesNotReadThePayloadIsAskedFirst(AccessPolicyInterface $accessPolicy): void
    {
        static::assertFalse(new UnmappedArguments($this->event(new MapRequestPayload()), new ExpressionLanguage())->areReadBy($accessPolicy));
    }

    /**
     * @return iterable<string, array{0: object}>
     */
    public static function provideMappingAttributes(): iterable
    {
        yield 'the request payload' => [new MapRequestPayload()];
        yield 'the query string' => [new MapQueryString()];
        yield 'an uploaded file' => [new MapUploadedFile()];
    }

    #[DataProvider('provideMappingAttributes')]
    public function testEveryMappingAttributeIsRecognised(object $attribute): void
    {
        static::assertTrue(new UnmappedArguments($this->event($attribute))->areReadBy(new AccessPolicy('EDIT', new Argument('payload'))));
    }

    #[DataProvider('providePoliciesThatReadThePayload')]
    public function testNothingIsUnmappedOnceThePayloadIsMapped(AccessPolicyInterface $accessPolicy): void
    {
        static::assertFalse(new UnmappedArguments($this->event(new stdClass()), new ExpressionLanguage())->areReadBy($accessPolicy));
    }

    /**
     * Without the component that reads it, an expression cannot be said not to name an argument.
     */
    public function testAnExpressionNobodyCanReadIsSaidToReadThePayload(): void
    {
        $accessPolicy = new When(new Expression('request.isMethod("POST")'), [new AccessPolicy('ROLE_USER')]);

        static::assertTrue(new UnmappedArguments($this->event(new MapRequestPayload()))->areReadBy($accessPolicy));
    }

    private function event(object $payload): ControllerArgumentsEvent
    {
        return new ControllerArgumentsEvent(
            static::createStub(HttpKernelInterface::class),
            static fn (string $slug, mixed $payload, array $tags): Response => new Response($slug),
            ['a-slug', $payload, ['a-tag']],
            new Request(),
            null,
        );
    }
}
