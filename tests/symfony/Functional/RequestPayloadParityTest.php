<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use ReflectionMethod;
use ReflectionParameter;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Security\Http\EventListener\IsGrantedAttributeListener;
use function array_any;
use function json_encode;
use const JSON_THROW_ON_ERROR;

/**
 * The voters refuse anything but an article, so a 200 says they were given the mapped payload. On
 * an invalid payload, a 422 says it was validated before the vote, and a 403 that the vote came
 * first.
 */
final class RequestPayloadParityTest extends WebTestCase
{
    private static string $shape = RequestPayloadParityKernel::SECURITY;

    protected function setUp(): void
    {
        if (! array_any(new ReflectionMethod(IsGrantedAttributeListener::class, '__construct')->getParameters(), static fn (ReflectionParameter $parameter): bool => $parameter->name === 'mapRequestPayload')) {
            static::markTestSkipped('The installed Security does not map the request payload before #[IsGranted].');
        }
    }

    protected static function createKernel(array $options = []): KernelInterface
    {
        return new RequestPayloadParityKernel(self::$shape);
    }

    /**
     * @return iterable<string, array{0: string, 1: string, 2: int}>
     */
    public static function providePayloads(): iterable
    {
        yield 'a subject named after the argument, granted' => ['/subject-named-after-the-argument', 'Hello', 200];
        yield 'a subject named after the argument, refused' => ['/subject-named-after-the-argument', 'Classified', 403];
        yield 'a subject named after the argument, invalid' => ['/subject-named-after-the-argument', '', 422];
        yield 'a subject given as an expression, granted' => ['/subject-from-an-expression', 'Hello', 200];
        yield 'a subject given as an expression, refused' => ['/subject-from-an-expression', 'Classified', 403];
        yield 'a subject given as an expression, invalid' => ['/subject-from-an-expression', '', 422];
        yield 'no subject, invalid' => ['/no-subject', '', 403];
    }

    #[DataProvider('providePayloads')]
    public function testTheThreeShapesAnswerAlike(string $path, string $title, int $expected): void
    {
        $security = $this->statusOf(RequestPayloadParityKernel::SECURITY, $path, $title);
        $both = $this->statusOf(RequestPayloadParityKernel::BOTH, $path, $title);
        $alone = $this->statusOf(RequestPayloadParityKernel::ACCESS_CONTROL, $path, $title);

        static::assertSame($expected, $security, 'Security did not answer what this test assumes.');
        static::assertSame($security, $both, 'Installing the bundle changed the answer.');
        static::assertSame($security, $alone, 'The component alone does not answer like Security.');
    }

    private function statusOf(string $shape, string $path, string $title): int
    {
        self::$shape = $shape;
        self::ensureKernelShutdown();

        $client = static::createClient();
        $client->request('POST', $path, server: [
            'CONTENT_TYPE' => 'application/json',
            'PHP_AUTH_USER' => 'alice',
            'PHP_AUTH_PW' => 'pa$$word',
            'HTTP_X_ROLES' => 'ROLE_USER',
        ], content: json_encode([
            'title' => $title,
        ], JSON_THROW_ON_ERROR));

        return $client->getResponse()
            ->getStatusCode();
    }
}
