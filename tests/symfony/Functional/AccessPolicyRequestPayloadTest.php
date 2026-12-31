<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\KernelInterface;
use function json_encode;
use const JSON_THROW_ON_ERROR;

/**
 * The controller arguments the attributes of the component read are the ones the controller gets.
 *
 * On an invalid payload, a 422 says it was mapped before the policy was asked, and a 403 that the
 * policy came first: a payload is only validated for a requester the policy does not refuse, unless
 * the policy reads it.
 */
final class AccessPolicyRequestPayloadTest extends WebTestCase
{
    /**
     * @var RequestPayloadParityKernel::*
     */
    private static string $shape = RequestPayloadParityKernel::BOTH;

    protected static function createKernel(array $options = []): KernelInterface
    {
        return new RequestPayloadParityKernel(self::$shape);
    }

    /**
     * @return iterable<string, array{0: string, 1: string, 2: int}>
     */
    public static function providePayloads(): iterable
    {
        foreach ([
            'a subject' => 'subject',
            'a nested subject' => 'nested-subject',
            'a condition on the arguments' => 'condition-on-the-arguments',
            'a condition on the args' => 'condition-on-the-args',
        ] as $name => $path) {
            yield $name . ', granted' => ['/policy/' . $path, 'Hello', 200];
            yield $name . ', refused' => ['/policy/' . $path, 'Classified', 403];
            yield $name . ', invalid' => ['/policy/' . $path, '', 422];
        }

        yield 'no argument, invalid' => ['/policy/no-argument', '', 403];
        yield 'a condition on the request, invalid' => ['/policy/condition-on-the-request', '', 403];
    }

    #[DataProvider('providePayloads')]
    public function testThePolicyReadsTheMappedPayload(string $path, string $title, int $expected): void
    {
        static::assertSame($expected, $this->statusOf(RequestPayloadParityKernel::BOTH, $path, $title), 'With SecurityBundle.');
        static::assertSame($expected, $this->statusOf(RequestPayloadParityKernel::ACCESS_CONTROL, $path, $title), 'Without SecurityBundle.');
    }

    /**
     * @param RequestPayloadParityKernel::* $shape
     */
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
