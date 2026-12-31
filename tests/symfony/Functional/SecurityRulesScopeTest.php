<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\KernelInterface;

/**
 * The rules of security.access_control only hold where a firewall enforces them, and installing the
 * bundle does not widen that. The common case is the "dev" firewall of a Symfony application, whose
 * security is off, next to a rule on "^/".
 */
final class SecurityRulesScopeTest extends WebTestCase
{
    private static bool $withAccessControl = false;

    protected static function createKernel(array $options = []): KernelInterface
    {
        return new SecurityRulesScopeKernel(self::$withAccessControl);
    }

    /**
     * @return iterable<string, array{0: string, 1: ?string, 2: int}>
     */
    public static function provideRequests(): iterable
    {
        yield 'in a firewall, held' => ['/app/page', 'alice', 200];
        yield 'in a firewall, refused' => ['/app/page', 'bob', 403];
        yield 'in a firewall, anonymous' => ['/app/page', null, 401];
        yield 'in a firewall, a channel' => ['/app/secure', null, 301];
        yield 'in a firewall whose security is off, anonymous' => ['/assets/app.css', null, 200];
        yield 'in a firewall whose security is off, a channel' => ['/assets/secure', null, 200];
        yield 'outside every firewall, anonymous' => ['/elsewhere/page', null, 200];
        yield 'outside every firewall, a channel' => ['/elsewhere/secure', null, 200];
    }

    #[DataProvider('provideRequests')]
    public function testARuleOfSecurityHoldsWhereItDidBeforeTheBundle(string $path, ?string $user, int $expected)
    {
        static::assertSame($expected, $this->statusOf(false, $path, $user), 'Security did not answer what this test assumes.');
        static::assertSame($expected, $this->statusOf(true, $path, $user), 'Installing the bundle changed the answer.');
    }

    private function statusOf(bool $withAccessControl, string $path, ?string $user): int
    {
        self::$withAccessControl = $withAccessControl;
        static::ensureKernelShutdown();

        $client = static::createClient();
        $client->request('GET', 'http://localhost' . $path, server: $user === null ? [] : [
            'PHP_AUTH_USER' => $user,
            'PHP_AUTH_PW' => 'pa$$word',
        ]);

        return $client->getResponse()
            ->getStatusCode();
    }
}
