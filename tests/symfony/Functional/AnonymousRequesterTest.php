<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\KernelInterface;

/**
 * Security hands its voters a NullToken when nobody is logged in, so they are asked and answer. The
 * same visitor has to get the same answer once the component asks the questions.
 *
 * Two settings of security.access_decision_manager show the difference between a voter that refuses
 * and one with nothing to say: allow_if_all_abstain, and the unanimous strategy.
 */
final class AnonymousRequesterTest extends WebTestCase
{
    private static bool $withAccessControl = false;

    /**
     * @var array<mixed>
     */
    private static array $decisionManager = [];

    private static bool $withTheApplicationClosed = false;

    protected static function createKernel(array $options = []): KernelInterface
    {
        return new AnonymousRequesterKernel(self::$withAccessControl, self::$decisionManager, self::$withTheApplicationClosed);
    }

    /**
     * @return iterable<string, array{0: string, 1: array<mixed>, 2: bool, 3: ?string, 4: int}>
     */
    public static function provideRequests(): iterable
    {
        $abstaining = [
            'allow_if_all_abstain' => true,
        ];
        $unanimous = [
            'strategy' => 'unanimous',
        ];

        yield 'an authentication state, by default' => ['/authenticated', [], false, null, 401];
        yield 'an authentication state, granting when all abstain' => ['/authenticated', $abstaining, false, null, 401];
        yield 'a voter of the application, by default' => ['/voted', [], false, null, 401];
        yield 'a voter of the application, granting when all abstain' => ['/voted', $abstaining, false, null, 401];
        yield 'a voter of the application, somebody known' => ['/voted', $abstaining, false, 'alice', 200];
        yield 'a rule, granting when all abstain' => ['/rule', $abstaining, false, null, 401];
        yield 'a rule, somebody known' => ['/rule', $abstaining, false, 'alice', 200];
        yield 'an expression that holds, unanimously' => ['/expression', $unanimous, false, null, 200];
        yield 'an expression that holds and a voter refusing everybody' => ['/expression', $unanimous, true, null, 401];
    }

    /**
     * @param array<mixed> $decisionManager
     */
    #[DataProvider('provideRequests')]
    public function testInstallingTheBundleDoesNotChangeTheAnswer(string $path, array $decisionManager, bool $withTheApplicationClosed, ?string $user, int $expected)
    {
        self::$decisionManager = $decisionManager;
        self::$withTheApplicationClosed = $withTheApplicationClosed;

        static::assertSame($expected, $this->statusOf(false, $path, $user), 'Security did not answer what this test assumes.');
        static::assertSame($expected, $this->statusOf(true, $path, $user), 'Installing the bundle changed the answer.');
    }

    private function statusOf(bool $withAccessControl, string $path, ?string $user): int
    {
        self::$withAccessControl = $withAccessControl;
        static::ensureKernelShutdown();

        $client = static::createClient();
        $client->request('GET', $path, server: $user === null ? [] : [
            'PHP_AUTH_USER' => $user,
            'PHP_AUTH_PW' => 'pa$$word',
        ]);

        return $client->getResponse()
            ->getStatusCode();
    }
}
