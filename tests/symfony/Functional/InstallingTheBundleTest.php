<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use function method_exists;

/**
 * What is asked to Security is answered by Security, so an application gets the same answers once
 * the bundle is installed, whatever Security can be asked and the component cannot.
 */
final class InstallingTheBundleTest extends WebTestCase
{
    /**
     * @var array{0: bool, 1: array<mixed>, 2: list<bool>, 3: list<bool>}
     */
    private static array $arguments = [false, [], [], []];

    protected static function createKernel(array $options = []): KernelInterface
    {
        return new InstallingTheBundleKernel(...self::$arguments);
    }

    /**
     * @return iterable<string, array{0: string, 1: int}>
     */
    public static function provideQuestions(): iterable
    {
        yield 'a rule that names PUBLIC_ACCESS and a role' => ['/rule/public-or-a-role', 403];
        yield 'a rule that names PUBLIC_ACCESS and a condition' => ['/rule/public-under-a-condition', 403];
        yield 'a closure written for Security' => ['/closure', 200];
        yield 'an expression function of the application' => ['/expression-function', 200];
    }

    #[DataProvider('provideQuestions')]
    public function testAQuestionAskedToSecurityHasTheSameAnswer(string $path, int $expected)
    {
        static::assertSame($expected, $this->statusOf($path, false), 'Security did not answer what this test assumes.');
        static::assertSame($expected, $this->statusOf($path, true), 'Installing the bundle changed the answer.');
    }

    /**
     * The password sent with every request is no proof of a recent authentication. A state nobody
     * answered would be granted here, so the refusal is Security's.
     */
    public function testAnAuthenticationStateTheComponentDoesNotKnowHasTheSameAnswer()
    {
        if (! method_exists(AuthenticationTrustResolver::class, 'isAuthenticatedRecently')) {
            static::markTestSkipped('The installed Security does not know IS_AUTHENTICATED_RECENTLY.');
        }

        $decisionManager = [
            'allow_if_all_abstain' => true,
        ];

        static::assertSame(403, $this->statusOf('/recently', false, $decisionManager), 'Security did not answer what this test assumes.');
        static::assertSame(403, $this->statusOf('/recently', true, $decisionManager), 'Installing the bundle changed the answer.');
    }

    /**
     * An application moves its voters one at a time, while #[IsGranted] stays on its controllers.
     *
     * @return iterable<string, array{0: array<mixed>, 1: list<bool>, 2: list<bool>, 3: list<bool>, 4: int}>
     */
    public static function provideMovedVoters(): iterable
    {
        yield 'one that grants' => [[], [true], [], [true], 200];
        yield 'one that refuses what another grants' => [[
            'strategy' => 'unanimous',
        ], [true, false], [true], [false], 403];
        yield 'one that grants what another refuses' => [[], [false, true], [false], [true], 200];
        yield 'one that refuses, everybody else having nothing to say' => [[
            'allow_if_all_abstain' => true,
        ], [false], [], [false], 403];
    }

    /**
     * @param array<mixed> $decisionManager
     * @param list<bool>   $before the voters written for Security before the move
     * @param list<bool>   $left   those that are left after it
     * @param list<bool>   $moved  those written for the component from then on
     */
    #[DataProvider('provideMovedVoters')]
    public function testAVoterMovedToTheComponentKeepsItsSayInSecurity(array $decisionManager, array $before, array $left, array $moved, int $expected)
    {
        static::assertSame($expected, $this->statusOf('/thing', false, $decisionManager, $before), 'Security did not answer what this test assumes.');
        static::assertSame($expected, $this->statusOf('/thing', true, $decisionManager, $left, $moved), 'Moving the voter changed the answer.');
    }

    /**
     * @param array<mixed> $decisionManager
     * @param list<bool>   $votersOfSecurity
     * @param list<bool>   $votersOfTheComponent
     */
    private function statusOf(string $path, bool $withAccessControl, array $decisionManager = [], array $votersOfSecurity = [], array $votersOfTheComponent = []): int
    {
        self::$arguments = [$withAccessControl, $decisionManager, $votersOfSecurity, $votersOfTheComponent];
        self::ensureKernelShutdown();

        $client = static::createClient();
        $client->request('GET', $path, server: [
            'PHP_AUTH_USER' => 'alice',
            'PHP_AUTH_PW' => 'pa$$word',
        ]);

        return $client->getResponse()
            ->getStatusCode();
    }
}
