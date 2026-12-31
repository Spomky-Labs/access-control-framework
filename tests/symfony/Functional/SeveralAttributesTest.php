<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Security\Core\Authorization\Strategy\UnanimousStrategy;

/**
 * A rule of security.access_control that names several attributes gives the same answer once the
 * bundle is installed, whatever the algorithm that combines the votes.
 *
 * Security asks "unanimous" about each attribute, so that a single one denied refuses. Any other
 * algorithm sees each voter once: it grants as soon as one attribute does, and it is in its place
 * among the voters, not in that of the attribute it answered.
 */
final class SeveralAttributesTest extends WebTestCase
{
    private static bool $withAccessControl = false;

    /**
     * @var array<string, mixed>
     */
    private static array $rule = [];

    /**
     * @var array<mixed>
     */
    private static array $decisionManager = [];

    protected static function createKernel(array $options = []): KernelInterface
    {
        return new SeveralAttributesKernel(self::$withAccessControl, self::$rule, self::$decisionManager);
    }

    /**
     * @return iterable<string, array{0: array<string, mixed>, 1: array<mixed>, 2: int}>
     */
    public static function provideRules(): iterable
    {
        $oneRoleOfTwo = [
            'roles' => ['ROLE_ADMIN', 'ROLE_USER'],
        ];
        $expression = [
            'roles' => ['ROLE_ADMIN'],
            'allow_if' => 'true',
        ];
        $twoVoters = [
            'roles' => ['THING', 'ROLE_ADMIN'],
        ];
        $nobodyAnswersOne = [
            'roles' => ['ROLE_ADMIN', 'NOBODY_ANSWERS_THIS'],
        ];
        $nobodyAnswersAny = [
            'roles' => ['NOBODY_ANSWERS_THIS', 'NOR_THIS'],
        ];

        yield 'affirmative, one role of two' => [$oneRoleOfTwo, self::strategy('affirmative'), 200];
        yield 'affirmative, an expression' => [$expression, self::strategy('affirmative'), 200];
        yield 'affirmative, nobody answers one' => [$nobodyAnswersOne, self::strategy('affirmative'), 403];

        yield 'unanimous, one role of two' => [$oneRoleOfTwo, self::strategy('unanimous'), 403];
        yield 'unanimous, both roles' => [[
            'roles' => ['ROLE_USER', 'IS_AUTHENTICATED_FULLY'],
        ], self::strategy('unanimous'), 200];
        yield 'unanimous, an expression' => [$expression, self::strategy('unanimous'), 403];
        yield 'a service that is unanimous, one role of two' => [$oneRoleOfTwo, [
            'strategy_service' => UnanimousStrategy::class,
        ], 403];

        yield 'consensus, one role of two' => [$oneRoleOfTwo, self::strategy('consensus') + [
            'allow_if_equal_granted_denied' => false,
        ], 200];
        yield 'consensus, a tie granted' => [$twoVoters, self::strategy('consensus'), 200];
        yield 'consensus, a tie refused' => [$twoVoters, self::strategy('consensus') + [
            'allow_if_equal_granted_denied' => false,
        ], 403];

        yield 'priority, the first voter denies' => [$twoVoters, self::strategy('priority'), 403];
        yield 'priority, one role of two' => [$oneRoleOfTwo, self::strategy('priority'), 200];

        yield 'an algorithm of the application' => [$oneRoleOfTwo, [
            'strategy_service' => AlwaysDenyingStrategy::class,
        ], 403];

        foreach (['affirmative', 'unanimous', 'consensus', 'priority'] as $strategy) {
            $allowing = self::strategy($strategy) + [
                'allow_if_all_abstain' => true,
            ];

            yield $strategy . ', allowing when nobody answers, one denied' => [$nobodyAnswersOne, $allowing, 403];
            yield $strategy . ', allowing when nobody answers, none answered' => [$nobodyAnswersAny, $allowing, 200];
        }
    }

    /**
     * @param array<string, mixed> $rule
     * @param array<mixed>         $decisionManager
     */
    #[DataProvider('provideRules')]
    public function testARuleWithSeveralAttributesAnswersAlike(array $rule, array $decisionManager, int $expected)
    {
        $security = $this->statusOf('/page', false, $rule, $decisionManager);
        $both = $this->statusOf('/page', true, $rule, $decisionManager);

        static::assertSame($expected, $security, 'Security did not answer what this test assumes.');
        static::assertSame($security, $both, 'Installing the bundle changed the answer.');
    }

    /**
     * The firewall asks this way when it keeps the rules, which it does as soon as the application
     * put something around the listener that enforces them.
     *
     * @param array<string, mixed> $rule
     * @param array<mixed>         $decisionManager
     */
    #[DataProvider('provideRules')]
    public function testTheDecisionManagerAskedAboutSeveralAttributesAnswersAlike(array $rule, array $decisionManager, int $expected)
    {
        $security = $this->statusOf('/ask', false, $rule, $decisionManager);
        $both = $this->statusOf('/ask', true, $rule, $decisionManager);

        static::assertSame($expected, $security, 'Security did not answer what this test assumes.');
        static::assertSame($security, $both, 'Installing the bundle changed the answer.');
    }

    /**
     * @return array<string, mixed>
     */
    private static function strategy(string $name): array
    {
        return [
            'strategy' => $name,
        ];
    }

    /**
     * @param array<string, mixed> $rule
     * @param array<mixed>         $decisionManager
     */
    private function statusOf(string $path, bool $withAccessControl, array $rule, array $decisionManager): int
    {
        self::$withAccessControl = $withAccessControl;
        self::$rule = $rule;
        self::$decisionManager = $decisionManager;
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
