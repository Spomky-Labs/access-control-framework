<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Functional;

use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpKernel\KernelInterface;
use function array_keys;

/**
 * What an application puts around a service of Security, or in its place, keeps having its say once
 * the bundle is installed.
 *
 * Every case asks the same pages with and without the bundle, and what the application adds always
 * answers the opposite of what the voters say, so an answer that did not go through it shows.
 */
final class CustomisedSecurityTest extends WebTestCase
{
    /**
     * @var array{decorators?: array<string, class-string>, replacements?: array<string, class-string>, decisionManager?: array<mixed>, withALateRule?: bool, debug?: bool}
     */
    private static array $customisation = [];

    private static bool $withAccessControl = false;

    protected static function createKernel(array $options = []): KernelInterface
    {
        return new CustomisedSecurityKernel(self::$withAccessControl, ...self::$customisation);
    }

    /**
     * @return iterable<string, array{0: array<string, mixed>, 1: array<string, int|string>}>
     */
    public static function provideCustomisations(): iterable
    {
        $untouched = [
            '/held-role' => 200,
            '/missing-role' => 403,
            '/state' => 200,
            '/template' => 'granted denied',
            '/page/member' => 200,
            '/page/admin' => 403,
        ];
        $closed = [
            '/held-role' => 403,
            '/missing-role' => 403,
            '/state' => 403,
            '/template' => 'denied denied',
            '/page/member' => 403,
        ];
        $open = [
            '/held-role' => 200,
            '/missing-role' => 200,
            '/template' => 'granted granted',
            '/page/admin' => 200,
        ];

        yield 'nothing' => [[], $untouched];
        yield 'nothing, in debug' => [[
            'debug' => true,
        ], $untouched];
        yield 'a decision manager around the one of Security' => [[
            'decorators' => [
                'security.access.decision_manager' => AlwaysDenyingDecisionManager::class,
            ],
        ], $closed];
        yield 'a decision manager around the one of Security, in debug' => [[
            'decorators' => [
                'security.access.decision_manager' => AlwaysDenyingDecisionManager::class,
            ],
            'debug' => true,
        ], $closed];
        yield 'a decision manager named in security.yaml that refuses' => [[
            'decisionManager' => [
                'service' => AlwaysDenyingDecisionManager::class,
            ],
        ], $closed];
        yield 'a decision manager named in security.yaml that grants' => [[
            'decisionManager' => [
                'service' => AlwaysGrantingDecisionManager::class,
            ],
        ], $open];
        yield 'an authorization checker around the one of Security' => [[
            'decorators' => [
                'security.authorization_checker' => AlwaysDenyingAuthorizationChecker::class,
            ],
        ], [
            '/held-role' => 403,
            '/template' => 'denied denied',
            '/page/member' => 200,
        ]];
        yield 'an authorization checker in the place of the one of Security' => [[
            'replacements' => [
                'security.authorization_checker' => AlwaysDenyingAuthorizationChecker::class,
            ],
        ], [
            '/held-role' => 403,
            '/template' => 'denied denied',
            '/page/member' => 200,
        ]];
        yield 'an access map around the one of Security' => [[
            'decorators' => [
                'security.access_map' => DynamicAccessMap::class,
            ],
        ], [
            '/page/dynamic' => 403,
            '/page/member' => 200,
            '/page/admin' => 403,
        ]];
        yield 'rules added while the container is built' => [[
            'withALateRule' => true,
        ], [
            '/page/late' => 403,
            '/page/channel' => 301,
            '/page/member' => 200,
        ]];
        yield 'a voter around the one of Security' => [[
            'decorators' => [
                'security.access.authenticated_voter' => AlwaysDenyingVoter::class,
            ],
        ], [
            '/state' => 403,
            '/held-role' => 200,
        ]];
        yield 'a voter in the place of the one of Security' => [[
            'replacements' => [
                'security.access.simple_role_voter' => AlwaysDenyingVoter::class,
            ],
        ], [
            '/held-role' => 403,
            '/template' => 'denied denied',
            '/page/member' => 403,
        ]];
    }

    /**
     * @param array<string, mixed>      $customisation
     * @param array<string, int|string> $expected
     */
    #[DataProvider('provideCustomisations')]
    public function testInstallingTheBundleDoesNotChangeTheAnswers(array $customisation, array $expected)
    {
        self::$customisation = $customisation;

        static::assertSame($expected, $this->answersTo(array_keys($expected), false), 'Security did not answer what this test assumes.');
        static::assertSame($expected, $this->answersTo(array_keys($expected), true), 'Installing the bundle changed the answers.');
    }

    /**
     * The voters of Security are answered by native ones on this side, unless the application changed
     * them: its own then answers here too. The rest is about who answers Security, which leaves the
     * component alone.
     *
     * @return iterable<string, array{0: array<string, mixed>, 1: array<string, int>}>
     */
    public static function provideCustomisationsForTheComponent(): iterable
    {
        yield 'nothing' => [[], [
            '/component/held-role' => 200,
            '/component/state' => 200,
        ]];
        yield 'a voter around the one of Security' => [[
            'decorators' => [
                'security.access.authenticated_voter' => AlwaysDenyingVoter::class,
            ],
        ], [
            '/component/held-role' => 200,
            '/component/state' => 403,
        ]];
        yield 'a voter in the place of the one of Security' => [[
            'replacements' => [
                'security.access.simple_role_voter' => AlwaysDenyingVoter::class,
            ],
        ], [
            '/component/held-role' => 403,
        ]];
        yield 'a decision manager around the one of Security' => [[
            'decorators' => [
                'security.access.decision_manager' => AlwaysDenyingDecisionManager::class,
            ],
        ], [
            '/component/held-role' => 200,
            '/component/state' => 200,
        ]];
    }

    /**
     * @param array<string, mixed> $customisation
     * @param array<string, int>   $expected
     */
    #[DataProvider('provideCustomisationsForTheComponent')]
    public function testAVoterTheApplicationCustomisedAnswersTheComponentToo(array $customisation, array $expected)
    {
        self::$customisation = $customisation;

        static::assertSame($expected, $this->answersTo(array_keys($expected), true));
    }

    /**
     * The status of each page, or what it says when it is the template that asks.
     *
     * @param list<string> $paths
     *
     * @return array<string, int|string>
     */
    private function answersTo(array $paths, bool $withAccessControl): array
    {
        self::$withAccessControl = $withAccessControl;
        static::ensureKernelShutdown();

        $client = static::createClient();
        $answers = [];

        foreach ($paths as $path) {
            $client->request('GET', $path, server: [
                'PHP_AUTH_USER' => 'alice',
                'PHP_AUTH_PW' => 'pa$$word',
            ]);
            $response = $client->getResponse();
            $answers[$path] = $path === '/template' ? $response->getContent() : $response->getStatusCode();
        }

        return $answers;
    }
}
