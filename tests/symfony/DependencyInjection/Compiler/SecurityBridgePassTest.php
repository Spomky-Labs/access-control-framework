<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\DependencyInjection\Compiler;

use AccessControl\AccessRequest;
use AccessControl\Bridge\Security\AuthorizationCheckerAdapter;
use AccessControl\Bridge\Security\RoleHierarchyAdapter;
use AccessControl\Bridge\Security\StrategyAdapter;
use AccessControl\Bridge\Security\VoterAdapter;
use AccessControl\Bundle\DependencyInjection\Compiler\SecurityBridgePass;
use AccessControl\Bundle\Http\SecurityAccessRuleMap;
use AccessControl\Bundle\Twig\SecurityExtensionWithoutAuthorization;
use AccessControl\DecisionVote;
use AccessControl\Strategy\MajorityStrategy;
use AccessControl\Tests\Bundle\Functional\AlwaysDenyingStrategy;
use AccessControl\Tests\Fixtures\DefaultPrioritySecurityVoter;
use AccessControl\Tests\Fixtures\FirstSecurityVoter;
use AccessControl\Tests\Fixtures\LastSecurityVoter;
use AccessControl\Tests\Fixtures\SecurityPostVoter;
use AccessControl\Voter\Expression\ExpressionVoter;
use AccessControl\Voter\RBAC\RoleHierarchy;
use AccessControl\Voter\RBAC\RoleVoter;
use Closure;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Bridge\Twig\Extension\SecurityExtension;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\Argument\IteratorArgument;
use Symfony\Component\DependencyInjection\Argument\TaggedIteratorArgument;
use Symfony\Component\DependencyInjection\Compiler\PriorityTaggedServiceTrait;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException;
use Symfony\Component\DependencyInjection\Loader\PhpFileLoader;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authorization\Strategy\AffirmativeStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\ConsensusStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\PriorityStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\UnanimousStrategy;
use Symfony\Component\Security\Core\Role\RoleHierarchy as SecurityRoleHierarchy;
use Symfony\Component\Security\Http\Firewall\AccessListener;
use Symfony\Component\Security\Http\Firewall\ChannelListener;
use function array_map;
use function dirname;

final class SecurityBridgePassTest extends TestCase
{
    private const array SECURITY_OWN_VOTERS = [
        'security.access.simple_role_voter',
        'security.access.role_hierarchy_voter',
        'security.access.authenticated_voter',
        'security.access.expression_voter',
        'security.access.closure_voter',
    ];

    /**
     * The trust resolver is an authentication concern and stays Security's, so the bridge fills it
     * in on the expression voter.
     */
    public function testTheTrustResolverIsHandedOver()
    {
        $container = $this->containerWithAccessControl();

        new SecurityBridgePass()
            ->process($container);

        static::assertEquals(
            new Reference('security.authentication.trust_resolver'),
            $container->getDefinition('access_control.voter.expression')
                ->getArgument(2),
        );
    }

    /**
     * The two stacks each held a hierarchy built from the same security.role_hierarchy
     * configuration. One object serves both through the adapter, and an application that replaced
     * security.role_hierarchy is honoured by the component too.
     *
     * The adapter goes this way round and not the other: the component's implementation does not
     * implement Security's interface, so putting it behind security.role_hierarchy would break
     * every application typed against that interface.
     */
    public function testTheRoleHierarchyIsSharedWithSecurity()
    {
        $container = $this->containerWithAccessControl();
        $container->register('security.role_hierarchy', SecurityRoleHierarchy::class)->setArguments([[]]);

        new SecurityBridgePass()
            ->process($container);

        static::assertSame('access_control.role_hierarchy.security', (string) $container->getAlias('access_control.role_hierarchy'));
        static::assertSame(RoleHierarchyAdapter::class, $container->getDefinition('access_control.role_hierarchy.security')->getClass());
        static::assertEquals(
            new Reference('security.role_hierarchy'),
            $container->getDefinition('access_control.role_hierarchy.security')
                ->getArgument(0),
        );
        static::assertEquals(
            new Reference('access_control.role_hierarchy'),
            $container->getDefinition('access_control.voter.role')
                ->getArgument(0),
        );
        static::assertEquals(
            new Reference('access_control.role_hierarchy'),
            $container->getDefinition('access_control.voter.expression')
                ->getArgument(3),
        );
    }

    /**
     * @return iterable<string, array{0: string, 1: string, 2: string}>
     */
    public static function provideStrategies(): iterable
    {
        yield 'affirmative' => [AffirmativeStrategy::class, 'permit_overrides', 'affirmative'];
        yield 'unanimous' => [UnanimousStrategy::class, 'deny_overrides', 'unanimous'];
        yield 'consensus' => [ConsensusStrategy::class, 'majority', 'consensus'];
        yield 'priority' => [PriorityStrategy::class, 'first_applicable', 'priority'];
    }

    /**
     * The four algorithms carry different names on each side, so the correspondence has to be
     * written down somewhere. Read from the definition SecurityExtension built, never from the
     * configuration, which this bundle's extension is not allowed to see.
     *
     * Two consumers owe the developer the word they wrote rather than only the one this component
     * uses: the panel, and access_decision() in a template, which reads it off the decision itself.
     */
    #[DataProvider('provideStrategies')]
    public function testTheChosenAlgorithmIsCarriedOver(string $securityStrategy, string $expected, string $securityName)
    {
        $container = $this->containerWithAccessControl();
        $container->setParameter('.access_control.default_strategy_alias', null);
        $container->getDefinition('security.access.decision_manager')
            ->setArguments([[], new Definition($securityStrategy, [false])]);

        new SecurityBridgePass()
            ->process($container);

        static::assertSame($expected, $container->getParameter('access_control.default_strategy'));

        static::assertSame($securityName, $container->getParameter('.access_control.default_strategy_alias'));
        static::assertSame($securityName, $container->getDefinition('access_control.access_decision_manager')->getArgument(3));
    }

    public function testTheEqualityRuleOfConsensusIsCarriedOver()
    {
        $container = $this->containerWithAccessControl();
        $container->getDefinition('security.access.decision_manager')
            ->setArguments([[], new Definition(ConsensusStrategy::class, [false, false])]);

        new SecurityBridgePass()
            ->process($container);

        static::assertFalse($container->getDefinition('access_control.strategy.majority')->getArgument(0));
    }

    /**
     * An application may name a combining algorithm of its own, which the bridge wraps rather than
     * replaces, exactly as it wraps the voters.
     *
     * What a template reads is then the algorithm the application named, which is what Security
     * reported too, and not the adapter this bridge wrapped it in.
     */
    public function testAnAlgorithmOfTheApplicationIsWrapped()
    {
        $container = $this->containerWithAccessControl();
        $container->register('app.strategy', AlwaysDenyingStrategy::class);
        $container->getDefinition('security.access.decision_manager')
            ->setArguments([[], new Reference('app.strategy')]);

        new SecurityBridgePass()
            ->process($container);

        static::assertSame('security', $container->getParameter('access_control.default_strategy'));
        static::assertSame(StrategyAdapter::class, $container->getDefinition('access_control.strategy.security')->getClass());
        static::assertEquals(new Reference('app.strategy'), $container->getDefinition('access_control.strategy.security')->getArgument(0));

        static::assertSame(AlwaysDenyingStrategy::class, $container->getDefinition('access_control.access_decision_manager')->getArgument(3));
    }

    /**
     * Carried by every strategy of Security and by the manager here, so it travels from the argument
     * of the one to the parameter of the other. Left behind, it would deny what the application used
     * to grant, which it never asked for either.
     */
    public function testTheAllAbstainRuleIsCarriedOver()
    {
        $container = $this->containerWithAccessControl();
        $container->getDefinition('security.access.decision_manager')
            ->setArguments([[], new Definition(AffirmativeStrategy::class, [true])]);

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->getParameter('access_control.allow_if_all_abstain'));
    }

    /**
     * And saying the opposite on each key is a contradiction, not a precedence.
     */
    public function testTwoAllAbstainRulesAreRefused()
    {
        $container = $this->containerWithAccessControl();
        $container->setParameter('.access_control.all_abstain_configured', true);
        $container->setParameter('access_control.allow_if_all_abstain', false);
        $container->getDefinition('security.access.decision_manager')
            ->setArguments([[], new Definition(AffirmativeStrategy::class, [true])]);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('allow_if_all_abstain');

        new SecurityBridgePass()
            ->process($container);
    }

    /**
     * Naming two different algorithms is a contradiction, not a precedence: whichever the bridge
     * picked, the other half of the configuration would be a lie.
     */
    public function testTwoAlgorithmsNamedAtOnceAreRefused()
    {
        $container = $this->containerWithAccessControl();
        $container->setParameter('.access_control.strategy_configured', true);
        $container->setParameter('access_control.default_strategy', 'majority');
        $container->getDefinition('security.access.decision_manager')
            ->setArguments([[], new Definition(UnanimousStrategy::class, [false])]);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('deny_overrides');

        new SecurityBridgePass()
            ->process($container);
    }

    /**
     * And an application that named one on this bundle's key alone keeps it, Security having said
     * nothing beyond its own default.
     */
    public function testAnAlgorithmNamedOnThisBundlesKeyAloneSurvives()
    {
        $container = $this->containerWithAccessControl();
        $container->setParameter('.access_control.strategy_configured', true);
        $container->setParameter('access_control.default_strategy', 'permit_overrides');
        $container->getDefinition('security.access.decision_manager')
            ->setArguments([[], new Definition(AffirmativeStrategy::class, [false])]);

        new SecurityBridgePass()
            ->process($container);

        static::assertSame('permit_overrides', $container->getParameter('access_control.default_strategy'));
    }

    /**
     * The alias wins, so a hierarchy declared on this component's own key would be built and then
     * never consulted: a configuration that silently does nothing.
     */
    public function testAHierarchyDeclaredOnBothKeysIsRefused()
    {
        $container = $this->containerWithAccessControl();
        $container->register('security.role_hierarchy', SecurityRoleHierarchy::class)->setArguments([[]]);
        $container->setParameter('access_control.role_hierarchy.roles', [
            'ROLE_ADMIN' => ['ROLE_USER'],
        ]);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('has no Security');

        new SecurityBridgePass()
            ->process($container);
    }

    /**
     * And an application without Security keeps the one it declared, which is the only place it can
     * declare it.
     */
    public function testAHierarchyOfItsOwnSurvivesWithoutSecurity()
    {
        $container = $this->containerWithAccessControl();
        $container->setParameter('access_control.role_hierarchy.roles', [
            'ROLE_ADMIN' => ['ROLE_USER'],
        ]);

        new SecurityBridgePass()
            ->process($container);

        static::assertFalse($container->hasAlias('access_control.role_hierarchy'));
    }

    public function testTheComponentKeepsItsOwnHierarchyWithoutSecuritys()
    {
        $container = $this->containerWithAccessControl();

        new SecurityBridgePass()
            ->process($container);

        static::assertFalse($container->hasAlias('access_control.role_hierarchy'));
        static::assertSame(RoleHierarchy::class, $container->getDefinition('access_control.role_hierarchy')->getClass());
    }

    public function testTheBridgeSurvivesAnAbsentExpressionVoter()
    {
        $container = $this->containerWithAccessControl();
        $container->removeDefinition('access_control.voter.expression');

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('access_control.voter.authenticated'));
    }

    /**
     * Registering the bundle is the opt-in, and this is where it takes effect: everything that asks
     * Security for a decision is answered by the component from here on.
     */
    public function testTheDecisionManagerIsPointedAtTheComponent()
    {
        $container = $this->containerWithAccessControl();

        new SecurityBridgePass()
            ->process($container);

        static::assertSame('access_control.access_decision_manager', (string) $container->getAlias('security.access.decision_manager'));
    }

    /**
     * The extension registers the bridge on the strength of SecurityBundle being installed, which
     * is not the same as it being registered. Without a firewall it has to take itself back out,
     * and hand the requester provider back to the one that needs no token storage.
     */
    public function testTheBridgeRemovesItselfWhenSecurityIsNotRegistered()
    {
        $container = $this->containerWithoutSecurity();

        new SecurityBridgePass()
            ->process($container);

        static::assertFalse($container->hasDefinition('access_control.requester_provider.token_storage'));
        static::assertFalse($container->hasDefinition('access_control.access_decision_manager'));
        static::assertFalse($container->hasDefinition('access_control.authorization_checker'));
        static::assertSame('access_control.requester_provider.static', (string) $container->getAlias('access_control.requester_provider'));
    }

    /**
     * PUBLIC_ACCESS is the commonest attribute of an access rule and the voter answers it without
     * any trust resolver, so it survives an application that has no Security at all.
     */
    public function testTheAuthenticatedVoterStaysWithoutSecurity()
    {
        $container = $this->containerWithoutSecurity();

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('access_control.voter.authenticated'));
        static::assertNull($container->getDefinition('access_control.voter.authenticated')->getArgument(0));
    }

    public function testTheTrustResolverReachesTheAuthenticatedVoter()
    {
        $container = $this->containerWithAccessControl();

        new SecurityBridgePass()
            ->process($container);

        static::assertEquals(
            new Reference('security.authentication.trust_resolver'),
            $container->getDefinition('access_control.voter.authenticated')
                ->getArgument(0),
        );
    }

    /**
     * An application without Security that names its own requester provider has said what it wants.
     * Putting the empty one back would leave every requester anonymous, and silently: nothing would
     * fail, roles would simply never be held.
     */
    public function testAnApplicationRequesterProviderIsNotUndone()
    {
        $container = $this->containerWithoutSecurity();
        $container->register('app.requester_provider');
        $container->setAlias('access_control.requester_provider', 'app.requester_provider');

        new SecurityBridgePass()
            ->process($container);

        static::assertSame('app.requester_provider', (string) $container->getAlias('access_control.requester_provider'));
    }

    /**
     * And where this component holds them, it holds the channel too. Stepping aside on the mere
     * existence of the firewall's listener was a silent hole: measured, requires_channel declared on
     * this component's key with SecurityBundle registered served the page in the clear, ours removed
     * and Security's with an empty map to enforce.
     */
    public function testTheChannelStaysWhereThisComponentHoldsTheRules()
    {
        $container = $this->containerWithAccessControl();
        $container->register('access_control.listener.channel');
        $container->register('access_control.rule_map');
        $container->register('security.channel_listener');
        $container->register('security.access_map');

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('access_control.listener.channel'));
    }

    /**
     * The rules of security.access_control, enforced by this component rather than by the firewall.
     * The map of Security is asked and not copied, so the reference is all there is to check here:
     * what becomes of a rule is in SecurityAccessRuleMapTest.
     */
    public function testTheRulesOfSecurityAreTakenOver()
    {
        $container = $this->containerWithAccessControl();
        $container->register('security.access_map')
            ->addMethodCall('add', [new Reference('app.matcher'), ['ROLE_ADMIN'], 'https']);

        new SecurityBridgePass()
            ->process($container);

        $ruleMap = $container->getDefinition('access_control.rule_map');

        static::assertSame(SecurityAccessRuleMap::class, $ruleMap->getClass());
        static::assertEquals([new Reference('security.access_map')], $ruleMap->getArguments());
    }

    /**
     * And both links leave every firewall, the rules and the channel going together: leaving either
     * would answer the same rule twice.
     */
    public function testTheRulesAreTakenOutOfTheFirewalls()
    {
        $container = $this->containerWithAccessControl();
        $container->register('security.access_map')
            ->addMethodCall('add', [new Reference('app.matcher'), ['ROLE_ADMIN'], null]);
        $container->setParameter('security.firewalls', ['main']);
        $container->register('security.firewall.map.context.main')
            ->setArguments([new IteratorArgument([
                new Reference('security.channel_listener'),
                new Reference('security.firewall.authenticator.main'),
                new Reference('security.access_listener'),
            ])]);

        new SecurityBridgePass()
            ->process($container);

        static::assertEquals(
            [new Reference('security.firewall.authenticator.main')],
            $container->getDefinition('security.firewall.map.context.main')
                ->getArgument(0)
                ->getValues(),
        );
    }

    /**
     * A rule that asks for a channel is enforced here too: left to the firewall, it would be enforced
     * off a map nobody consults any more. The listener stays whatever the rules say so far, another
     * compiler pass being free to add one that asks for a channel.
     */
    #[DataProvider('provideChannels')]
    public function testTheChannelListenerStaysWithTheRulesOfSecurity(?string $channel)
    {
        $container = $this->containerWithAccessControl();
        $container->register('security.access_map')
            ->addMethodCall('add', [new Reference('app.matcher'), ['PUBLIC_ACCESS'], $channel]);

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('access_control.listener.channel'));
    }

    /**
     * @return iterable<string, array{0: ?string}>
     */
    public static function provideChannels(): iterable
    {
        yield 'a rule that asks for one' => ['https'];
        yield 'a rule that does not' => [null];
    }

    /**
     * What the application put around or in the place of a listener that enforces the rules has its
     * say on them, so the rules stay where that listener is.
     *
     * @param Closure(ContainerBuilder): mixed $customise
     */
    #[DataProvider('provideListenersOfTheApplication')]
    public function testTheRulesStayInTheFirewallsWithAListenerOfTheApplication(Closure $customise)
    {
        $container = $this->containerWithAccessControl();
        $container->register('security.access_map')
            ->addMethodCall('add', [new Reference('app.matcher'), ['ROLE_ADMIN'], null]);
        $container->register('security.access_listener', AccessListener::class);
        $container->register('security.channel_listener', ChannelListener::class);
        $container->setParameter('security.firewalls', ['main']);
        $container->register('security.firewall.map.context.main')
            ->setArguments([new IteratorArgument([new Reference('security.channel_listener'), new Reference('security.access_listener')])]);
        $customise($container);

        new SecurityBridgePass()
            ->process($container);

        static::assertFalse($container->hasDefinition('access_control.rule_map'));
        static::assertCount(2, $container->getDefinition('security.firewall.map.context.main')->getArgument(0)->getValues());
    }

    /**
     * @return iterable<string, array{0: Closure(ContainerBuilder): mixed}>
     */
    public static function provideListenersOfTheApplication(): iterable
    {
        yield 'around the one that enforces the rules' => [
            static fn (ContainerBuilder $container) => $container->register('app.listener')
                ->setDecoratedService('security.access_listener'),
        ];
        yield 'in its place' => [
            static fn (ContainerBuilder $container) => $container->register('security.access_listener', 'App\\AccessListener'),
        ];
        yield 'around the one that enforces the channels' => [
            static fn (ContainerBuilder $container) => $container->register('app.listener')
                ->setDecoratedService('security.channel_listener'),
        ];
        yield 'an alias to a service of its own' => [
            static fn (ContainerBuilder $container) => $container->setAlias('security.channel_listener', 'app.listener'),
        ];
    }

    /**
     * Declaring rules on both keys is the union of the two rather than one of them, and a rule moved
     * across without the original being deleted quietly yields the intersection of the permissions.
     */
    public function testTwoSetsOfRulesAreRefused()
    {
        $container = $this->containerWithAccessControl();
        $container->register('access_control.rule_map');
        $container->register('security.access_map')
            ->addMethodCall('add', [null, ['ROLE_ADMIN'], null]);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains('one key');

        new SecurityBridgePass()
            ->process($container);
    }

    /**
     * Twig keeps whichever extension is initialised last and says nothing about the other, so two
     * is_granted() functions cannot be left facing each other.
     */
    public function testTheTwigFunctionsAreTakenOverFromSecurity()
    {
        $container = $this->containerWithAccessControl();
        $container->register('access_control.twig.extension');
        $container->register('twig.extension.security', SecurityExtension::class);

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('access_control.twig.extension'));
        static::assertSame(SecurityExtensionWithoutAuthorization::class, $container->getDefinition('twig.extension.security')->getClass());
        static::assertSame(SecurityExtension::class, $container->getDefinition('access_control.twig.extension.security')->getClass());
        static::assertSame([], $container->getDefinition('access_control.twig.extension.security')->getTag('twig.extension'));
    }

    public function testTheTwigFunctionsStayWhenSecurityPublishesNone()
    {
        $container = $this->containerWithAccessControl();
        $container->register('access_control.twig.extension');

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('access_control.twig.extension'));
    }

    /**
     * An application may name a decision manager of its own, which SecurityExtension puts here as an
     * alias rather than a definition. Reading that as "SecurityBundle is not registered" took the
     * whole bridge out: measured, with a firewall and a logged in user, every requester on this side
     * became anonymous while the Twig functions and the attribute had already been taken over.
     */
    public function testAManagerOfTheApplicationKeepsTheBridgeAlive()
    {
        $container = $this->containerWithAccessControl();
        $container->removeDefinition('security.access.decision_manager');
        $container->setAlias('security.access.decision_manager', 'app.decision_manager');
        $container->register('access_control.requester_provider.token_storage');
        $container->setAlias('access_control.requester_provider', 'access_control.requester_provider.token_storage');

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('access_control.requester_provider.token_storage'));
        static::assertSame('access_control.requester_provider.token_storage', (string) $container->getAlias('access_control.requester_provider'));
        static::assertEquals(
            new Reference('security.authentication.trust_resolver'),
            $container->getDefinition('access_control.voter.authenticated')
                ->getArgument(0),
        );
    }

    /**
     * And it keeps answering every question it was chosen to answer. Taking the attribute or the
     * Twig functions over would hand them to an engine the application did not pick.
     */
    public function testAManagerOfTheApplicationIsNeverTakenOver()
    {
        $container = $this->containerWithAccessControl();
        $container->removeDefinition('security.access.decision_manager');
        $container->setAlias('security.access.decision_manager', 'app.decision_manager');
        $container->register('access_control.twig.extension');
        $container->register('twig.extension.security', SecurityExtension::class);
        $container->register('access_control.listener.is_granted');
        $container->register('controller.is_granted_attribute_listener');

        new SecurityBridgePass()
            ->process($container);

        static::assertSame('app.decision_manager', (string) $container->getAlias('security.access.decision_manager'));
        static::assertSame(SecurityExtension::class, $container->getDefinition('twig.extension.security')->getClass());
        static::assertTrue($container->hasDefinition('controller.is_granted_attribute_listener'));
        static::assertFalse($container->hasDefinition('access_control.listener.is_granted'));
        static::assertFalse($container->getDefinition('access_control.twig.extension')->getArgument(2));
    }

    /**
     * Registering this bundle is the opt-in, so the attribute is the component's to read from then
     * on. Leaving both listeners would decide it twice.
     */
    public function testTheIsGrantedAttributeIsTakenOverFromSecurity()
    {
        $container = $this->containerWithAccessControl();
        $container->register('access_control.listener.is_granted');
        $container->register('controller.is_granted_attribute_listener');

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('access_control.listener.is_granted'));
        static::assertFalse($container->hasDefinition('controller.is_granted_attribute_listener'));
    }

    /**
     * And Security keeps reading it where this component does not, the attribute being of no use to
     * an application that installed the bundle without Twig or without the Security attribute.
     */
    public function testSecurityKeepsReadingTheAttributeWhereTheComponentDoesNot()
    {
        $container = $this->containerWithAccessControl();
        $container->register('controller.is_granted_attribute_listener');

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('controller.is_granted_attribute_listener'));
    }

    /**
     * Outside the branch that needs a decision manager, for the same reason as the Twig functions:
     * an attribute decided twice, like an is_granted() left facing another, is silent.
     */
    public function testTheIsGrantedListenerStaysWhenNobodyElseReadsTheAttribute()
    {
        $container = $this->containerWithoutSecurity();
        $container->register('access_control.listener.is_granted');

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('access_control.listener.is_granted'));
    }

    public function testTheChannelListenerStaysWithoutARuleOfSecuritys()
    {
        $container = $this->containerWithAccessControl();
        $container->register('access_control.listener.channel');

        new SecurityBridgePass()
            ->process($container);

        static::assertTrue($container->hasDefinition('access_control.listener.channel'));
    }

    private function containerWithoutSecurity(): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->register('access_control.voter.authenticated')
            ->setArguments([null]);
        $container->register('access_control.requester_provider.static');
        $container->register('access_control.requester_provider.token_storage');
        $container->register('access_control.access_decision_manager')
            ->setArguments([null, null, null, 'permit_overrides']);
        $container->register('access_control.authorization_checker');
        $container->setAlias('access_control.requester_provider', 'access_control.requester_provider.token_storage');

        return $container;
    }

    /**
     * The piece the whole deprecation waits on: an application voter is wrapped rather than
     * dropped, so it keeps being consulted once the component decides.
     */
    public function testAnApplicationVoterIsBridged()
    {
        $container = $this->containerWithAccessControl();
        $container->register('app.post_voter', SecurityPostVoter::class)->addTag('security.voter', [
            'priority' => 12,
        ]);

        new SecurityBridgePass()
            ->process($container);

        $bridge = $container->getDefinition('access_control.voter.bridge.app.post_voter');

        static::assertSame(VoterAdapter::class, $bridge->getClass());
        static::assertEquals(new Reference('app.post_voter'), $bridge->getArgument(0));
        static::assertSame([[
            'priority' => 12,
        ]], $bridge->getTag('access_control.voter'));
    }

    /**
     * The voters Security ships are replaced by native ones, so bridging them too would have every
     * question answered twice. The application's own voter is asserted as still bridged, so the
     * exclusion is not simply doing nothing.
     */
    public function testTheVotersSecurityShipsAreNotBridged()
    {
        $container = $this->containerWithAccessControl();
        foreach (self::SECURITY_OWN_VOTERS as $id) {
            $container->register($id)
                ->addTag('security.voter');
        }

        $container->register('app.post_voter', SecurityPostVoter::class)->addTag('security.voter');

        new SecurityBridgePass()
            ->process($container);

        foreach (self::SECURITY_OWN_VOTERS as $id) {
            static::assertFalse($container->hasDefinition('access_control.voter.bridge.' . $id), $id . ' should not be bridged.');
        }

        static::assertTrue($container->hasDefinition('access_control.voter.bridge.app.post_voter'));
    }

    /**
     * A priority declared with #[AsTaggedItem] is not in the tag: Symfony reads it off the class of the tagged definition,
     * which once wrapped is VoterAdapter. Security consults FirstSecurityVoter before LastSecurityVoter whatever the
     * order they were declared in, and so must the component, whose manager receives its voters sorted the same way.
     */
    public function testAPriorityDeclaredWithAsTaggedItemIsKept()
    {
        $container = $this->containerWithAccessControl();
        $container->register('app.last_voter', LastSecurityVoter::class)
            ->setAutoconfigured(true)
            ->addTag('security.voter');
        $container->register('app.first_voter', FirstSecurityVoter::class)
            ->setAutoconfigured(true)
            ->addTag('security.voter');

        new SecurityBridgePass()
            ->process($container);

        static::assertSame([[
            'priority' => 200,
        ]], $container->getDefinition('access_control.voter.bridge.app.first_voter')->getTag('access_control.voter'));
        static::assertSame([[
            'priority' => -200,
        ]], $container->getDefinition('access_control.voter.bridge.app.last_voter')->getTag('access_control.voter'));
        static::assertSame(['access_control.voter.bridge.app.first_voter', 'access_control.voter.bridge.app.last_voter'], $this->votersInTheOrderTheManagerGetsThem($container));
    }

    /**
     * Security reads a static getDefaultPriority() before #[AsTaggedItem], and the wrapping loses it the same way.
     */
    public function testAPriorityGivenByGetDefaultPriorityIsKept()
    {
        $container = $this->containerWithAccessControl();
        $container->register('app.default_priority_voter', DefaultPrioritySecurityVoter::class)->addTag('security.voter');

        new SecurityBridgePass()
            ->process($container);

        static::assertSame([[
            'priority' => 50,
        ]], $container->getDefinition('access_control.voter.bridge.app.default_priority_voter')->getTag('access_control.voter'));
    }

    /**
     * A priority written in the tag wins over the attribute, as it does in Security, and the other attributes of the tag
     * are carried over untouched.
     */
    public function testThePriorityOfTheTagWinsOverTheAttribute()
    {
        $container = $this->containerWithAccessControl();
        $container->register('app.first_voter', FirstSecurityVoter::class)
            ->setAutoconfigured(true)
            ->addTag('security.voter', [
                'priority' => 5,
                'label' => 'first',
            ]);

        new SecurityBridgePass()
            ->process($container);

        static::assertSame([[
            'priority' => 5,
            'label' => 'first',
        ]], $container->getDefinition('access_control.voter.bridge.app.first_voter')->getTag('access_control.voter'));
    }

    /**
     * Symfony reads #[AsTaggedItem] only on an autoconfigured definition that does not ignore its attributes, so a
     * voter it would leave at the default priority is left there by the bridge too.
     */
    #[DataProvider('provideDefinitionsWhoseAttributesSymfonyIgnores')]
    public function testTheAttributeIsReadOnlyWhereSymfonyReadsIt(bool $autoconfigured, bool $ignoresAttributes)
    {
        $container = $this->containerWithAccessControl();
        $definition = $container->register('app.first_voter', FirstSecurityVoter::class)
            ->setAutoconfigured($autoconfigured)
            ->addTag('security.voter');
        if ($ignoresAttributes) {
            $definition->addTag('container.ignore_attributes');
        }

        new SecurityBridgePass()
            ->process($container);

        static::assertSame([[]], $container->getDefinition('access_control.voter.bridge.app.first_voter')->getTag('access_control.voter'));
    }

    public static function provideDefinitionsWhoseAttributesSymfonyIgnores(): iterable
    {
        yield 'not autoconfigured' => [false, false];
        yield 'autoconfigured, attributes ignored' => [true, true];
    }

    /**
     * The core file stands alone while the bridge file only makes sense next to Security. Loading
     * them side by side is what catches a service id that does not exist.
     *
     * The hierarchy is left empty here, as in any application that has Security: it is declared
     * there and the bridge points our service at it, declaring both being refused.
     *
     * The container is then actually compiled and a decision actually made, because the closure
     * voter takes the manager, which takes the voters: deciding is what walks the tagged iterator
     * and proves the cycle is broken by its laziness rather than by luck.
     */
    public function testTheTwoConfigurationFilesFitTogether()
    {
        $container = new ContainerBuilder();
        $container->setParameter('access_control.default_strategy', 'permit_overrides');
        $container->setParameter('access_control.allow_if_equal_granted_denied', true);
        $container->setParameter('access_control.allow_if_all_abstain', false);
        $container->setParameter('access_control.role_prefix', 'ROLE_');
        $container->setParameter('access_control.role_hierarchy.roles', []);
        $container->register('event_dispatcher', EventDispatcher::class);
        $container->register('security.role_hierarchy', SecurityRoleHierarchy::class)->setArguments([[
            'ROLE_ADMIN' => ['ROLE_USER'],
        ]]);
        $container->register('security.authentication.trust_resolver', AuthenticationTrustResolver::class);
        $container->register('security.token_storage', TokenStorage::class);
        $container->register('security.access.decision_manager');

        $loader = new PhpFileLoader($container, new FileLocator(dirname(__DIR__, 4) . '/src/symfony/src/Resources/config'));
        $loader->load('access_control.php');
        $loader->load('security_bridge.php');

        new SecurityBridgePass()
            ->process($container);
        $container->getDefinition('access_control.authorization_checker')
            ->setPublic(true);
        $container->getDefinition('access_control.manager')
            ->setPublic(true);
        $container->compile(true);

        static::assertInstanceOf(AuthorizationCheckerAdapter::class, $container->get('access_control.authorization_checker'));

        $decision = $container->get('access_control.manager')
            ->decide(new AccessRequest(null, 'ROLE_ADMIN'));

        static::assertSame(DecisionVote::ACCESS_DENIED, $decision->decision);
    }

    /**
     * The order Symfony gives tagged_iterator('access_control.voter'), the argument the manager receives.
     *
     * @return list<string>
     */
    private function votersInTheOrderTheManagerGetsThem(ContainerBuilder $container): array
    {
        $sorter = new class() {
            use PriorityTaggedServiceTrait;

            /**
             * @return list<string>
             */
            public function sort(ContainerBuilder $container): array
            {
                return array_map(strval(...), $this->findAndSortTaggedServices(new TaggedIteratorArgument('access_control.voter'), $container));
            }
        };

        return $sorter->sort($container);
    }

    private function containerWithAccessControl(): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->register('security.access.decision_manager');
        $container->register('access_control.manager');
        $container->register('access_control.access_decision_manager')
            ->setArguments([null, null, null, 'permit_overrides']);
        $container->register('access_control.role_hierarchy', RoleHierarchy::class)->setArguments([[]]);
        $container->register('access_control.voter.role', RoleVoter::class)
            ->setArguments([new Reference('access_control.role_hierarchy'), 'ROLE_']);
        $container->register('access_control.voter.expression', ExpressionVoter::class)
            ->setArguments([null, null, null, new Reference('access_control.role_hierarchy')]);
        $container->register('access_control.voter.authenticated')
            ->setArguments([null]);
        $container->register('access_control.strategy.majority', MajorityStrategy::class)->setArguments([true]);
        $container->setParameter('access_control.default_strategy', 'permit_overrides');
        $container->setParameter('access_control.allow_if_all_abstain', false);

        return $container;
    }
}
