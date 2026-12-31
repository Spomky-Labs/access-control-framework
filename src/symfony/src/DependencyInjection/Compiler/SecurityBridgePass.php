<?php

declare(strict_types=1);

namespace AccessControl\Bundle\DependencyInjection\Compiler;

use AccessControl\Bridge\Security\AccessControlVoterAdapter;
use AccessControl\Bridge\Security\RoleHierarchyAdapter;
use AccessControl\Bridge\Security\StrategyAdapter;
use AccessControl\Bridge\Security\VoterAdapter;
use ReflectionClass;
use Symfony\Component\DependencyInjection\Attribute\AsTaggedItem;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\Strategy\AffirmativeStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\ConsensusStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\PriorityStrategy;
use Symfony\Component\Security\Core\Authorization\Strategy\UnanimousStrategy;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Authorization\Voter\ClosureVoter;
use Symfony\Component\Security\Core\Authorization\Voter\ExpressionVoter;
use Symfony\Component\Security\Core\Authorization\Voter\RoleHierarchyVoter;
use Symfony\Component\Security\Core\Authorization\Voter\RoleVoter;
use function array_any;
use function in_array;
use function is_array;
use function is_int;
use function is_string;
use function sprintf;

/**
 * Lets the component and Security share an application, each answering its own questions.
 *
 * What is asked to Security stays with Security: #[IsGranted], is_granted() in a template, a rule of
 * security.access_control, a workflow guard, a service holding its authorization checker. No service
 * of Security is replaced, decorated or removed, which is what makes installing the bundle change no
 * answer. The component answers what is asked to it: #[AccessPolicy] and the composites, the rules
 * of access_control.rules, its checker.
 *
 * What the two share is what an application declares once: who is asking, the role hierarchy, the
 * combining algorithm, and the voters, each side consulting those written for the other.
 *
 * A compiler pass rather than the extension, as the definitions belong to another bundle.
 *
 * @internal
 */
final class SecurityBridgePass implements CompilerPassInterface
{
    /**
     * The voters Security ships, with their class and the native one that answers the same thing to
     * the component. Everything else tagged security.voter belongs to the application.
     */
    private const array SECURITY_OWN_VOTERS = [
        'security.access.simple_role_voter' => [RoleVoter::class, 'access_control.voter.role'],
        'security.access.role_hierarchy_voter' => [RoleHierarchyVoter::class, 'access_control.voter.role'],
        'security.access.authenticated_voter' => [AuthenticatedVoter::class, 'access_control.voter.authenticated'],
        'security.access.expression_voter' => [ExpressionVoter::class, 'access_control.voter.expression'],
        'security.access.closure_voter' => [ClosureVoter::class, 'access_control.voter.closure'],
    ];

    /**
     * The four combining algorithms Symfony ships, under the names each stack gives them. The
     * component keeps the XACML names on purpose, so the correspondence has to live somewhere.
     */
    private const array STRATEGIES = [
        AffirmativeStrategy::class => 'permit_overrides',
        UnanimousStrategy::class => 'deny_overrides',
        ConsensusStrategy::class => 'majority',
        PriorityStrategy::class => 'first_applicable',
    ];

    /**
     * The name security.yaml gives each of them, which is the word the developer wrote and the one
     * the profiler owes them.
     */
    private const array SECURITY_STRATEGY_NAMES = [
        'affirmative' => AffirmativeStrategy::class,
        'unanimous' => UnanimousStrategy::class,
        'consensus' => ConsensusStrategy::class,
        'priority' => PriorityStrategy::class,
    ];

    /**
     * The extension registers these on the strength of SecurityBundle being installed, which is not
     * the same as it being registered.
     */
    private const array BRIDGE_SERVICES = [
        'access_control.requester_provider.token_storage',
        'access_control.listener.access_denied_exception',
    ];

    /**
     * SecurityBundle is looked for with has() and not hasDefinition(): an application that named a
     * decision manager of its own leaves an alias there rather than a definition.
     *
     * The trust resolver handed to the authenticated voter is what makes every authentication state
     * decidable; without one that voter only understands PUBLIC_ACCESS, which is all an application
     * without a firewall can mean.
     */
    public function process(ContainerBuilder $container): void
    {
        if (! $container->has('security.access.decision_manager')) {
            $this->removeTheBridge($container);

            return;
        }

        $this->note($container, 'security_bundle', true);
        $this->leaveTheIsGrantedAttribute($container);
        $this->leaveTheTwigFunctions($container);
        $this->leaveTheRules($container);
        $this->shareTheRoleHierarchy($container);
        $this->shareTheDecisionStrategy($container);
        $this->shareTheVoters($container);

        $container->getDefinition('access_control.voter.authenticated')
            ->replaceArgument(0, new Reference('security.authentication.trust_resolver'));

        if ($container->hasDefinition('access_control.voter.expression')) {
            $container->getDefinition('access_control.voter.expression')
                ->replaceArgument(2, new Reference('security.authentication.trust_resolver'));
        }
    }

    /**
     * The extension registers the bridge on the strength of SecurityBundle being installed, which is
     * not the same as it being registered. Without a firewall it has to take itself back out.
     *
     * Only the alias this bundle set is undone. An application that pointed the provider at one of
     * its own has said what it wants, and putting the empty provider back would silently leave
     * every requester anonymous.
     */
    private function removeTheBridge(ContainerBuilder $container): void
    {
        foreach (self::BRIDGE_SERVICES as $id) {
            $container->removeDefinition($id);
        }

        if ($container->hasAlias('access_control.requester_provider')
            && (string) $container->getAlias('access_control.requester_provider') === 'access_control.requester_provider.token_storage'
        ) {
            $container->setAlias('access_control.requester_provider', 'access_control.requester_provider.static');
        }
    }

    /**
     * Two listeners would decide the same attribute, so the component's steps aside where Security
     * reads it.
     */
    private function leaveTheIsGrantedAttribute(ContainerBuilder $container): void
    {
        if (! $container->has('controller.is_granted_attribute_listener')) {
            return;
        }

        $this->note($container, 'is_granted', 'security');
        $container->removeDefinition('access_control.listener.is_granted');
    }

    /**
     * Both extensions publish an is_granted() function, and Twig keeps whichever was initialised
     * last without a word. The component's keeps the functions that are its own.
     */
    private function leaveTheTwigFunctions(ContainerBuilder $container): void
    {
        if (! $container->has('twig.extension.security')) {
            return;
        }

        $this->note($container, 'twig', 'security');

        if ($container->hasDefinition('access_control.twig.extension')) {
            $container->getDefinition('access_control.twig.extension')
                ->setArgument(2, false);
        }
    }

    /**
     * The rules of security.access_control are enforced by the firewalls, those of
     * access_control.rules by a listener of the kernel. Declaring both would be the intersection of
     * the two permissions, and a rule moved across without the original being deleted would be
     * enforced twice without a word. So one key holds them all, and the block moves whole.
     */
    private function leaveTheRules(ContainerBuilder $container): void
    {
        if (! $this->securityHasRules($container)) {
            return;
        }

        if ($container->hasDefinition('access_control.rule_map')) {
            throw new InvalidArgumentException('Access rules are declared under both "security.access_control" and "access_control.rules", which is the union of the two rather than one of them. Declare them all on one key.');
        }

        $this->note($container, 'rules', 'security');
    }

    private function securityHasRules(ContainerBuilder $container): bool
    {
        if (! $container->hasDefinition('security.access_map')) {
            return false;
        }

        foreach ($container->getDefinition('security.access_map')->getMethodCalls() as [$method]) {
            if ($method === 'add') {
                return true;
            }
        }

        return false;
    }

    /**
     * Both stacks held their own hierarchy, built from the same security.role_hierarchy
     * configuration, so one object serves both and an application that replaced
     * security.role_hierarchy with its own is honoured here too.
     *
     * Through an adapter and not an alias, Security's hierarchy not implementing the component's
     * contract: neither component knows the other's, and the one that may hold the knowledge is
     * this one.
     *
     * Since the alias below wins, a hierarchy declared on this component's own key would be built
     * and then never consulted, which is a configuration that silently does nothing.
     */
    private function shareTheRoleHierarchy(ContainerBuilder $container): void
    {
        if (! $container->has('security.role_hierarchy') || ! $container->has('access_control.role_hierarchy')) {
            return;
        }

        if ($container->hasParameter('access_control.role_hierarchy.roles') && $container->getParameter('access_control.role_hierarchy.roles')) {
            throw new InvalidArgumentException('The "access_control.role_hierarchy" option is for an application that has no Security. Declare the hierarchy under "security.role_hierarchy" alone, which this component reads.');
        }

        $container->register('access_control.role_hierarchy.security', RoleHierarchyAdapter::class)
            ->setArguments([new Reference('security.role_hierarchy')]);

        $container->setAlias('access_control.role_hierarchy', 'access_control.role_hierarchy.security');
        $this->note($container, 'role_hierarchy', 'security');
    }

    /**
     * The combining algorithm of security.access_decision_manager is the component's too.
     *
     * Without this the application that chose "unanimous" would have its #[AccessPolicy] fall back
     * to this component's default, permit_overrides, and grant what the rest of it refuses.
     *
     * Read from the definition rather than from the configuration: SecurityExtension turns the
     * chosen algorithm into a plain Definition of one of four classes, with allow_if_all_abstain in
     * argument 0 and allow_if_equal_granted_denied in argument 1, so the class alone says which one
     * it is. An application that named an algorithm on this component's own key has spoken later
     * and keeps it, but naming two different ones is a contradiction rather than a precedence.
     *
     * An algorithm the application wrote itself is wrapped rather than translated. A decision
     * manager of its own names none that could be read.
     *
     * The alias exists because the developer wrote "unanimous" and the panel would otherwise show
     * "deny_overrides", a translation they have to make in their head.
     */
    private function shareTheDecisionStrategy(ContainerBuilder $container): void
    {
        $strategy = $this->strategyOfSecurity($container);

        if ($strategy === null || ! $container->hasParameter('access_control.default_strategy')) {
            return;
        }

        $class = $strategy instanceof Definition ? (string) $strategy->getClass() : '';
        $name = self::STRATEGIES[$class] ?? null;

        if ($name === null || ! $strategy instanceof Definition) {
            $container->register('access_control.strategy.security', StrategyAdapter::class)
                ->setArguments([$strategy, 'security'])
                ->addTag('access_control.strategy');

            $this->useStrategy($container, 'security', 'security.access_decision_manager.strategy_service');

            return;
        }

        if ($container->hasParameter('.access_control.default_strategy_alias')) {
            $container->setParameter('.access_control.default_strategy_alias', array_search($class, self::SECURITY_STRATEGY_NAMES, true) ?: null);
        }

        $this->useAllAbstainRule($container, (bool) ($strategy->getArguments()[0] ?? false));

        if ($class === ConsensusStrategy::class && isset($strategy->getArguments()[1])) {
            $container->getDefinition('access_control.strategy.majority')
                ->setArgument(0, $strategy->getArguments()[1]);
        }

        $this->useStrategy($container, $name, 'security.access_decision_manager.strategy');
    }

    /**
     * The argument is named or not according to who wrote the definition, SecurityExtension or the
     * application.
     */
    private function strategyOfSecurity(ContainerBuilder $container): Definition|Reference|null
    {
        if (! $container->hasDefinition('security.access.decision_manager')) {
            return null;
        }

        $manager = $container->getDefinition('security.access.decision_manager');

        if (! in_array($manager->getClass(), [null, AccessDecisionManager::class], true)) {
            return null;
        }

        $strategy = $manager->getArguments()[1] ?? $manager->getArguments()['$strategy'] ?? null;

        return $strategy instanceof Definition || $strategy instanceof Reference ? $strategy : null;
    }

    /**
     * The same treatment as the algorithm itself: security.yaml wins where it speaks, an explicit
     * choice on this component's key is honoured where Security is silent, and naming both is a
     * contradiction rather than a precedence.
     */
    private function useAllAbstainRule(ContainerBuilder $container, bool $allowIfAllAbstain): void
    {
        if (! $container->hasParameter('access_control.allow_if_all_abstain')) {
            return;
        }

        $configured = $container->hasParameter('.access_control.all_abstain_configured')
            && $container->getParameter('.access_control.all_abstain_configured');

        if ($configured && $allowIfAllAbstain !== $container->getParameter('access_control.allow_if_all_abstain')) {
            throw new InvalidArgumentException('The "security.access_decision_manager.allow_if_all_abstain" option and "access_control.allow_if_all_abstain" say the opposite of one another. Declare it once.');
        }

        $container->setParameter('access_control.allow_if_all_abstain', $allowIfAllAbstain);
    }

    /**
     * @param string $option the key of security.yaml the name comes from, so that a contradiction
     *                       names both sides rather than the winner alone
     */
    private function useStrategy(ContainerBuilder $container, string $name, string $option): void
    {
        $configured = $container->hasParameter('.access_control.strategy_configured')
            && $container->getParameter('.access_control.strategy_configured');

        if ($configured && $name !== $container->getParameter('access_control.default_strategy')) {
            throw new InvalidArgumentException(sprintf('The "%s" option and "access_control.default_strategy" name two different combining algorithms, "%s" and "%s". Declare it once.', $option, $name, $container->getParameter('access_control.default_strategy')));
        }

        $container->setParameter('access_control.default_strategy', $name);
    }

    /**
     * An application writes a voter for one of the two and is asked questions by both, so each side
     * consults the voters written for the other. Left alone, a voter would have no say in half of
     * the questions, with no error and no deprecation: access rules that quietly do not apply.
     *
     * The voters each side ships stay out: they answer the same thing on their own side, and asking
     * both would count the same answer twice. So does a voter that speaks both languages, which is
     * already asked by both.
     */
    private function shareTheVoters(ContainerBuilder $container): void
    {
        $votersOfSecurity = $container->findTaggedServiceIds('security.voter');
        $votersOfTheComponent = $container->findTaggedServiceIds('access_control.voter');

        $this->note($container, 'bridged_voters', $this->bringTheVotersOfSecurity($container, array_diff_key($votersOfSecurity, $votersOfTheComponent)));
        $this->note($container, 'offered_voters', $this->offerTheVotersOfTheComponent($container, array_diff_key($votersOfTheComponent, $votersOfSecurity)));
    }

    /**
     * A voter of Security the application replaced, or put something around, is one of its own. The
     * native voter that would have stood in for it is then out of the collection, as it would answer
     * the same question without the change the application made.
     *
     * @param array<string, array<mixed>> $voters
     */
    private function bringTheVotersOfSecurity(ContainerBuilder $container, array $voters): int
    {
        $bridged = 0;

        foreach ($voters as $id => $tags) {
            if (isset(self::SECURITY_OWN_VOTERS[$id])) {
                [$class, $native] = self::SECURITY_OWN_VOTERS[$id];

                if (! $this->belongsToTheApplication($container, $id, $class)) {
                    continue;
                }

                if ($container->hasDefinition($native)) {
                    $container->getDefinition($native)
                        ->clearTag('access_control.voter');
                }
            }

            $container->register('access_control.voter.bridge.' . $id, VoterAdapter::class)
                ->setArguments([new Reference($id)])
                ->addTag('access_control.voter', self::withThePriorityOf($container, $id, is_array($tags[0] ?? null) ? $tags[0] : []));

            ++$bridged;
        }

        return $bridged;
    }

    /**
     * @param array<string, array<mixed>> $voters
     */
    private function offerTheVotersOfTheComponent(ContainerBuilder $container, array $voters): int
    {
        $offered = 0;

        foreach (array_diff_key($voters, array_flip(array_column(self::SECURITY_OWN_VOTERS, 1))) as $id => $tags) {
            $container->register('access_control.voter.offered.' . $id, AccessControlVoterAdapter::class)
                ->setArguments([new Reference($id)])
                ->addTag('security.voter', self::withThePriorityOf($container, $id, is_array($tags[0] ?? null) ? $tags[0] : []));

            ++$offered;
        }

        return $offered;
    }

    /**
     * Whether the application put something of its own in the place of a voter of Security, or
     * around it: an alias, a definition of another class, or a decorator. What another compiler pass
     * adds after this one is not seen.
     *
     * @param class-string $class the class SecurityBundle gives the service
     */
    private function belongsToTheApplication(ContainerBuilder $container, string $id, string $class): bool
    {
        $actual = $container->getParameterBag()
            ->resolveValue($container->getDefinition($id)->getClass());

        return ($actual !== null && $actual !== $class) || array_any(
            $container->getDefinitions(),
            static fn (Definition $definition): bool => ($definition->getDecoratedService()[0] ?? null) === $id,
        );
    }

    /**
     * The tag of a voter, with the priority its own side gives it written into it.
     *
     * Symfony resolves a priority the tag does not hold on the class of the tagged definition: its
     * static getDefaultPriority() first, then its first #[AsTaggedItem] when the definition is
     * autoconfigured and does not ignore its attributes. Once wrapped, that class is the adapter,
     * which has neither, and the order in which the application's voters are consulted would change
     * without a word. A getDefaultPriority() that Symfony refuses is left to SecurityBundle, which
     * reports it. The before and after constraints of #[AsTaggedItem] name voters by their own ids,
     * which the adapters do not carry, and are not carried over.
     *
     * @param array<mixed> $tag
     *
     * @return array<mixed>
     */
    private static function withThePriorityOf(ContainerBuilder $container, string $id, array $tag): array
    {
        if (isset($tag['priority'])) {
            return $tag;
        }

        $definition = $container->getDefinition($id);
        $class = $container->getParameterBag()
            ->resolveValue($definition->getClass());
        $reflector = is_string($class) && $class !== '' ? $container->getReflectionClass($class, false) : null;

        if ($reflector === null) {
            return $tag;
        }

        $priority = self::defaultPriorityOf($reflector);

        if ($priority === null && $definition->isAutoconfigured() && ! $definition->hasTag('container.ignore_attributes')) {
            $priority = ($reflector->getAttributes(AsTaggedItem::class)[0] ?? null)?->newInstance()
                ->priority;
        }

        return $priority === null ? $tag : [
            'priority' => $priority,
        ] + $tag;
    }

    /**
     * @param ReflectionClass<object> $reflector
     */
    private static function defaultPriorityOf(ReflectionClass $reflector): ?int
    {
        if (! $reflector->hasMethod('getDefaultPriority')) {
            return null;
        }

        $method = $reflector->getMethod('getDefaultPriority');

        if (! $method->isStatic() || ! $method->isPublic()) {
            return null;
        }

        $priority = $method->invoke(null);

        return is_int($priority) ? $priority : null;
    }

    /**
     * Records which side answers what, for the profiler to show. Nothing else says which of the two
     * you are looking at.
     */
    private function note(ContainerBuilder $container, string $key, mixed $value): void
    {
        if (! $container->hasParameter('.access_control.integration')) {
            return;
        }

        $container->setParameter('.access_control.integration', [
            $key => $value,
        ] + $container->getParameter('.access_control.integration'));
    }
}
