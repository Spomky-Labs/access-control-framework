<?php

declare(strict_types=1);

namespace AccessControl\Listener;

use AccessControl\Attribute\AccessPolicy;
use AccessControl\Attribute\AccessPolicyInterface;
use AccessControl\Attribute\All;
use AccessControl\Attribute\Argument;
use AccessControl\Attribute\AtLeastOneOf;
use AccessControl\Attribute\When;
use Closure;
use Symfony\Component\ExpressionLanguage\Expression;
use Symfony\Component\ExpressionLanguage\ExpressionLanguage;
use Symfony\Component\ExpressionLanguage\Parser;
use Symfony\Component\ExpressionLanguage\SyntaxError;
use Symfony\Component\HttpKernel\Attribute\MapQueryString;
use Symfony\Component\HttpKernel\Attribute\MapRequestPayload;
use Symfony\Component\HttpKernel\Attribute\MapUploadedFile;
use Symfony\Component\HttpKernel\Event\ControllerArgumentsEvent;
use function array_any;
use function is_array;

/**
 * Tells whether an access policy reads a controller argument that is not mapped yet.
 *
 * Until Symfony maps the request payload, which it does after the access control of the controller,
 * an argument carrying #[MapRequestPayload], #[MapQueryString] or #[MapUploadedFile] holds that
 * attribute. A policy that does not read the argument is asked before the payload is mapped and
 * validated, so that a refused requester learns nothing about it.
 *
 * What cannot be told apart is said to read the arguments: the payload is then mapped for nothing,
 * where the other mistake would ask the policy about something else than the controller gets.
 *
 * @internal
 */
final readonly class UnmappedArguments
{
    /**
     * What the condition of a When may name without reaching the arguments.
     */
    private const array VARIABLES_OF_A_CONDITION = ['request', 'requester'];

    /**
     * What an expression used as an attribute may name without reaching the arguments, its subject
     * being looked at on its own.
     */
    private const array VARIABLES_OF_AN_ATTRIBUTE = ['token', 'user', 'object', 'subject', 'role_names', 'auth_checker', 'actor', 'trust_resolver', 'request'];

    public function __construct(
        private ControllerArgumentsEvent $event,
        private ?ExpressionLanguage $expressionLanguage = null,
    ) {
    }

    public function areReadBy(AccessPolicyInterface $accessPolicy): bool
    {
        return array_any($this->event->getArguments(), self::isUnmapped(...)) && $this->mayReach($accessPolicy);
    }

    private function mayReach(AccessPolicyInterface $accessPolicy): bool
    {
        return match (true) {
            $accessPolicy instanceof AccessPolicy => $this->isReadBy($accessPolicy->subject)
                || $this->isReadBy($accessPolicy->attribute)
                || $accessPolicy->attribute instanceof Closure
                || ($accessPolicy->attribute instanceof Expression && $this->namesAnythingBut($accessPolicy->attribute, self::VARIABLES_OF_AN_ATTRIBUTE)),
            $accessPolicy instanceof When => $this->namesAnythingBut($accessPolicy->condition, self::VARIABLES_OF_A_CONDITION)
                || array_any($accessPolicy->accessPolicies, $this->mayReach(...)),
            $accessPolicy instanceof All, $accessPolicy instanceof AtLeastOneOf => array_any($accessPolicy->accessPolicies, $this->mayReach(...)),
            default => true,
        };
    }

    /**
     * Walks an array as AccessPolicyContext::resolve() does, a map of named subjects resolving each
     * of its references.
     */
    private function isReadBy(mixed $value): bool
    {
        if (is_array($value)) {
            return array_any($value, $this->isReadBy(...));
        }

        if (! $value instanceof Argument) {
            return false;
        }

        $argument = $this->event->getNamedArguments()[$value->name] ?? null;

        return self::isUnmapped($argument) || (is_array($argument) && array_any($argument, self::isUnmapped(...)));
    }

    /**
     * @param list<string> $variables
     */
    private function namesAnythingBut(Expression $expression, array $variables): bool
    {
        if ($this->expressionLanguage === null) {
            return true;
        }

        try {
            $this->expressionLanguage->lint($expression, $variables, Parser::IGNORE_UNKNOWN_FUNCTIONS);
        } catch (SyntaxError) {
            return true;
        }

        return false;
    }

    private static function isUnmapped(mixed $argument): bool
    {
        return $argument instanceof MapRequestPayload || $argument instanceof MapQueryString || $argument instanceof MapUploadedFile;
    }
}
