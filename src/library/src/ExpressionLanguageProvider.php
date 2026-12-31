<?php

declare(strict_types=1);

namespace AccessControl;

use Symfony\Component\ExpressionLanguage\ExpressionFunction;
use Symfony\Component\ExpressionLanguage\ExpressionFunctionProviderInterface;
use function sprintf;

/**
 * Every function goes through the access checker, so that an expression and a voter answer the same
 * question the same way, even when the shipped voters have been replaced.
 */
final class ExpressionLanguageProvider implements ExpressionFunctionProviderInterface
{
    public function getFunctions(): array
    {
        return [
            self::state('is_authenticated', 'IS_AUTHENTICATED'),
            self::state('is_fully_authenticated', 'IS_AUTHENTICATED_FULLY'),
            self::state('is_recently_authenticated', 'IS_AUTHENTICATED_RECENTLY'),
            self::state('is_very_recently_authenticated', 'IS_AUTHENTICATED_VERY_RECENTLY'),
            self::state('is_remember_me', 'IS_REMEMBERED'),
            new ExpressionFunction(
                'is_granted',
                static fn ($attribute, $subject = 'null') => sprintf('$auth_checker->isGranted(%s, %s)', $attribute, $subject),
                static fn (array $variables, $attribute, $subject = null) => $variables['auth_checker']->isGranted($attribute, $subject),
            ),
        ];
    }

    private static function state(string $function, string $state): ExpressionFunction
    {
        return new ExpressionFunction(
            $function,
            static fn () => sprintf('$auth_checker->isGranted("%s")', $state),
            static fn (array $variables) => $variables['auth_checker']->isGranted($state),
        );
    }
}
