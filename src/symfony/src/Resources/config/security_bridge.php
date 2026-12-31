<?php

declare(strict_types=1);

namespace Symfony\Component\DependencyInjection\Loader\Configurator;

use AccessControl\Bridge\Security\AccessDeniedExceptionListener;
use AccessControl\Requester\TokenStorageRequesterProvider;

return static function (ContainerConfigurator $container) {
    $container->services()
        // Overrides the empty provider the component falls back on, which grants nothing but
        // PUBLIC_ACCESS. On the console nothing fills the token storage, so a command keeps the
        // provider of its own that the application declares.
        ->set('access_control.requester_provider.token_storage', TokenStorageRequesterProvider::class)
            ->args([service('security.token_storage')])
        ->alias('access_control.requester_provider', 'access_control.requester_provider.token_storage')

        // A denial reported here is otherwise a plain 403 and an anonymous visitor is never offered
        // the login form, the firewall recognising Security's own exception alone.
        ->set('access_control.listener.access_denied_exception', AccessDeniedExceptionListener::class)
            ->tag('kernel.event_subscriber')
    ;
};
