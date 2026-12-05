<?php

declare(strict_types=1);

namespace AccessControl\Tests\Bundle\Twig;

use AccessControl\Bundle\Twig\SecurityExtensionWithoutAuthorization;
use Closure;
use PHPUnit\Framework\TestCase;
use ReflectionFunction;
use Symfony\Bridge\Twig\Extension\SecurityExtension;
use Symfony\Component\Security\Core\Authorization\AccessDecision;
use Symfony\Component\Security\Core\Authorization\AuthorizationCheckerInterface;
use Symfony\Component\Security\Core\Authorization\UserAuthorizationCheckerInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Twig\Environment;
use Twig\Loader\ArrayLoader;
use Twig\Node\Node;
use Twig\TwigFunction;
use function in_array;
use function sprintf;

final class SecurityExtensionWithoutAuthorizationTest extends TestCase
{
    /**
     * The two functions the component answers are gone, the others are still published. Leaving
     * both extensions to publish is_granted() would raise nothing: Twig keeps whichever was
     * initialised last, so the answer would follow the order of config/bundles.php.
     */
    public function testItPublishesEverythingButTheTwoTheComponentAnswers()
    {
        $published = $this->namesOf(new SecurityExtensionWithoutAuthorization($this->securityExtension()));

        static::assertSame(array_values(array_diff($this->namesOf($this->securityExtension()), SecurityExtensionWithoutAuthorization::TAKEN_OVER)), $published);
        static::assertContains('access_decision', $published);
        static::assertContains('impersonation_exit_path', $published);
        static::assertNotContains('is_granted', $published);
        static::assertNotContains('is_granted_for_user', $published);
    }

    /**
     * And each is bound to this extension rather than borrowed from the one it comes from. Twig
     * reads the owner of a function off the object its callable is bound to, and compiles a call
     * that fails at runtime when that object is not a registered extension. Measured on
     * access_decision(), which raised "the SecurityExtension extension is not enabled".
     */
    public function testEachFunctionIsBoundToThisExtension()
    {
        $extension = new SecurityExtensionWithoutAuthorization($this->securityExtension());

        foreach ($extension->getFunctions() as $function) {
            $callable = $function->getCallable();

            static::assertInstanceOf(Closure::class, $callable);
            static::assertSame($extension, new ReflectionFunction($callable)->getClosureThis(), sprintf('"%s()" is bound elsewhere.', $function->getName()));
        }
    }

    /**
     * The list is written by hand, so it has to be checked against the one it mirrors: a function
     * Security adds later would otherwise be dropped without a word. This is the test that fails
     * the day it happens, and the extension raises at build time for the same reason. The list may
     * know more than an older Security publishes: the impersonation forms and buttons came in 8.2.
     */
    public function testTheListCoversEverythingSecurityPublishes()
    {
        $known = array_merge(SecurityExtensionWithoutAuthorization::TAKEN_OVER, array_keys(SecurityExtensionWithoutAuthorization::DELEGATED));

        static::assertSame([], array_values(array_diff($this->namesOf($this->securityExtension()), $known)), 'Security publishes a function this bundle neither takes over nor delegates.');
    }

    /**
     * A delegated function is called and escaped as Security's is. Measured on Symfony 8.2: the
     * impersonation buttons need the environment and return HTML, and a delegate published without
     * those options would be called without it, or have its form escaped into text.
     */
    public function testEachFunctionIsPublishedWithTheOptionsOfSecuritys()
    {
        $original = [];
        foreach ($this->securityExtension()->getFunctions() as $function) {
            $original[$function->getName()] = $function;
        }

        $arguments = new Node();
        foreach (new SecurityExtensionWithoutAuthorization($this->securityExtension())->getFunctions() as $function) {
            $name = $function->getName();

            static::assertSame($original[$name]->needsEnvironment(), $function->needsEnvironment(), sprintf('"%s()" needs the environment or not.', $name));
            static::assertSame($original[$name]->needsContext(), $function->needsContext(), sprintf('"%s()" needs the context or not.', $name));
            static::assertSame($original[$name]->needsCharset(), $function->needsCharset(), sprintf('"%s()" needs the charset or not.', $name));
            static::assertSame($original[$name]->getSafe($arguments), $function->getSafe($arguments), sprintf('"%s()" is escaped differently.', $name));
        }
    }

    /**
     * And a template reads the same through either extension. With no impersonation configured, the
     * forms have no action and the buttons render nothing, which is what Security answers too.
     */
    public function testTheImpersonationFormsReadAlikeThroughEitherExtension()
    {
        if (! in_array('impersonation_exit_button', $this->namesOf($this->securityExtension()), true)) {
            static::markTestSkipped('This version of Security publishes no impersonation form.');
        }

        $template = "{{ impersonation_form('bob')|json_encode }}|{{ impersonation_exit_form('/home')|json_encode }}|{{ impersonation_button('Switch', 'bob') }}|{{ impersonation_exit_button() }}";

        static::assertSame(
            $this->render($template, $this->securityExtension()),
            $this->render($template, new SecurityExtensionWithoutAuthorization($this->securityExtension())),
        );
    }

    private function render(string $template, SecurityExtension|SecurityExtensionWithoutAuthorization $extension): string
    {
        $twig = new Environment(new ArrayLoader([
            'template' => $template,
        ]));
        $twig->addExtension($extension);

        return $twig->render('template');
    }

    /**
     * @return list<string>
     */
    private function namesOf(SecurityExtension|SecurityExtensionWithoutAuthorization $extension): array
    {
        return array_map(static fn (TwigFunction $function) => $function->getName(), $extension->getFunctions());
    }

    /**
     * Built as the bundle builds it, with a checker that answers for another user: the two
     * "for_user" functions are published only then, and leaving them out would make this file agree
     * with itself while missing half of what it checks.
     */
    private function securityExtension(): SecurityExtension
    {
        return new SecurityExtension(new class() implements AuthorizationCheckerInterface, UserAuthorizationCheckerInterface {
            public function isGranted(mixed $attribute, mixed $subject = null, ?AccessDecision $accessDecision = null): bool
            {
                return false;
            }

            public function isGrantedForUser(UserInterface $user, mixed $attribute, mixed $subject = null, ?AccessDecision $accessDecision = null): bool
            {
                return false;
            }
        });
    }
}
