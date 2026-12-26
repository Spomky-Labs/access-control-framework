<?php

declare(strict_types=1);

namespace AccessControl\Tests\Migration;

use AccessControl\AccessControlManager;
use AccessControl\AccessPolicyEvaluator;
use AccessControl\Bridge\Security\IsGrantedListener;
use AccessControl\Handler\AccessPolicyHandler;
use AccessControl\Requester\TokenStorageRequesterProvider;
use AccessControl\Strategy\PermitOverridesStrategy;
use AccessControl\Tests\Fixtures\FakeToken;
use AccessControl\Tests\Fixtures\FakeTokenStorage;
use AccessControl\Tests\Fixtures\FakeUser;
use AccessControl\Tests\Fixtures\StatusCodeController;
use AccessControl\Voter\RBAC\RoleHierarchy;
use AccessControl\Voter\RBAC\RoleVoter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ControllerArgumentsEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\GoneHttpException;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Throwable;
use function sprintf;

/**
 * #[IsGranted(statusCode:)] read by the component, which has to throw what Security throws since Symfony 8.2: the
 * exception class of that status, so that a catch block, an exception listener or an error page chosen by class keeps
 * working when the application moves from one stack to the other.
 */
final class IsGrantedStatusCodeTest extends TestCase
{
    /**
     * @param class-string<HttpException> $expectedClass
     */
    #[DataProvider('statusCodes')]
    public function testADenialThrowsTheClassOfItsStatusCode(string $controllerMethod, string $expectedClass, int $expectedStatusCode): void
    {
        $listener = $this->listener();
        $denial = $this->denial($listener, $controllerMethod);
        $thrownClass = $denial::class;

        static::assertSame($expectedClass, $thrownClass);
        static::assertSame($expectedStatusCode, $denial->getStatusCode());
    }

    /**
     * @return iterable<string, array{0: string, 1: class-string<HttpException>, 2: int}>
     */
    public static function statusCodes(): iterable
    {
        yield '404' => ['notFound', NotFoundHttpException::class, 404];
        yield '403' => ['forbidden', AccessDeniedHttpException::class, 403];
        yield '410' => ['goneWithAMessageAndACode', GoneHttpException::class, 410];
        yield 'a status without a class of its own' => ['aStatusWithoutItsOwnClass', HttpException::class, 418];
    }

    public function testTheMessageAndTheExceptionCodeAreKept(): void
    {
        $listener = $this->listener();
        $denial = $this->denial($listener, 'goneWithAMessageAndACode');

        static::assertSame('Gone for good.', $denial->getMessage());
        static::assertSame(7, $denial->getCode());
    }

    public function testAGrantedRequesterReachesTheController(): void
    {
        $listener = $this->listener();
        $listener->onKernelControllerArguments($this->event('granted'));
        $this->addToAssertionCount(1);
    }

    private function denial(IsGrantedListener $listener, string $controllerMethod): HttpException
    {
        try {
            $listener->onKernelControllerArguments($this->event($controllerMethod));
        } catch (HttpException $exception) {
            return $exception;
        } catch (Throwable $exception) {
            static::fail(sprintf('"%s()" threw "%s" instead of an HttpException.', $controllerMethod, $exception::class));
        }

        static::fail(sprintf('"%s()" was expected to be denied.', $controllerMethod));
    }

    private function event(string $controllerMethod): ControllerArgumentsEvent
    {
        return new ControllerArgumentsEvent(
            static::createStub(HttpKernelInterface::class),
            [new StatusCodeController(), $controllerMethod],
            [],
            Request::create('/'),
            null,
        );
    }

    private function listener(): IsGrantedListener
    {
        $tokenStorage = new FakeTokenStorage();
        $tokenStorage->setToken(new FakeToken(new FakeUser(roles: ['ROLE_ADMIN'])));
        $manager = new AccessControlManager([new PermitOverridesStrategy()], [new RoleVoter(new RoleHierarchy([]))]);

        return new IsGrantedListener(
            new TokenStorageRequesterProvider($tokenStorage),
            new AccessPolicyEvaluator([new AccessPolicyHandler($manager)]),
        );
    }
}
