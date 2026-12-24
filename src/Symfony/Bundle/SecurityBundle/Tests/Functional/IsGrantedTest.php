<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Bundle\SecurityBundle\Tests\Functional;

use PHPUnit\Framework\Attributes\TestWith;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\ExpressionLanguage\Expression;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcherInterface;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\MapRequestPayload;
use Symfony\Component\HttpKernel\Controller\ArgumentResolver\RequestPayloadValueResolver;
use Symfony\Component\HttpKernel\Controller\ValueResolverInterface;
use Symfony\Component\HttpKernel\ControllerMetadata\ArgumentMetadata;
use Symfony\Component\HttpKernel\Event\ControllerArgumentsEvent;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\Voter;
use Symfony\Component\Security\Http\Attribute\IsGranted;

class IsGrantedTest extends AbstractWebTestCase
{
    public function testLoadingTheCollectorDoesNotInstantiateRequestMatchers()
    {
        CountingMatcher::$instances = 0;
        $client = $this->createClient(['test_case' => 'IsGranted', 'root_config' => 'config_requirements.yml', 'debug' => true]);
        $client->getContainer()->get('test.service_container')->get('data_collector.security');

        $this->assertSame(0, CountingMatcher::$instances);
    }

    #[TestWith([false])]
    #[TestWith([true])]
    public function testProfileUsesTheReplacementController(bool $clearAttributes)
    {
        $client = $this->createClient(['test_case' => 'IsGranted', 'root_config' => 'config_requirements.yml', 'debug' => true]);
        $client->request('GET', $clearAttributes ? '/posts?clear=1' : '/posts');

        $this->assertSame(200, $client->getResponse()->getStatusCode());
        $this->assertSame($clearAttributes ? [] : [
            ['source' => ReplacementController::class.'::list', 'attribute' => 'PUBLIC_ACCESS', 'subject' => null],
        ], $client->getProfile()->getCollector('security')->getAccessRequirements());
    }

    #[TestWith(['list'])]
    #[TestWith(['restricted'])]
    public function testExplicitAttributesAreNotAttributedToTheReplacementMethod(string $method)
    {
        $client = $this->createClient(['test_case' => 'IsGranted', 'root_config' => 'config_requirements.yml', 'debug' => true]);
        $client->request('GET', '/posts?override='.$method);

        $this->assertSame(401, $client->getResponse()->getStatusCode());
        $this->assertSame([
            ['source' => 'Controller', 'attribute' => 'ROLE_OVERRIDE', 'subject' => null],
        ], $client->getProfile()->getCollector('security')->getAccessRequirements());
    }

    public function testChannelRedirectDoesNotRecordAnAuthorizationLookup()
    {
        $client = $this->createClient(['test_case' => 'IsGranted', 'root_config' => 'config_requirements.yml', 'debug' => true]);
        $client->request('GET', '/reports/secure');

        $this->assertSame(301, $client->getResponse()->getStatusCode());
        $collector = $client->getProfile()->getCollector('security');
        $this->assertCount(0, $collector->getAccessDecisionLog());
        $this->assertSame([['source' => ReportController::class, 'attribute' => 'ROLE_ACCOUNTANT', 'subject' => null]], $collector->getAccessRequirements());
    }

    #[TestWith(['DELETE', 3])]
    #[TestWith(['GET', 2])]
    public function testProfileIncludesRequirementsAfterAnEarlyDenial(string $method, int $count)
    {
        $client = $this->createClient(['test_case' => 'IsGranted', 'root_config' => 'config_requirements.yml', 'debug' => true]);
        $client->request($method, '/reports/42');

        $this->assertSame(401, $client->getResponse()->getStatusCode());
        $collector = $client->getProfile()->getCollector('security');
        $this->assertCount(1, $collector->getAccessDecisionLog());
        $requirements = $collector->getAccessRequirements();
        $this->assertCount($count, $requirements);
        $this->assertSame('access_control #2', $requirements[0]['source']);
        $this->assertSame('ROLE_USER', $requirements[0]['attribute']);
        $this->assertSame(ReportController::class, $requirements[1]['source']);
        $this->assertSame('ROLE_ACCOUNTANT', $requirements[1]['attribute']);
        if ('DELETE' === $method) {
            $this->assertSame(ReportController::class.'::show', $requirements[2]['source']);
            $this->assertSame('REPORT_DELETE', $requirements[2]['attribute']);
            $this->assertSame('report', $requirements[2]['subject']);
        }
    }

    #[TestWith(['config.yml'])]
    #[TestWith(['config_decorated.yml'])]
    public function testVoterReceivesThePayloadMappedFromTheRequest(string $rootConfig)
    {
        $client = $this->createClient(['test_case' => 'IsGranted', 'root_config' => $rootConfig]);

        $client->request('POST', '/post', [], [], ['CONTENT_TYPE' => 'application/json'], '{"title": "allowed"}');
        $this->assertSame(200, $client->getResponse()->getStatusCode());
        $this->assertSame('allowed', $client->getResponse()->getContent());

        $client->request('POST', '/post', [], [], ['CONTENT_TYPE' => 'application/json'], '{"title": "denied"}');
        $this->assertSame(403, $client->getResponse()->getStatusCode());
    }

    public function testChecksWorkWithoutTheSerializer()
    {
        $client = $this->createClient(['test_case' => 'IsGranted', 'root_config' => 'config_no_serializer.yml']);

        $client->request('GET', '/posts');
        $this->assertSame(200, $client->getResponse()->getStatusCode());
        $this->assertSame('posts', $client->getResponse()->getContent());
    }

    public function testChecksRunInTheOrderTheyAreDeclared()
    {
        $client = $this->createClient(['test_case' => 'IsGranted', 'root_config' => 'config.yml']);

        $client->request('POST', '/post/closed', [], [], ['CONTENT_TYPE' => 'application/json'], '{"title": ');
        $this->assertSame(403, $client->getResponse()->getStatusCode());

        $client->request('POST', '/post/closed-after-mapping', [], [], ['CONTENT_TYPE' => 'application/json'], '{"title": ');
        $this->assertSame(400, $client->getResponse()->getStatusCode());
    }
}

class IsGrantedPost
{
    public function __construct(
        public string $title,
    ) {
    }
}

class IsGrantedPostController
{
    #[IsGranted('POST_CREATE', 'post', statusCode: 403)]
    public function create(#[MapRequestPayload] IsGrantedPost $post): Response
    {
        return new Response($post->title);
    }

    #[IsGranted('POST_CLOSED', statusCode: 403)]
    #[IsGranted('POST_CREATE', 'post', statusCode: 403)]
    public function closed(#[MapRequestPayload] IsGrantedPost $post): Response
    {
        return new Response($post->title);
    }

    #[IsGranted('PUBLIC_ACCESS')]
    public function list(): Response
    {
        return new Response('posts');
    }

    #[IsGranted('POST_CREATE', 'post', statusCode: 403)]
    #[IsGranted('POST_CLOSED', statusCode: 403)]
    public function closedAfterMapping(#[MapRequestPayload] IsGrantedPost $post): Response
    {
        return new Response($post->title);
    }
}

class IsGrantedPostVoter extends Voter
{
    protected function supports(string $attribute, mixed $subject): bool
    {
        return 'POST_CREATE' === $attribute && $subject instanceof IsGrantedPost;
    }

    protected function voteOnAttribute(string $attribute, mixed $subject, TokenInterface $token, ?Vote $vote = null): bool
    {
        return 'allowed' === $subject->title;
    }
}

class IsGrantedDecoratingValueResolver implements ValueResolverInterface, EventSubscriberInterface
{
    public function __construct(
        private RequestPayloadValueResolver $inner,
    ) {
    }

    public function resolve(Request $request, ArgumentMetadata $argument): iterable
    {
        return $this->inner->resolve($request, $argument);
    }

    public function onKernelControllerArguments(ControllerArgumentsEvent $event): void
    {
        $this->inner->onKernelControllerArguments($event);
    }

    public static function getSubscribedEvents(): array
    {
        return RequestPayloadValueResolver::getSubscribedEvents();
    }
}

#[IsGranted('ROLE_ACCOUNTANT')]
class ReportController
{
    public function __construct()
    {
        throw new \LogicException('The profiler must not instantiate the controller.');
    }

    #[IsGranted('REPORT_DELETE', subject: 'report', methods: 'DELETE')]
    public function show(string $report): Response
    {
        return new Response();
    }
}

class ReplacementController
{
    public function onKernelController(ControllerEvent $event): void
    {
        if ('list_posts' === $event->getRequest()->attributes->get('_route')) {
            $query = $event->getRequest()->query;
            $event->setController([$this, 'restricted' === $query->get('override') ? 'restricted' : 'list'], match (true) {
                $query->has('clear') => [],
                $query->has('override') => [new IsGranted('ROLE_OVERRIDE')],
                default => null,
            });
        }
    }

    #[IsGranted(new Expression('true'))]
    public function restricted(): Response
    {
        return new Response();
    }

    #[IsGranted('PUBLIC_ACCESS')]
    public function list(): Response
    {
        return new Response('replacement');
    }
}

class CountingMatcher implements RequestMatcherInterface
{
    public static int $instances = 0;

    public function __construct()
    {
        ++self::$instances;
    }

    public function matches(Request $request): bool
    {
        return false;
    }
}
