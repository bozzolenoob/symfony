<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Bundle\SecurityBundle\Tests\Debug;

use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\Debug\AccessRequirements;
use Symfony\Bundle\SecurityBundle\Debug\TraceableAccessControlMatcher;
use Symfony\Bundle\SecurityBundle\Debug\TraceableAccessMap;
use Symfony\Component\ExpressionLanguage\Expression;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcherInterface;
use Symfony\Component\Security\Http\AccessMap;
use Symfony\Component\Security\Http\Attribute\IsGranted;

class AccessRequirementsTest extends TestCase
{
    public function testCollectionDoesNotReplayMatchersOrMixRequests()
    {
        $matches = new \WeakMap();
        $matcher = $this->createMock(RequestMatcherInterface::class);
        $matcher->expects($this->exactly(2))->method('matches')->willReturn(true, false);
        $map = new AccessMap();
        $map->add(new TraceableAccessControlMatcher($matcher, 1, $matches), ['ROLE_USER']);
        $requirements = new AccessRequirements([]);
        $trace = new TraceableAccessMap($map, $matches, $requirements);
        $first = new Request();
        $second = new Request();

        $this->assertSame([['ROLE_USER'], null], $trace->getPatterns($first));
        $this->assertSame([null, null], $trace->getPatterns($second));
        $this->assertSame([], $requirements->collect($second));
        $this->assertSame([['source' => 'access_control #1', 'attribute' => 'ROLE_USER', 'subject' => 'Request']], $requirements->collect($first));
    }

    public function testInheritedMethodOnHeadRequest()
    {
        $request = Request::create('/', 'HEAD');
        $request->attributes->set('_controller', [ChildController::class, 'show']);

        $this->assertSame([
            ['source' => ChildController::class, 'attribute' => 'ROLE_USER', 'subject' => null],
            ['source' => ParentController::class.'::show', 'attribute' => 'ROLE_USER', 'subject' => 'report'],
        ], (new AccessRequirements([]))->collect($request));
    }

    public function testCollectingUnreachedDeclarationsDoesNotEvaluateArguments()
    {
        CountingExpression::$calls = 0;
        $request = new Request();
        $request->attributes->set('_controller', [
            UnreachedController::class,
            'show',
        ]);

        $requirements = (new AccessRequirements([]))->collect($request);

        $this->assertSame(0, CountingExpression::$calls);
        $this->assertSame(['Unavailable', 'Unavailable', 'ROLE_USER'], array_column($requirements, 'attribute'));
    }

    public function testAnUnreachedCustomAttributeConstructorIsNotCalled()
    {
        $request = new Request();
        $request->attributes->set('_controller', #[CustomRequirement] static fn () => null);

        $this->assertSame(CustomRequirement::class.' (unavailable)', (new AccessRequirements([]))->collect($request)[0]['attribute']);
    }

    public function testUnknownServiceIsDistinguishedFromAnUnrestrictedController()
    {
        $request = new Request();
        $request->attributes->set('_controller', 'unknown.controller::show');

        $this->assertSame('Unavailable', (new AccessRequirements([]))->collect($request)[0]['attribute']);
    }
}

class ParentController
{
    #[IsGranted('ROLE_USER', subject: 'report', methods: 'GET')]
    public function show(string $report): void
    {
    }
}

#[IsGranted('ROLE_USER')]
class ChildController extends ParentController
{
}

#[\Attribute]
class CustomRequirement extends IsGranted
{
    public function __construct()
    {
        throw new \LogicException('The profiler must not instantiate custom attributes.');
    }
}

class CountingExpression extends Expression
{
    public static int $calls = 0;

    public function __construct()
    {
        ++self::$calls;
        parent::__construct('true');
    }
}

class UnreachedController
{
    #[IsGranted(new CountingExpression())]
    #[IsGranted('EDIT', subject: [new CountingExpression()])]
    #[IsGranted('ROLE_USER')]
    public function show(): void
    {
    }
}
