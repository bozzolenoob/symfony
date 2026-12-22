<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\Core\Authorization;

use Symfony\Bridge\Twig\Extension\SecurityExtension;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Bundle\FrameworkBundle\Controller\ControllerHelper;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Component\Security\Http\Attribute\IsGrantedContext;
use Symfony\Component\Security\Http\EventListener\IsGrantedAttributeListener;
use Symfony\Component\Security\Http\Firewall\AccessListener;
use Symfony\Contracts\Service\ResetInterface;
use Twig\Template;

/**
 * Decorates the original AccessDecisionManager class to log information
 * about the security voters and the decisions made by them.
 *
 * @author Javier Eguiluz <javier.eguiluz@gmail.com>
 *
 * @internal
 */
class TraceableAccessDecisionManager implements AccessDecisionManagerInterface, ResetInterface
{
    private ?string $strategy = null;
    /** @var array<VoterInterface> */
    private array $voters = [];
    private array $decisionLog = []; // All decision logs
    private array $currentLog = [];  // Logs being filled in
    private array $accessDecisionStack = [];

    public function __construct(
        private AccessDecisionManagerInterface $manager,
    ) {
    }

    /**
     * @param bool $allowMultipleAttributes This argument is deprecated since Symfony 8.2 and will be removed in 9.0
     */
    public function decide(TokenInterface $token, array $attributes, mixed $object = null, bool|AccessDecision|null $accessDecision = null, bool $allowMultipleAttributes = false): bool
    {
        if (\is_bool($accessDecision)) {
            $allowMultipleAttributes = $accessDecision;
            $accessDecision = null;
        }

        // Using a stack since decide can be called by voters
        $this->currentLog[] = [
            'attributes' => $attributes,
            'object' => $object,
            'voterDetails' => [],
            ...$this->getCallerAndTrace(),
        ];

        $accessDecision ??= end($this->accessDecisionStack) ?: new AccessDecision();
        $this->accessDecisionStack[] = $accessDecision;

        try {
            return $accessDecision->isGranted = $this->manager->decide($token, $attributes, $object, $accessDecision, $allowMultipleAttributes);
        } finally {
            array_pop($this->accessDecisionStack);
            $this->strategy = $accessDecision->strategy;
            $currentLog = array_pop($this->currentLog);
            if (isset($accessDecision->isGranted)) {
                $currentLog['result'] = $accessDecision->isGranted;
            }
            $this->decisionLog[] = $currentLog;
        }
    }

    public function addVoterVote(VoterInterface $voter, array $attributes, int $vote, array $reasons = []): void
    {
        $currentLogIndex = \count($this->currentLog) - 1;
        $this->currentLog[$currentLogIndex]['voterDetails'][] = [
            'voter' => $voter,
            'attributes' => $attributes,
            'vote' => $vote,
            'reasons' => $reasons,
        ];
        $this->voters[$voter::class] = $voter;
    }

    public function getStrategy(): string
    {
        return $this->strategy ?? '-';
    }

    /**
     * @return array<VoterInterface>
     */
    public function getVoters(): array
    {
        return $this->voters;
    }

    public function getDecisionLog(): array
    {
        return $this->decisionLog;
    }

    public function reset(): void
    {
        $this->strategy = null;
        $this->voters = [];
        $this->decisionLog = [];
    }

    private function getCallerAndTrace(): array
    {
        $frames = debug_backtrace(\DEBUG_BACKTRACE_IGNORE_ARGS | \DEBUG_BACKTRACE_PROVIDE_OBJECT, 12);
        $caller = null;
        $trace = [];

        for ($i = 1; isset($frames[$i]); ++$i) {
            $frame = $frames[$i];
            // The file and line belong to the call made by the next frame.
            $next = $frames[$i + 1] ?? [];
            $class = $next['class'] ?? null;

            if (null === $caller && null !== $class) {
                if (AccessListener::class === $class || IsGrantedAttributeListener::class === $class) {
                    $caller = ['name' => AccessListener::class === $class ? 'access_control' : '#[IsGranted]', 'file' => null, 'line' => null];

                    break;
                }

                if (is_a($class, AuthorizationCheckerInterface::class, true) || is_a($class, AccessDecisionManagerInterface::class, true)
                    || \in_array($class, [Security::class, AbstractController::class, ControllerHelper::class, SecurityExtension::class, IsGrantedContext::class], true)
                ) {
                    continue;
                }
            }

            if (Template::class === $class || !isset($frame['file'], $frame['line'])) {
                continue;
            }

            $file = $frame['file'];
            $line = $frame['line'];
            $name = null;
            if (($next['object'] ?? null) instanceof Template) {
                $template = $next['object'];
                foreach ($template->getDebugInfo() as $compiledLine => $sourceLine) {
                    if ($compiledLine <= $line) {
                        $name = $template->getTemplateName();
                        $file = $template->getSourceContext()->getPath() ?: null;
                        $line = $sourceLine;

                        break;
                    }
                }
            }

            if (null === $caller) {
                $caller = ['name' => $name ?? basename($file), 'file' => $file, 'line' => $line];
            } elseif (null !== $file) {
                $trace[] = compact('file', 'line');
                if (3 === \count($trace)) {
                    break;
                }
            }
        }

        return compact('caller', 'trace');
    }
}
