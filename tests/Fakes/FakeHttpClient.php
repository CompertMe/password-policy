<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Tests\Fakes;

use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

/**
 * A PSR-18 client that never touches the network: it records every request
 * and answers with the response (or failure) the test set up.
 */
final class FakeHttpClient implements ClientInterface
{
    /** @var list<RequestInterface> */
    public array $requests = [];

    private function __construct(
        private readonly ?ResponseInterface $response,
        private readonly bool $fails,
    ) {}

    public static function answering(ResponseInterface $response): self
    {
        return new self($response, false);
    }

    public static function failing(): self
    {
        return new self(null, true);
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;

        if ($this->fails) {
            throw new class('Connection timed out') extends RuntimeException implements ClientExceptionInterface {};
        }

        return $this->response;
    }
}
