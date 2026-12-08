<?php

declare(strict_types=1);

namespace Humanymous\Adapter\Php;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Thin PSR-15 middleware bridging PSR-7 requests to `humanymous-adapter-php-pilot`.
 *
 * Security decisions, scoring, and durable audit stay exclusively in the
 * local Rust `humanymous-authority` service. Any bridge, framing, or authority
 * error fails closed without invoking the downstream `$handler`.
 */
final class HumanymousMiddleware implements MiddlewareInterface
{
    private const DEFAULT_MAX_BODY_BYTES = 1_048_576;

    /**
     * @param string $pilotBinary Absolute path to `humanymous-adapter-php-pilot`.
     * @param string $configPath Absolute path to the supervisor-provisioned private JSON config.
     * @param ResponseFactoryInterface $responseFactory PSR-17 response factory.
     * @param StreamFactoryInterface $streamFactory PSR-17 stream factory.
     * @param int $maxBodyBytes Maximum complete request body bytes (<= 1 MiB).
     */
    public function __construct(
        private readonly string $pilotBinary,
        private readonly string $configPath,
        private readonly ResponseFactoryInterface $responseFactory,
        private readonly StreamFactoryInterface $streamFactory,
        private readonly int $maxBodyBytes = self::DEFAULT_MAX_BODY_BYTES,
    ) {
        if ($this->maxBodyBytes < 0 || $this->maxBodyBytes > self::DEFAULT_MAX_BODY_BYTES) {
            throw new \InvalidArgumentException('maxBodyBytes must be within 0..=1048576');
        }
    }

    public function process(
        ServerRequestInterface $request,
        RequestHandlerInterface $handler,
    ): ResponseInterface {
        $method = strtoupper($request->getMethod());
        $upgradeHeader = $request->getHeaderLine('Upgrade');
        if ($method === 'CONNECT' || $upgradeHeader !== '') {
            return $this->errorResponse(400, 'unsupported_request_mode');
        }
        if ($request->getHeaderLine('Transfer-Encoding') !== '') {
            return $this->errorResponse(400, 'unsupported_framing');
        }

        $bodyBytes = $this->readBoundedBody($request);
        if ($bodyBytes === null) {
            return $this->errorResponse(413, 'body_exceeds_limit');
        }

        $contentLength = $request->hasHeader('Content-Length')
            ? $request->getHeaderLine('Content-Length')
            : null;
        if ($contentLength !== null && (int) $contentLength !== strlen($bodyBytes)) {
            return $this->errorResponse(400, 'body_length_mismatch');
        }

        $headers = [];
        foreach ($request->getHeaders() as $name => $values) {
            if (self::isInternalHeader((string) $name)) {
                continue;
            }
            foreach ($values as $value) {
                $headers[] = [(string) $name, (string) $value];
            }
        }

        $payload = json_encode([
            'method' => $method,
            'target' => $request->getRequestTarget(),
            'authority' => $request->getHeaderLine('Host'),
            'headers' => $headers,
            'bodyBase64' => base64_encode($bodyBytes),
            'contentLength' => $contentLength,
            'aborted' => connection_aborted() !== 0,
            'upgrade' => false,
        ], JSON_THROW_ON_ERROR);

        $outcome = $this->invokePilot($payload);
        if ($outcome === null) {
            return $this->errorResponse(503, 'authority_unavailable');
        }

        $allowOrigin = ($outcome['allowOrigin'] ?? false) === true;
        $verdict = (string) ($outcome['verdict'] ?? 'ERROR');
        $status = (int) ($outcome['status'] ?? 503);
        $reason = (string) ($outcome['reason'] ?? 'authority_unavailable');

        if ($allowOrigin && $verdict === 'ALLOW' && $status === 200) {
            $cleanRequest = $request->withBody($this->streamFactory->createStream($bodyBytes));
            foreach (array_keys($cleanRequest->getHeaders()) as $headerName) {
                if (self::isInternalHeader((string) $headerName)) {
                    $cleanRequest = $cleanRequest->withoutHeader((string) $headerName);
                }
            }
            return $handler->handle($cleanRequest);
        }

        if ($status < 400 || $status > 599) {
            $status = 503;
        }
        return $this->errorResponse($status, $reason);
    }

    private function readBoundedBody(ServerRequestInterface $request): ?string
    {
        $stream = $request->getBody();
        if ($stream->isSeekable()) {
            $stream->rewind();
        }
        $buffer = '';
        while (!$stream->eof()) {
            $chunk = $stream->read(8192);
            if ($chunk === '') {
                break;
            }
            $buffer .= $chunk;
            if (strlen($buffer) > $this->maxBodyBytes) {
                return null;
            }
        }
        return $buffer;
    }

    /**
     * @return array{verdict?:string,status?:int,allowOrigin?:bool,reason?:string}|null
     */
    private function invokePilot(string $payload): ?array
    {
        if (!is_file($this->pilotBinary) || !is_file($this->configPath)) {
            return null;
        }
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $process = @proc_open(
            [$this->pilotBinary, 'evaluate', '--config', $this->configPath],
            $descriptors,
            $pipes,
        );
        if (!is_resource($process)) {
            return null;
        }
        fwrite($pipes[0], $payload);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);
        if ($stdout === false || $stdout === '') {
            return null;
        }
        $decoded = json_decode($stdout, true);
        if (!is_array($decoded)) {
            return null;
        }
        if ($exitCode !== 0 && (($decoded['allowOrigin'] ?? false) === true)) {
            return null;
        }
        return $decoded;
    }

    private function errorResponse(int $status, string $reason): ResponseInterface
    {
        $body = json_encode(['error' => $reason], JSON_THROW_ON_ERROR);
        return $this->responseFactory
            ->createResponse($status)
            ->withHeader('Content-Type', 'application/json')
            ->withHeader('Cache-Control', 'no-store')
            ->withBody($this->streamFactory->createStream($body));
    }

    private static function isInternalHeader(string $name): bool
    {
        $lower = strtolower($name);
        return str_starts_with($lower, 'x-humanymous-')
            || str_starts_with($lower, 'x-forwarded-')
            || in_array($lower, ['forwarded', 'cf-connecting-ip', 'true-client-ip', 'x-real-ip'], true);
    }
}
