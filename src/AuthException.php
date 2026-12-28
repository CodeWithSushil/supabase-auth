<?php

declare(strict_types=1);

namespace Supabase\Auth;

use RuntimeException;

final class AuthException extends RuntimeException
{
    public function __construct(
        string $message,
        public readonly int $statusCode,
        public readonly array|string|null $responseBody = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $statusCode, $previous);
    }
}
