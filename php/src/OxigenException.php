<?php

declare(strict_types=1);

namespace Oxigen\Auth;

/** A failure with a stable machine-readable code, plus the HTTP status and API error when there was one. */
final class OxigenException extends \RuntimeException
{
    public function __construct(public readonly string $errorCode, string $message, public readonly ?int $status = null, public readonly ?string $apiError = null)
    {
        parent::__construct($message);
    }
}
