<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Exceptions;

use RuntimeException;

/**
 * The breach source could not give an answer: network error, timeout, or an
 * unexpected response. The password's status is unknown, not "safe".
 */
final class BreachCheckUnavailable extends RuntimeException {}
