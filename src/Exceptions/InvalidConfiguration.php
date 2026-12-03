<?php

declare(strict_types=1);

namespace CompertMe\PasswordPolicy\Exceptions;

use InvalidArgumentException;

/**
 * A policy setting is unknown, has the wrong type, or contradicts another
 * setting. Thrown early so a typo in a config file never goes unnoticed.
 */
final class InvalidConfiguration extends InvalidArgumentException {}
