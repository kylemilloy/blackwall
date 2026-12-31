<?php

declare(strict_types=1);

namespace Blackwall\Blackwall\Exceptions;

use RuntimeException;

/**
 * Blackwall is set up wrongly. Never caught here, because letting requests through would leave the application open
 * without anyone noticing.
 */
final class Misconfigured extends RuntimeException {}
