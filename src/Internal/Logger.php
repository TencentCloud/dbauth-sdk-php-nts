<?php
/**
 * Copyright (c) 2024 Tencent Cloud
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

namespace TencentCloud\DBAuth\Internal;

use InvalidArgumentException;
use TencentCloud\DBAuth\Utils\Utils;


/**
 * Logger class for DBAuth SDK
 *
 * Provides centralized logging with configurable log levels.
 * Default log level is DEBUG.
 */
class Logger
{
    // Log levels
    public const DEBUG = 0;
    public const INFO = 1;
    public const WARNING = 2;
    public const ERROR = 3;

    /**
     * Current log level
     * @var int
     */
    private static int $logLevel = 0;  // self::DEBUG

    /**
     * Log prefix for identification
     */
    public const LOG_PREFIX = 'DBAuth';

    /**
     * Log level names
     * @var array<int, string>
     */
    private static array $levelNames = [
        self::DEBUG   => 'DEBUG',
        self::INFO    => 'INFO',
        self::WARNING => 'WARNING',
        self::ERROR   => 'ERROR',
    ];

    /**
     * Minimum valid log level
     */
    public const MIN_LEVEL = self::DEBUG;

    /**
     * Maximum valid log level
     */
    public const MAX_LEVEL = self::ERROR;

    /**
     * Set log level
     *
     * @param int $level Log level (DEBUG, INFO, WARNING, ERROR)
     * @return void
     * @throws InvalidArgumentException If log level is invalid
     */
    public static function setLogLevel(int $level): void
    {
        if ($level < self::MIN_LEVEL || $level > self::MAX_LEVEL) {
            throw new InvalidArgumentException(
                sprintf('Invalid log level: %d. Must be between %d and %d.', $level, self::MIN_LEVEL, self::MAX_LEVEL)
            );
        }
        self::$logLevel = $level;
    }

    /**
     * Get current log level
     *
     * @return int Current log level
     */
    public static function getLogLevel(): int
    {
        return self::$logLevel;
    }

    /**
     * Log a message
     *
     * @param int $level Log level
     * @param string $message Log message
     * @param array $context Context data
     * @return void
     */
    private static function log(int $level, string $message, array $context = []): void
    {
        if ($level < self::$logLevel) {
            return;
        }

        // Use Utils::getFormattedTime to get China timezone time with milliseconds
        $timestamp = Utils::getFormattedTime();

        // get log level
        if (!isset(self::$levelNames[$level])) {
            return;
        }
        $levelName = self::$levelNames[$level];

        // Format context if provided
        $contextStr = '';
        if (!empty($context)) {
            $encodedContext = json_encode($context, JSON_UNESCAPED_UNICODE);
            if ($encodedContext === false) {
                $contextStr = '[JSON_ERROR: ' . json_last_error_msg() . ']';
            } else {
                $contextStr = ' ' . $encodedContext;
            }
        }

        $logMessage = sprintf(
            "[%s] [%s] [%s] %s%s",
            $timestamp,
            $levelName,
            self::LOG_PREFIX,
            $message,
            $contextStr
        );

        // 0 = message is sent to PHP's system logger (php.ini error_log)
        error_log($logMessage, 0);
    }

    /**
     * Log DEBUG message
     *
     * @param string $message Log message
     * @param array $context Context data
     * @return void
     */
    public static function debug(string $message, array $context = []): void
    {
        self::log(self::DEBUG, $message, $context);
    }

    /**
     * Log INFO message
     *
     * @param string $message Log message
     * @param array $context Context data
     * @return void
     */
    public static function info(string $message, array $context = []): void
    {
        self::log(self::INFO, $message, $context);
    }

    /**
     * Log WARNING message
     *
     * @param string $message Log message
     * @param array $context Context data
     * @return void
     */
    public static function warning(string $message, array $context = []): void
    {
        self::log(self::WARNING, $message, $context);
    }

    /**
     * Log ERROR message
     *
     * @param string $message Log message
     * @param array $context Context data
     * @return void
     */
    public static function error(string $message, array $context = []): void
    {
        self::log(self::ERROR, $message, $context);
    }
}
