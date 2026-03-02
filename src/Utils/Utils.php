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

namespace TencentCloud\DBAuth\Utils;

use Exception;
use TencentCloud\DBAuth\Internal\Constants;

/**
 * Utility functions for the DBAuth SDK.
 */
class Utils
{
    /**
     * Get current time in milliseconds
     *
     * @return int Current time in milliseconds
     */
    public static function getCurrentTimeMillis(): int
    {
        return (int)(microtime(true) * 1000);
    }

    /**
     * Check if a string is empty
     *
     * @param string|null $str String to check
     * @return bool True if empty, false otherwise
     */
    public static function isEmpty(?string $str): bool
    {
        return $str === null || $str === '';
    }

    /**
     * Convert URL-safe Base64 to standard Base64
     *
     * @param string $data URL-safe Base64 string
     * @return string Standard Base64 string
     */
    public static function urlSafeBase64ToStandard(string $data): string
    {
        $data = str_replace(['-', '_'], ['+', '/'], $data);

        // Add padding if needed
        $mod = strlen($data) % 4;
        if ($mod !== 0) {
            $data .= str_repeat('=', 4 - $mod);
        }

        return $data;
    }

    /**
     * Generates the input file path based on the token key.
     *
     * @param string $region the region
     * @param string $instanceId the instance ID
     * @param string $userName the user name
     * @return string|null the input file path
     */
    public static function generateInputFilePath(string $region, string $instanceId, string $userName): ?string
    {

        // Blacklist filtering: check for dangerous characters
        if (!self::isPathComponentSafe($region) ||
            !self::isPathComponentSafe($instanceId) ||
            !self::isPathComponentSafe($userName)) {
            return null;
        }

        $path = Constants::INPUT_PATH_DIR .
            $region . Constants::DELIMITER .
            $instanceId . Constants::DELIMITER .
            $userName . '.pwd';

        // Get current working directory (similar to System.getProperty("user.dir"))
        $workingDir = getcwd();
        if ($workingDir === false) {
            return null;
        }

        $fullPath = $workingDir . DIRECTORY_SEPARATOR . $path;

        // Verify that the final path is within the expected directory (prevent path traversal attacks)
        $expectedBase = $workingDir . DIRECTORY_SEPARATOR . Constants::INPUT_PATH_DIR;
        if (!self::isPathWithinBase($fullPath, $expectedBase)) {
            return null;
        }

        return $fullPath;
    }

    /**
     * Check if a path component is safe (blacklist filtering)
     *
     * @param string $component the path component
     * @return bool whether it is safe
     */
    private static function isPathComponentSafe(string $component): bool
    {
        // Dangerous characters/patterns blacklist
        $dangerousPatterns = [
            '..',           // Path traversal
            '/',            // Unix path separator
            '\\',           // Windows path separator
            "\0",           // Null byte
            "\n",           // Newline
            "\r",           // Carriage return
            ':',            // Windows drive letter/ADS stream
            '*',            // Wildcard
            '?',            // Wildcard
            '"',            // Special character
            '<',            // Special character
            '>',            // Special character
            '|',            // Pipe character
        ];

        foreach ($dangerousPatterns as $pattern) {
            if (strpos($component, $pattern) !== false) {
                return false;
            }
        }

        // Check if empty or contains only whitespace
        if (trim($component) === '') {
            return false;
        }

        return true;
    }

    /**
     * Verify that a path is within the specified base directory (prevent path traversal)
     *
     * @param string $path the path to verify
     * @param string $base the base directory path
     * @return bool whether the path is within the base directory
     */
    private static function isPathWithinBase(string $path, string $base): bool
    {
        // Normalize paths (handle . and .. etc.)
        $normalizedPath = self::normalizePath($path);
        $normalizedBase = self::normalizePath($base);

        if ($normalizedPath === null || $normalizedBase === null) {
            return false;
        }

        // Ensure path starts with base directory
        return strpos($normalizedPath, $normalizedBase) === 0;
    }

    /**
     * Normalize a path (does not require the path to exist)
     *
     * @param string $path the original path
     * @return string|null the normalized path, or null on failure
     */
    private static function normalizePath(string $path): ?string
    {
        // Remove null bytes and other control characters
        $path = preg_replace('/[\x00-\x1f]/', '', $path);

        // Unify directory separators
        $path = str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $path);

        // Parse . and ..
        $parts = explode(DIRECTORY_SEPARATOR, $path);
        $normalized = [];

        foreach ($parts as $part) {
            if ($part === '' || $part === '.') {
                continue;
            }
            if ($part === '..') {
                if (empty($normalized)) {
                    return null; // Attempted to go out of bounds
                }
                array_pop($normalized);
            } else {
                $normalized[] = $part;
            }
        }

        return DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $normalized);
    }

    /**
     * Generate timestamp in China timezone (Asia/Shanghai) with milliseconds precision
     * This method abstracts the common time formatting logic used across the codebase
     *
     * @return string Formatted timestamp in 'Y-m-d H:i:s.v' format (China timezone)
     */
    public static function getFormattedTime(): string
    {
        $dateTime = new \DateTime('now', new \DateTimeZone('Asia/Shanghai'));
        
        // Use format('v') to get milliseconds directly
        return $dateTime->format('Y-m-d H:i:s.v');
    }
}