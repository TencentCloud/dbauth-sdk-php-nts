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

use TencentCloud\DBAuth\Utils\Utils;

/**
 * Matcher for determining if an error requires user notification.
 */
class ErrorCodeMatcher
{
    /**
     * Error code prefixes and constants
     */
    const AUTH_FAILURE_PREFIX = 'AuthFailure.';
    const RESOURCE_NOT_FOUND_DATA_FLOW_AUTH_CLOSE = 'ResourceNotFound.DataFlowAuthClose';

    /**
     * Check if the error code requires user notification
     *
     * @param string|null $errorCode Error code from SDK exception
     * @return bool True if user should be notified, false otherwise
     */
    public static function isUserNotificationRequired(?string $errorCode): bool
    {
        if (Utils::isEmpty($errorCode)) {
            return false;
        }

        // ignoring case considerations
        $lowerErrorCode = strtolower($errorCode);

        return (strpos($lowerErrorCode, strtolower(self::AUTH_FAILURE_PREFIX)) === 0) ||
            ($lowerErrorCode === strtolower(self::RESOURCE_NOT_FOUND_DATA_FLOW_AUTH_CLOSE));
    }
}
