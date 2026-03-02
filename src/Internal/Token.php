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

/**
 * Immutable Token object.
 */
class Token
{
    /**
     * @var string Authentication token (database password)
     */
    private string $authToken;

    /**
     * @var int Expiration time in milliseconds
     */
    private int $expires;

    /**
     * Constructor
     *
     * @param string $authToken Authentication token
     * @param int $expires Expiration time in milliseconds
     */
    public function __construct(string $authToken, int $expires)
    {
        $this->authToken = $authToken;
        $this->expires = $expires;
    }

    /**
     * Get authentication token
     *
     * @return string
     */
    public function getAuthToken(): string
    {
        return $this->authToken;
    }

    /**
     * Get expiration time
     *
     * @return int Expiration time in milliseconds
     */
    public function getExpires(): int
    {
        return $this->expires;
    }

    /**
     * Check if token is expired
     *
     * @param int $currentTime Current time in milliseconds
     * @return bool True if expired, false otherwise
     */
    public function isExpired(int $currentTime): bool
    {
        return $currentTime >= $this->expires;
    }
}
