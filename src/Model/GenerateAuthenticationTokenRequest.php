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

namespace TencentCloud\DBAuth\Model;

use TencentCloud\Common\Credential;
use TencentCloud\Common\Profile\ClientProfile;

/**
 * Request object for generating authentication token.
 */
class GenerateAuthenticationTokenRequest
{
    /**
     * @var string Database region
     */
    private string $region;

    /**
     * @var string Database instance ID
     */
    private string $instanceId;

    /**
     * @var string Database username
     */
    private string $userName;

    /**
     * @var Credential Tencent Cloud credential
     */
    private Credential $credential;

    /**
     * @var ClientProfile|null Client profile (optional)
     */
    private ?ClientProfile $clientProfile;

    /**
     * Constructor (package-private, use builder pattern)
     * Note: In PHP, we cannot have truly private constructors accessible only to Builder.
     * This constructor should only be called by GenerateAuthenticationTokenRequestBuilder class.
     *
     * @param GenerateAuthenticationTokenRequestBuilder $builder Builder instance
     * @internal
     */
    public function __construct(GenerateAuthenticationTokenRequestBuilder $builder)
    {
        $this->region = $builder->getRegion();
        $this->instanceId = $builder->getInstanceId();
        $this->userName = $builder->getUserName();
        $this->credential = $builder->getCredential();
        $this->clientProfile = $builder->getClientProfile();
    }

    /**
     * Create a new builder
     *
     * @return GenerateAuthenticationTokenRequestBuilder
     */
    public static function builder(): GenerateAuthenticationTokenRequestBuilder
    {
        return new GenerateAuthenticationTokenRequestBuilder();
    }

    /**
     * Get region
     *
     * @return string
     */
    public function getRegion(): string
    {
        return $this->region;
    }

    /**
     * Get instance ID
     *
     * @return string
     */
    public function getInstanceId(): string
    {
        return $this->instanceId;
    }

    /**
     * Get username
     *
     * @return string
     */
    public function getUserName(): string
    {
        return $this->userName;
    }

    /**
     * Get credential
     *
     * @return Credential
     */
    public function getCredential(): Credential
    {
        return $this->credential;
    }

    /**
     * Get client profile
     *
     * @return ClientProfile|null
     */
    public function getClientProfile(): ?ClientProfile
    {
        return $this->clientProfile;
    }
}