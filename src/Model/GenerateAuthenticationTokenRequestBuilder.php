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
use TencentCloud\Common\Exception\TencentCloudSDKException;
use TencentCloud\DBAuth\Utils\Utils;
use TencentCloud\DBAuth\Internal\ErrorCodes;

/**
 * Builder for GenerateAuthenticationTokenRequest
 */
class GenerateAuthenticationTokenRequestBuilder
{
    /**
     * @var string|null
     */
    private ?string $region = null;

    /**
     * @var string|null
     */
    private ?string $instanceId = null;

    /**
     * @var string|null
     */
    private ?string $userName = null;

    /**
     * @var Credential|null
     */
    private ?Credential $credential = null;

    /**
     * @var ClientProfile|null
     */
    private ?ClientProfile $clientProfile = null;

    /**
     * Get region
     *
     * @return string|null
     */
    public function getRegion(): ?string
    {
        return $this->region;
    }

    /**
     * Get instance ID
     *
     * @return string|null
     */
    public function getInstanceId(): ?string
    {
        return $this->instanceId;
    }

    /**
     * Get username
     *
     * @return string|null
     */
    public function getUserName(): ?string
    {
        return $this->userName;
    }

    /**
     * Get credential
     *
     * @return Credential|null
     */
    public function getCredential(): ?Credential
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

    /**
     * Set region
     *
     * @param string $region Database region
     * @return $this
     */
    public function region(string $region): self
    {
        $this->region = $region;
        return $this;
    }

    /**
     * Set instance ID
     *
     * @param string $instanceId Database instance ID
     * @return $this
     */
    public function instanceId(string $instanceId): self
    {
        $this->instanceId = $instanceId;
        return $this;
    }

    /**
     * Set username
     *
     * @param string $userName Database username
     * @return $this
     */
    public function userName(string $userName): self
    {
        $this->userName = $userName;
        return $this;
    }

    /**
     * Set credential
     *
     * @param Credential $credential Tencent Cloud credential
     * @return $this
     */
    public function credential(Credential $credential): self
    {
        $this->credential = $credential;
        return $this;
    }

    /**
     * Set client profile
     *
     * @param ClientProfile $clientProfile Client profile
     * @return $this
     */
    public function clientProfile(ClientProfile $clientProfile): self
    {
        $this->clientProfile = $clientProfile;
        return $this;
    }

    /**
     * Validate and build request
     *
     * @return GenerateAuthenticationTokenRequest
     * @throws TencentCloudSDKException
     */
    public function build(): GenerateAuthenticationTokenRequest
    {
        $this->validate();
        return new GenerateAuthenticationTokenRequest($this);
    }

    /**
     * Validate required fields
     *
     * @return void
     * @throws TencentCloudSDKException
     */
    private function validate(): void
    {
        if (Utils::isEmpty($this->region)) {
            throw new TencentCloudSDKException(
                ErrorCodes::INVALIDPARAMETER_RESOURCEREGIONERROR,
                'The region is invalid.'
            );
        }

        if (Utils::isEmpty($this->instanceId)) {
            throw new TencentCloudSDKException(
                ErrorCodes::INVALIDPARAMETER_RESOURCEERROR,
                'The instanceId is invalid.'
            );
        }

        if (Utils::isEmpty($this->userName)) {
            throw new TencentCloudSDKException(
                ErrorCodes::INVALIDPARAMETER_USERNAMEILLEGAL,
                'The userName is invalid.'
            );
        }

        if ($this->credential === null || 
            Utils::isEmpty($this->credential->getSecretId()) || 
            Utils::isEmpty($this->credential->getSecretKey())) {
            throw new TencentCloudSDKException(
                ErrorCodes::RESOURCENOTFOUND_SECRETNOTEXIST,
                'The credential is invalid.'
            );
        }
    }
}
