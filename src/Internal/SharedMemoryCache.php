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

use Exception;
use TencentCloud\DBAuth\Internal\Logger;
use TencentCloud\DBAuth\Internal\Token;

/**
 * Token cache manager using shared memory (shmop) for cross-process communication.
 * 
 * This class provides true IPC using shared memory:
 * - Works on both Windows and Linux (requires shmop extension)
 * - Multiple processes can read/write simultaneously
 * - Uses flock for cross-platform file locking to prevent race conditions
 * - Manual cleanup required (call closeAllLockFiles() on shutdown or use register_shutdown_function)
 * - Data integrity verification using CRC32 checksum
 * - Automatic key indexing for efficient cleanup
 * 
 * Memory Layout (Big-Endian/Network Byte Order):
 * [4 bytes: data length (uint32)][4 bytes: CRC32 checksum (uint32)][N bytes: serialized data]
 * Note: Uses pack('NN', ...) format - 'N' = 32-bit unsigned integer in big-endian (network) byte order
 * This ensures consistent 4-byte fields across all platforms (32-bit and 64-bit systems)
 * 
 * Locking Strategy:
 * - Uses flock (file locking) instead of in-memory locks
 * - Fully compatible with Windows and Linux
 * - Automatic lock release on process crash
 * - Lock retry with exponential backoff for better concurrency
 * 
 * Key Generation:
 * - Uses 24-bit CRC32 mask (~16M unique keys)
 * - Low collision probability (~0.01% with 1000 keys)
 * 
 * Key Index Management:
 * - Maintains an internal index of all active keys in shared memory
 * - Automatically adds keys when writing tokens
 * - Automatically removes keys when cleaning up
 * - cleanupAll() uses the index to efficiently clean all segments
 * - No system commands (ipcs/ipcrm) required for cleanup
 */
class SharedMemoryCache
{
    /**
     * Shared memory key prefix
     * 0x44424154 = ASCII "DBAT" (DBAuth Token)
     * Used to namespace shared memory segments and avoid conflicts with other applications
     */
    private const SHM_KEY_PREFIX = 0x44424154;
    
    /**
     * Maximum shared memory size for regular cache token (8KB)
     */
    private const SHM_SIZE = 8192;  // 8KB
    
    /**
     * Maximum shared memory size for index storage (16KB)
     * The index stores all cache keys and requires more space
     */
    private const SHM_SIZE_INDEX = 16384;  // 16KB
    
    /**
     * Shared memory permissions (octal notation)
     * 0600 = owner read/write only (no group or others access)
     * This ensures that only the owner process can access the shared memory,
     * preventing other users from reading sensitive authentication tokens
     */
    private const SHM_PERMISSIONS = 0600;
    
    /**
     * Header size: 4 bytes data length + 4 bytes CRC32 checksum
     * Both fields use big-endian (network byte order) format via pack('NN', ...)
     */
    private const HEADER_SIZE = 8;
    
    /**
     * Lock file handles cache
     * @var array<string, resource>
     */
    private static $lockFiles = [];
    
    /**
     * Whether shutdown function has been registered
     * @var bool
     */
    private static $shutdownRegistered = false;
    
    /**
     * CRC32 mask for key generation (24 bits = ~16M keys)
     * Using 24 bits provides better collision resistance while staying within safe integer range
     * Collision probability: ~0.01% with 1000 keys
     */
    private const CRC32_MASK = 0xFFFFFF;
    
    /**
     * Special key for storing the index of all keys
     * This index is used by cleanupAll() to find and delete all shared memory segments
     */
    private const INDEX_KEY = '__dbauth_index__';
    
    /**
     * Maximum lock acquisition attempts
     * Can be increased for high-concurrency scenarios
     */
    private const MAX_LOCK_ATTEMPTS = 10;
    
    /**
     * Lock retry delay in microseconds (1ms)
     */
    private const LOCK_RETRY_DELAY_US = 1000;
    
    /**
     * Maximum lock retry delay in microseconds (50ms)
     * Prevents exponential backoff from becoming too large
     */
    private const MAX_LOCK_RETRY_DELAY_US = 50000;
    
    /**
     * Lock type names for logging
     */
    private const LOCK_TYPE_EXCLUSIVE = 'exclusive';
    private const LOCK_TYPE_SHARED = 'shared';
    
    /**
     * Check if shmop extension is available
     * 
     * @return bool True if shmop is available
     */
    public static function isAvailable(): bool
    {
        return extension_loaded('shmop');
    }
    
    /**
     * Generate shared memory key from cache key
     * 
     * @param string $key Cache key
     * @return int Shared memory key
     */
    private static function getShmKey(string $key): int
    {
        // Use CRC32 to generate a numeric key
        // Use lower 24 bits to reduce collision probability
        // Convert to unsigned integer to ensure cross-platform consistency
        return self::SHM_KEY_PREFIX + (sprintf('%u', crc32($key)) & self::CRC32_MASK);
    }
    
    /**
     * Get or create lock file handle for a cache key
     * 
     * Lock file handles are cached for the lifetime of the process.
     * Shutdown function is automatically registered to cleanup on process exit.
     * 
     * @param string $key Cache key
     * @return resource|object|false Lock file handle or false on failure (resource in PHP < 8.0, object in PHP 8.0+)
     */
    private static function getLockFile(string $key)
    {
        // Register shutdown function on first use
        if (!self::$shutdownRegistered) {
            register_shutdown_function([self::class, 'closeAllLockFiles']);
            self::$shutdownRegistered = true;
        }
        
        if (!isset(self::$lockFiles[$key])) {
            $lockPath = sys_get_temp_dir() . '/dbauth_shm_lock_' . md5($key);
            $fp = @fopen($lockPath, 'c');
            if ($fp === false) {
                Logger::error("Failed to create lock file: {$lockPath}");
                return false;
            }
            self::$lockFiles[$key] = $fp;
        }
        return self::$lockFiles[$key];
    }
    
    /**
     * Open or create shared memory segment
     * 
     * @param string $key Cache key
     * @param bool $create Whether to create if not exists
     * @return resource|object|false Shared memory resource or false on failure (resource in PHP < 8.0, Shmop object in PHP 8.0+)
     */
    private static function openShm(string $key, bool $create = false)
    {
        $shmKey = self::getShmKey($key);
        $shm = false;
        
        try {
            // First, try to open existing segment in write mode
            $shm = @shmop_open($shmKey, 'w', 0, 0);
            
            if ($shm !== false) {
                // Successfully opened existing segment
                return $shm;
            }
            
            // Segment doesn't exist
            if (!$create) {
                Logger::debug("Shared memory segment does not exist: key={$shmKey}, cache_key={$key}");
                return false;
            }
            
            // Create new segment
            // Note: shmop_open with 'c' mode is atomic - if multiple processes try to create
            // the same segment simultaneously, only one will succeed in creating it, others will
            // open the existing segment. This prevents race conditions during segment creation.
            // Determine size based on key type (index uses larger size)
            $shmSize = ($key === self::INDEX_KEY) ? self::SHM_SIZE_INDEX : self::SHM_SIZE;
            $shm = @shmop_open($shmKey, 'c', self::SHM_PERMISSIONS, $shmSize);
            
            if ($shm === false) {
                Logger::error("Failed to create shared memory segment: key={$shmKey}, cache_key={$key}");
                return false;
            }
            
            // Initialize with zeros (only data length, no lock flag)
            $zeros = str_repeat("\0", self::HEADER_SIZE);
            $written = @shmop_write($shm, $zeros, 0);
            if ($written === false) {
                Logger::error("Failed to initialize shared memory segment: key={$shmKey}, cache_key={$key}");
                @shmop_delete($shm);
                @shmop_close($shm);
                return false;
            }
            
            Logger::debug("Created shared memory segment: key={$shmKey}, size=" . $shmSize);
            return $shm;
        } catch (Exception $e) {
            Logger::error("Failed to open shared memory: key={$shmKey}, cache_key={$key}, error=" . $e->getMessage());
            // Ensure resource is properly cleaned up on exception
            if ($shm !== false) {
                @shmop_delete($shm);  // Mark segment for deletion to prevent resource leak
                @shmop_close($shm);
            }
            return false;
        }
    }

    
    /**
     * Acquire lock using flock with retry (cross-platform)
     * 
     * @param string $key Cache key
     * @param int $lockType Lock type (LOCK_EX or LOCK_SH)
     * @return resource|object|false Lock file handle or false on failure (resource in PHP < 8.0, object in PHP 8.0+)
     */
    private static function acquireLockInternal(string $key, int $lockType)
    {
        $fp = self::getLockFile($key);
        if ($fp === false) {
            return false;
        }
        
        $lockTypeName = ($lockType === LOCK_EX) ? self::LOCK_TYPE_EXCLUSIVE : self::LOCK_TYPE_SHARED;
        
        // Try to acquire lock with retry
        for ($attempt = 1; $attempt <= self::MAX_LOCK_ATTEMPTS; $attempt++) {
            if (flock($fp, $lockType | LOCK_NB)) {
                if ($attempt > 1) {
                    Logger::debug("Acquired {$lockTypeName} lock after {$attempt} attempts: {$key}");
                }
                return $fp;
            }
            
            if ($attempt < self::MAX_LOCK_ATTEMPTS) {
                // Exponential backoff with cap: 1ms, 2ms, 4ms, 8ms, 16ms, 32ms, 50ms (capped)
                // (1 << ($attempt - 1)) calculates 2^(attempt-1) for exponential backoff
                $delay = self::LOCK_RETRY_DELAY_US * (1 << ($attempt - 1));
                $delay = min($delay, self::MAX_LOCK_RETRY_DELAY_US);
                usleep($delay);
            }
        }
        
        // Only log warning on final failure to reduce log noise
        Logger::warning("Failed to acquire {$lockTypeName} lock after " . (self::MAX_LOCK_ATTEMPTS) . " attempts: {$key}");
        return false;
    }
    
    /**
     * Acquire exclusive lock using flock with retry (cross-platform)
     * 
     * @param string $key Cache key
     * @return resource|object|false Lock file handle or false on failure (resource in PHP < 8.0, object in PHP 8.0+)
     */
    private static function acquireLock(string $key)
    {
        return self::acquireLockInternal($key, LOCK_EX);
    }
    
    /**
     * Acquire shared lock using flock with retry (for read operations)
     * 
     * @param string $key Cache key
     * @return resource|object|false Lock file handle or false on failure (resource in PHP < 8.0, object in PHP 8.0+)
     */
    private static function acquireSharedLock(string $key)
    {
        return self::acquireLockInternal($key, LOCK_SH);
    }
    
    /**
     * Release lock using flock
     * 
     * @param resource|object|false $fp Lock file handle (resource in PHP < 8.0, object in PHP 8.0+)
     * @return bool True if lock released
     */
    private static function releaseLock($fp): bool
    {
        // PHP 7.4: file handles are resources
        // PHP 8.0+: file handles are objects (not resources)
        if ($fp === false || (!is_resource($fp) && !is_object($fp))) {
            return false;
        }
        return @flock($fp, LOCK_UN);
    }
    
    /**
     * Close and cleanup lock file handle
     * 
     * @param string $key Cache key
     * @return void
     */
    public static function closeLockFile(string $key): void
    {
        if (isset(self::$lockFiles[$key])) {
            $fp = self::$lockFiles[$key];
            // PHP 7.4: file handles are resources
            // PHP 8.0+: file handles are objects (not resources)
            if (is_resource($fp) || is_object($fp)) {
                @flock($fp, LOCK_UN); // Ensure lock is released
                @fclose($fp);
            }
            unset(self::$lockFiles[$key]);
        }
    }
    
    /**
     * Close all lock files (call on shutdown)
     * 
     * @return void
     */
    public static function closeAllLockFiles(): void
    {
        foreach (self::$lockFiles as $key => $fp) {
            // PHP 7.4: file handles are resources
            // PHP 8.0+: file handles are objects (not resources)
            if (is_resource($fp) || is_object($fp)) {
                @flock($fp, LOCK_UN);
                @fclose($fp);
            }
        }
        self::$lockFiles = [];
    }
    
    /**
     * Write raw data to shared memory with CRC32 checksum
     * 
     * @param string $key Cache key
     * @param string $data Data to write
     * @return bool True on success, false on failure
     */
    private static function writeData(string $key, string $data): bool
    {
        if (empty($key)) {
            return false;
        }
        
        $lockFp = null;
        $shm = false;
        
        try {
            // Acquire lock BEFORE opening shared memory to prevent race conditions
            $lockFp = self::acquireLock($key);
            if ($lockFp === false) {
                return false;
            }
            
            // Open shared memory after acquiring lock
            $shm = self::openShm($key, true);
            if ($shm === false) {
                Logger::error("Failed to open shared memory for writing: key={$key}");
                return false;
            }
            
            $dataLen = strlen($data);
            
            // Determine max size based on key type (index uses larger size)
            $maxSize = ($key === self::INDEX_KEY) ? self::SHM_SIZE_INDEX : self::SHM_SIZE;
            
            if ($dataLen > $maxSize - self::HEADER_SIZE) {
                Logger::error("Data too large: {$dataLen} bytes (max: " . ($maxSize - self::HEADER_SIZE) . " bytes)");
                return false;
            }
            
            // Calculate CRC32 checksum
            // crc32() returns signed int on 32-bit systems, use bitwise AND to ensure unsigned
            $checksum = crc32($data) & 0xFFFFFFFF;
            
            // Write header: length (4 bytes) + checksum (4 bytes)
            $header = pack('NN', $dataLen, $checksum);
            $headerWritten = @shmop_write($shm, $header, 0);
            if ($headerWritten === false) {
                Logger::error("Failed to write header to shared memory: key={$key}");
                return false;
            }
            
            // Write data
            $dataWritten = @shmop_write($shm, $data, self::HEADER_SIZE);
            if ($dataWritten === false) {
                Logger::error("Failed to write data to shared memory: key={$key}");
                return false;
            }
            
            return true;
        } catch (Exception $e) {
            Logger::error("Failed to write to shared memory: key={$key}, error=" . $e->getMessage());
            return false;
        } finally {
            // Always cleanup resources in finally block
            self::cleanupResources($lockFp, $shm);
        }
    }
    
    /**
     * Cleanup resources (lock and shared memory) after operation
     * 
     * @param resource|object|false|null $lockFp Lock file handle (resource in PHP < 8.0, object in PHP 8.0+)
     * @param resource|object|false|null $shm Shared memory resource (resource in PHP < 8.0, Shmop object in PHP 8.0+)
     * @return void
     */
    private static function cleanupResources($lockFp, $shm): void
    {
        if ($lockFp !== null && $lockFp !== false) {
            @self::releaseLock($lockFp);
        }
        // shmop_close handles both resource (PHP < 8.0) and Shmop object (PHP 8.0+)
        if ($shm !== null && $shm !== false) {
            @shmop_close($shm);
        }
    }
    
    /**
     * Read raw data from shared memory with CRC32 verification
     * 
     * @param string $key Cache key
     * @return string|null Data or null if not found or corrupted
     */
    private static function readData(string $key): ?string
    {
        if (empty($key)) {
            return null;
        }
        
        $lockFp = null;
        $shm = false;
        
        try {
            // Acquire shared lock BEFORE opening shared memory to prevent race conditions
            $lockFp = self::acquireSharedLock($key);
            if ($lockFp === false) {
                return null;
            }
            
            // Open shared memory after acquiring lock
            $shm = self::openShm($key, false);
            if ($shm === false) {
                return null;
            }
            
            // Read header (length + checksum)
            $header = shmop_read($shm, 0, self::HEADER_SIZE);
            if ($header === false) {
                Logger::error("Failed to read header from shared memory: key={$key}");
                return null;
            }
            
            // Unpack header: returns array or false on failure
            $unpackResult = @unpack('Nlength/Nchecksum', $header);
            if (!is_array($unpackResult) || !isset($unpackResult['length'], $unpackResult['checksum'])) {
                Logger::error("Failed to unpack header from shared memory: key={$key}");
                return null;
            }
            
            $dataLen = $unpackResult['length'];
            $expectedChecksum = $unpackResult['checksum'];
            
            // Determine max size based on key type (index uses larger size)
            $maxSize = ($key === self::INDEX_KEY) ? self::SHM_SIZE_INDEX : self::SHM_SIZE;
            
            // $dataLen === 0 indicates the data has been cleared (via cleanup()) or not yet initialized
            if ($dataLen === 0 || $dataLen > $maxSize - self::HEADER_SIZE) {
                return null;
            }
            
            // Read data
            $data = shmop_read($shm, self::HEADER_SIZE, $dataLen);
            if ($data === false) {
                return null;
            }
            
            // Verify checksum before releasing lock
            // crc32() returns signed int on 32-bit systems, use bitwise AND to ensure unsigned
            $actualChecksum = crc32($data) & 0xFFFFFFFF;
            if ($actualChecksum !== $expectedChecksum) {
                Logger::error("Data corruption detected: checksum mismatch (expected: {$expectedChecksum}, actual: {$actualChecksum}), key={$key}");
                return null;
            }
            
            return $data;
        } catch (Exception $e) {
            Logger::error("Failed to read from shared memory: key={$key}, error=" . $e->getMessage());
            return null;
        } finally {
            // Always cleanup resources in finally block
            self::cleanupResources($lockFp, $shm);
        }
    }
    
    /**
     * Write token to shared memory
     * 
     * @param string $key Cache key
     * @param Token $token Token to write
     * @return bool True on success, false on failure
     */
    public static function writeToken(string $key, Token $token): bool
    {
        $serialized = serialize($token);
        $dataLen = strlen($serialized);
        
        // Token uses regular SHM_SIZE (not INDEX size)
        if ($dataLen > self::SHM_SIZE - self::HEADER_SIZE) {
            Logger::error("Serialized token too large: {$dataLen} bytes (max: " . (self::SHM_SIZE - self::HEADER_SIZE) . " bytes)");
            return false;
        }
        
        $result = self::writeData($key, $serialized);
        
        // Add key to index if write succeeded
        if ($result) {
            self::addKeyToIndex($key);
        }
        
        return $result;
    }
    
    /**
     * Read token from shared memory
     * 
     * @param string $key Cache key
     * @return Token|null Token or null if not found
     */
    public static function readToken(string $key): ?Token
    {
        $data = self::readData($key);
        if ($data === null) {
            return null;
        }
        
        // Unserialize token with allowed_classes for security
        $token = @unserialize($data, ['allowed_classes' => [Token::class]]);
        if (!($token instanceof Token)) {
            Logger::warning("Failed to unserialize token or invalid token type");
            return null;
        }
        
        return $token;
    }
    
    /**
     * Delete shared memory segment
     * 
     * @param string $key Cache key
     * @return bool True on success, false on failure
     */
    public static function cleanup(string $key): bool
    {
        $shmKey = self::getShmKey($key);
        $shm = false;
        $lockFp = null;
        
        try {
            // Acquire lock FIRST to prevent race conditions
            // This ensures no other process can write while we're cleaning up
            $lockFp = self::acquireLock($key);
            if ($lockFp === false) {
                Logger::warning("Failed to acquire lock for cleanup: key={$key}");
                return false;
            }
            
            // Open shared memory AFTER acquiring lock
            $shm = @shmop_open($shmKey, 'w', 0, 0);
            if ($shm === false) {
                // Segment doesn't exist or cannot be opened
                Logger::debug("Shared memory segment not found or already deleted: key={$shmKey}");
                return true;
            }
            
            // Clear the data by setting length to 0
            // This ensures that even if shmop_delete doesn't immediately remove the segment,
            // subsequent reads will return null
            $zeros = str_repeat("\0", self::HEADER_SIZE);
            @shmop_write($shm, $zeros, 0);
            
            // Mark for deletion and close
            $result = @shmop_delete($shm);
            
            if ($result) {
                Logger::debug("Shared memory segment deleted: key={$shmKey}");
            } else {
                // Note: Even if shmop_delete fails, we've already cleared the data (set length to 0)
                // so subsequent reads will return null. This is acceptable.
                Logger::warning("Failed to mark shared memory segment for deletion, but data cleared: key={$shmKey}");
            }
            
            // Remove key from index
            self::removeKeyFromIndex($key);
            
            // Return true because data has been cleared even if deletion marking failed
            return true;
        } catch (Exception $e) {
            Logger::error("Failed to cleanup shared memory: " . $e->getMessage());
            return false;
        } finally {
            // Always cleanup resources in finally block
            self::cleanupResources($lockFp, $shm);
            // Note: We do NOT close the lock file handle here to avoid potential deadlock issues.
            // Lock file handles are cached and will be cleaned up by closeAllLockFiles() on shutdown.
            // Closing the lock file immediately after cleanup could cause issues if other processes
            // are still holding references to the same lock file.
        }
    }
    
    /**
     * Add a key to the index
     * 
     * @param string $key The key to add
     * @return bool True on success, false on failure
     */
    private static function addKeyToIndex(string $key): bool
    {
        try {
            // Read current index
            $keys = self::getAllKeysFromIndex();
            
            // Add key if not already present
            if (!in_array($key, $keys, true)) {
                $keys[] = $key;
                
                // Write updated index
                $serialized = serialize($keys);
                return self::writeData(self::INDEX_KEY, $serialized);
            }
            
            return true;
        } catch (\Exception $e) {
            Logger::error("Failed to add key to index: " . $e->getMessage());
            return false;
        }
    }
    
    /**
     * Remove a key from the index
     * 
     * @param string $key The key to remove
     * @return bool True on success, false on failure
     */
    private static function removeKeyFromIndex(string $key): bool
    {
        try {
            // Read current index
            $keys = self::getAllKeysFromIndex();
            
            // Remove key if present
            $index = array_search($key, $keys, true);
            if ($index !== false) {
                unset($keys[$index]);
                $keys = array_values($keys); // Re-index array
                
                // Write updated index
                $serialized = serialize($keys);
                return self::writeData(self::INDEX_KEY, $serialized);
            }
            
            return true;
        } catch (\Exception $e) {
            Logger::error("Failed to remove key from index: " . $e->getMessage());
            return false;
        }
    }
    
    /**
     * Get all keys from the index
     * 
     * @return array Array of keys
     */
    private static function getAllKeysFromIndex(): array
    {
        try {
            $data = self::readData(self::INDEX_KEY);
            
            if ($data === null) {
                return [];
            }
            
            $keys = @unserialize($data);
            
            if (!is_array($keys)) {
                Logger::warning("Invalid index data, resetting index");
                return [];
            }
            
            return $keys;
        } catch (\Exception $e) {
            Logger::error("Failed to read index: " . $e->getMessage());
            return [];
        }
    }
    
    /**
     * Cleanup all shared memory segments with DBAT prefix
     * 
     * This method reads all keys from the internal index and cleans them up one by one.
     * No system commands are required, making it more secure and cross-platform compatible.
     * 
     * @return bool True if all segments were cleaned up successfully, false if any failed
     */
    public static function cleanupAll(): bool
    {
        try {
            // Read all keys from the index
            $keys = self::getAllKeysFromIndex();
            
            if (empty($keys)) {
                Logger::debug("No keys found in index, nothing to cleanup");
                return true;
            }
            
            $cleanedCount = 0;
            $failedCount = 0;
            
            // Cleanup each key
            foreach ($keys as $key) {
                if (self::cleanup($key)) {
                    $cleanedCount++;
                    Logger::debug("Cleaned up shared memory segment: key={$key}");
                } else {
                    $failedCount++;
                    Logger::warning("Failed to cleanup shared memory segment: key={$key}");
                }
            }
            
            // Finally, cleanup the index itself
            if (self::cleanup(self::INDEX_KEY)) {
                Logger::debug("Cleaned up index segment");
            }
            
            if ($cleanedCount > 0) {
                Logger::info("Cleaned up {$cleanedCount} shared memory segment(s)");
            }
            if ($failedCount > 0) {
                Logger::warning("Failed to clean up {$failedCount} shared memory segment(s)");
            }
            
            return $failedCount === 0;
        } catch (\Exception $e) {
            Logger::error("Failed to cleanup all shared memory segments: " . $e->getMessage());
            return false;
        }
    }
    
    /**
     * Write timer state (timer ID) to shared memory
     * 
     * @param string $key Cache key
     * @param string $timerId Timer ID to store
     * @return bool True on success, false on failure
     */
    public static function writeTimerState(string $key, string $timerId): bool
    {
        if (empty($timerId)) {
            return false;
        }
        return self::writeData($key, $timerId);
    }
    
    /**
     * Read timer state (timer ID) from shared memory
     * 
     * @param string $key Cache key
     * @return string|null Timer ID or null if not found
     */
    public static function readTimerState(string $key): ?string
    {
        return self::readData($key);
    }
}