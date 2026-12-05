package com.smartcard.simulator.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "simulator")
public class SimulatorProperties {

    private SessionConfig session = new SessionConfig();
    private ApduConfig apdu = new ApduConfig();
    private SecurityConfig security = new SecurityConfig();
    private StorageConfig storage = new StorageConfig();

    public SessionConfig getSession() {
        return session;
    }

    public void setSession(SessionConfig session) {
        this.session = session;
    }

    public ApduConfig getApdu() {
        return apdu;
    }

    public void setApdu(ApduConfig apdu) {
        this.apdu = apdu;
    }

    public SecurityConfig getSecurity() {
        return security;
    }

    public void setSecurity(SecurityConfig security) {
        this.security = security;
    }

    public StorageConfig getStorage() {
        return storage;
    }

    public void setStorage(StorageConfig storage) {
        this.storage = storage;
    }

    public static class SessionConfig {
        private int ttlMinutes = 30;
        private int idleTimeoutMinutes = 1;
        private int cleanupIntervalSeconds = 15;
        private int maxConcurrentSessions = 100;

        public int getTtlMinutes() {
            return ttlMinutes;
        }

        public void setTtlMinutes(int ttlMinutes) {
            this.ttlMinutes = ttlMinutes;
        }

        public int getIdleTimeoutMinutes() {
            return idleTimeoutMinutes;
        }

        public void setIdleTimeoutMinutes(int idleTimeoutMinutes) {
            this.idleTimeoutMinutes = idleTimeoutMinutes;
        }

        public int getCleanupIntervalSeconds() {
            return cleanupIntervalSeconds;
        }

        public void setCleanupIntervalSeconds(int cleanupIntervalSeconds) {
            this.cleanupIntervalSeconds = cleanupIntervalSeconds;
        }

        public int getMaxConcurrentSessions() {
            return maxConcurrentSessions;
        }

        public void setMaxConcurrentSessions(int maxConcurrentSessions) {
            this.maxConcurrentSessions = maxConcurrentSessions;
        }
    }

    public static class ApduConfig {
        private int maxCommandBytes = 65535;
        private long executionTimeoutMs = 5000;

        public int getMaxCommandBytes() {
            return maxCommandBytes;
        }

        public void setMaxCommandBytes(int maxCommandBytes) {
            this.maxCommandBytes = maxCommandBytes;
        }

        public long getExecutionTimeoutMs() {
            return executionTimeoutMs;
        }

        public void setExecutionTimeoutMs(long executionTimeoutMs) {
            this.executionTimeoutMs = executionTimeoutMs;
        }
    }

    public static class SecurityConfig {
        private String serviceToken;
        private String jwtSecret;
        private boolean jwtRequired = true;
        private int rateLimitPerSecond = 100;

        public String getServiceToken() {
            return serviceToken;
        }

        public void setServiceToken(String serviceToken) {
            this.serviceToken = serviceToken;
        }

        public String getJwtSecret() {
            return jwtSecret;
        }

        public void setJwtSecret(String jwtSecret) {
            this.jwtSecret = jwtSecret;
        }

        public boolean isJwtRequired() {
            return jwtRequired;
        }

        public void setJwtRequired(boolean jwtRequired) {
            this.jwtRequired = jwtRequired;
        }

        public int getRateLimitPerSecond() {
            return rateLimitPerSecond;
        }

        public void setRateLimitPerSecond(int rateLimitPerSecond) {
            this.rateLimitPerSecond = rateLimitPerSecond;
        }
    }

    public static class StorageConfig {
        private boolean enabled = true;
        private String localDir = "./simulator-data/cards";
        private String masterKey = "ZGV2LXNpbXVsYXRvci1tYXN0ZXIta2V5LTMyYnl0ZXM=";

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public String getLocalDir() {
            return localDir;
        }

        public void setLocalDir(String localDir) {
            this.localDir = localDir;
        }

        public String getMasterKey() {
            return masterKey;
        }

        public void setMasterKey(String masterKey) {
            this.masterKey = masterKey;
        }
    }
}
