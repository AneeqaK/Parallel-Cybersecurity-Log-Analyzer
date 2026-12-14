package com.cybersecurity.loganalyzer.config;

/**
 * Stores configurable thresholds and time windows for
 * cybersecurity login detection rules.
 *
 * Defines the required number of login events and the
 * time duration used by each detection rule.
 *
 * Provides default configuration values and getter methods
 * to access detection settings.
 */
public class DetectionConfig {

    private int accountFailureThreshold;
    private long accountFailureWindowMinutes;
    private int ipFailureThreshold;
    private long ipFailureWindowMinutes;
    private int multipleUsernameThreshold;
    private long multipleUsernameWindowMinutes;
    private int rapidAttemptThreshold;
    private long rapidAttemptWindowMinutes;
    private int successAfterFailureThreshold;
    private long successAfterFailureWindowMinutes;
    private boolean offHoursEnabled = false;   // opt-in: overnight logins are often legitimate
    private int offHoursStartHour = 0;   // inclusive
    private int offHoursEndHour = 5;     // exclusive

    public DetectionConfig(
            int accountFailureThreshold,
            long accountFailureWindowMinutes,
            int ipFailureThreshold,
            long ipFailureWindowMinutes,
            int multipleUsernameThreshold,
            long multipleUsernameWindowMinutes,
            int rapidAttemptThreshold,
            long rapidAttemptWindowMinutes,
            int successAfterFailureThreshold,
            long successAfterFailureWindowMinutes) {

        if (accountFailureThreshold <= 0) {
            throw new IllegalArgumentException("Account failure threshold must be positive.");
        }
        if (accountFailureWindowMinutes <= 0) {
            throw new IllegalArgumentException("Account failure window must be positive.");
        }
        if (ipFailureThreshold <= 0) {
            throw new IllegalArgumentException("IP failure threshold must be positive.");
        }
        if (ipFailureWindowMinutes <= 0) {
            throw new IllegalArgumentException("IP failure window must be positive.");
        }
        if (multipleUsernameThreshold <= 0) {
            throw new IllegalArgumentException("Multiple username threshold must be positive.");
        }
        if (multipleUsernameWindowMinutes <= 0) {
            throw new IllegalArgumentException("Multiple username window must be positive.");
        }
        if (rapidAttemptThreshold <= 0) {
            throw new IllegalArgumentException("Rapid attempt threshold must be positive.");
        }
        if (rapidAttemptWindowMinutes <= 0) {
            throw new IllegalArgumentException("Rapid attempt window must be positive.");
        }
        if (successAfterFailureThreshold <= 0) {
            throw new IllegalArgumentException("Success after failure threshold must be positive.");
        }
        if (successAfterFailureWindowMinutes <= 0) {
            throw new IllegalArgumentException("Success after failure window must be positive.");
        }

        this.accountFailureThreshold = accountFailureThreshold;
        this.accountFailureWindowMinutes = accountFailureWindowMinutes;
        this.ipFailureThreshold = ipFailureThreshold;
        this.ipFailureWindowMinutes = ipFailureWindowMinutes;
        this.multipleUsernameThreshold = multipleUsernameThreshold;
        this.multipleUsernameWindowMinutes = multipleUsernameWindowMinutes;
        this.rapidAttemptThreshold = rapidAttemptThreshold;
        this.rapidAttemptWindowMinutes = rapidAttemptWindowMinutes;
        this.successAfterFailureThreshold = successAfterFailureThreshold;
        this.successAfterFailureWindowMinutes = successAfterFailureWindowMinutes;
    }

    public static DetectionConfig defaultConfig() {
        return new DetectionConfig(
                5, 10,
                10, 10,
                5, 15,
                8, 1,
                3, 10
        );
    }

    public int getAccountFailureThreshold() {
        return accountFailureThreshold;
    }

    public long getAccountFailureWindowMinutes() {
        return accountFailureWindowMinutes;
    }

    public int getIpFailureThreshold() {
        return ipFailureThreshold;
    }

    public long getIpFailureWindowMinutes() {
        return ipFailureWindowMinutes;
    }

    public int getMultipleUsernameThreshold() {
        return multipleUsernameThreshold;
    }

    public long getMultipleUsernameWindowMinutes() {
        return multipleUsernameWindowMinutes;
    }

    public int getRapidAttemptThreshold() {
        return rapidAttemptThreshold;
    }

    public long getRapidAttemptWindowMinutes() {
        return rapidAttemptWindowMinutes;
    }

    public int getSuccessAfterFailureThreshold() {
        return successAfterFailureThreshold;
    }

    public long getSuccessAfterFailureWindowMinutes() {
        return successAfterFailureWindowMinutes;
    }

    /** Configures the off-hours login rule (successful logins in [startHour, endHour)). */
    public DetectionConfig setOffHours(boolean enabled, int startHour, int endHour) {
        if (startHour < 0 || startHour > 23 || endHour < 1 || endHour > 24 || startHour >= endHour) {
            throw new IllegalArgumentException("Off-hours range must satisfy 0 <= start < end <= 24.");
        }
        this.offHoursEnabled = enabled;
        this.offHoursStartHour = startHour;
        this.offHoursEndHour = endHour;
        return this;
    }

    public boolean isOffHoursEnabled() { return offHoursEnabled; }
    public int getOffHoursStartHour() { return offHoursStartHour; }
    public int getOffHoursEndHour() { return offHoursEndHour; }
}
