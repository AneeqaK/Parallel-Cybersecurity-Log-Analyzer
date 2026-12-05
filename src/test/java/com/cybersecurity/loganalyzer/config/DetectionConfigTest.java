
package com.cybersecurity.loganalyzer.config;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DetectionConfigTest {

    @Test
    void shouldCreateDefaultConfiguration() {
        DetectionConfig config = DetectionConfig.defaultConfig();

        assertNotNull(config);
    }

    @Test
    void shouldSetDefaultAccountFailureThreshold() {
        DetectionConfig config = DetectionConfig.defaultConfig();

        assertEquals(5, config.getAccountFailureThreshold());
    }

    @Test
    void shouldSetDefaultAccountFailureWindow() {
        DetectionConfig config = DetectionConfig.defaultConfig();

        assertEquals(10, config.getAccountFailureWindowMinutes());
    }

    @Test
    void shouldSetDefaultIpFailureThreshold() {
        DetectionConfig config = DetectionConfig.defaultConfig();

        assertEquals(10, config.getIpFailureThreshold());
    }

    @Test
    void shouldSetDefaultIpFailureWindow() {
        DetectionConfig config = DetectionConfig.defaultConfig();

        assertEquals(10, config.getIpFailureWindowMinutes());
    }

    @Test
    void shouldRejectZeroAccountFailureThreshold() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        0, 10, 10, 10, 5, 15, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectNegativeAccountFailureThreshold() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        -1, 10, 10, 10, 5, 15, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectZeroAccountFailureWindow() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 0, 10, 10, 5, 15, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectZeroIpFailureThreshold() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 0, 10, 5, 15, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectZeroIpFailureWindow() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 0, 5, 15, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectZeroMultipleUsernameThreshold() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 0, 15, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectZeroMultipleUsernameWindow() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 5, 0, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectZeroRapidAttemptThreshold() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 5, 15, 0, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectZeroRapidAttemptWindow() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 5, 15, 8, 0, 3, 10
                ));
    }

    @Test
    void shouldRejectZeroSuccessAfterFailureThreshold() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 5, 15, 8, 1, 0, 10
                ));
    }

    @Test
    void shouldRejectZeroSuccessAfterFailureWindow() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 5, 15, 8, 1, 3, 0
                ));
    }

    @Test
    void shouldRejectNegativeIpFailureThreshold() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, -1, 10, 5, 15, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectNegativeIpFailureWindow() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, -1, 5, 15, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectNegativeMultipleUsernameThreshold() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, -1, 15, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectNegativeMultipleUsernameWindow() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 5, -1, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectNegativeRapidAttemptThreshold() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 5, 15, -1, 1, 3, 10
                ));
    }

    @Test
    void shouldRejectNegativeRapidAttemptWindow() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 5, 15, 8, -1, 3, 10
                ));
    }

    @Test
    void shouldRejectNegativeSuccessAfterFailureThreshold() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 5, 15, 8, 1, -1, 10
                ));
    }

    @Test
    void shouldRejectNegativeSuccessAfterFailureWindow() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, 10, 10, 10, 5, 15, 8, 1, 3, -1
                ));
    }

    @Test
    void shouldReturnConsistentDefaultConfiguration() {
        DetectionConfig config = DetectionConfig.defaultConfig();

        assertAll(
                () -> assertEquals(5, config.getAccountFailureThreshold()),
                () -> assertEquals(10, config.getIpFailureThreshold()),
                () -> assertEquals(5, config.getMultipleUsernameThreshold()),
                () -> assertEquals(8, config.getRapidAttemptThreshold()),
                () -> assertEquals(3, config.getSuccessAfterFailureThreshold())
        );
    }

    @Test
    void shouldRejectNegativeAccountFailureWindow() {
        assertThrows(IllegalArgumentException.class,
                () -> new DetectionConfig(
                        5, -1, 10, 10, 5, 15, 8, 1, 3, 10
                ));
    }

    @Test
    void shouldSetDefaultMultipleUsernameWindow() {
        DetectionConfig config = DetectionConfig.defaultConfig();

        assertEquals(15, config.getMultipleUsernameWindowMinutes());
    }

    @Test
    void shouldSetDefaultRapidAttemptWindow() {
        DetectionConfig config = DetectionConfig.defaultConfig();

        assertEquals(1, config.getRapidAttemptWindowMinutes());
    }

    @Test
    void shouldSetDefaultSuccessAfterFailureThreshold() {
        DetectionConfig config = DetectionConfig.defaultConfig();

        assertEquals(3, config.getSuccessAfterFailureThreshold());
    }

    @Test
    void shouldSetDefaultSuccessAfterFailureWindow() {
        DetectionConfig config = DetectionConfig.defaultConfig();

        assertEquals(10, config.getSuccessAfterFailureWindowMinutes());
    }



}
