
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
}
