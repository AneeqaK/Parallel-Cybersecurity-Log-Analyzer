
package com.cybersecurity.loganalyzer.model;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AlertTest {

    @Test
    void shouldCreateValidAlert() {

        Alert alert = new Alert(
                "ACCOUNT_FAILURES",
                Alert.HIGH,
                "192.168.1.10",
                "admin",
                "Repeated failed login attempts",
                5
        );

        assertEquals("ACCOUNT_FAILURES", alert.getRuleId());
        assertEquals(Alert.HIGH, alert.getSeverity());
        assertEquals("192.168.1.10", alert.getSourceIp());
        assertEquals("admin", alert.getUsername());
        assertEquals(5, alert.getEventCount());
    }

    @Test
    void shouldRejectBlankRuleId() {

        assertThrows(IllegalArgumentException.class,
                () -> new Alert(
                        " ",
                        Alert.HIGH,
                        "192.168.1.10",
                        "admin",
                        "Repeated failures",
                        5
                ));
    }

    @Test
    void shouldRejectNullRuleId() {

        assertThrows(IllegalArgumentException.class,
                () -> new Alert(
                        null,
                        Alert.HIGH,
                        "192.168.1.10",
                        "admin",
                        "Repeated failures",
                        5
                ));
    }

    @Test
    void shouldRejectBlankSeverity() {

        assertThrows(IllegalArgumentException.class,
                () -> new Alert(
                        "ACCOUNT_FAILURES",
                        " ",
                        "192.168.1.10",
                        "admin",
                        "Repeated failures",
                        5
                ));
    }

    @Test
    void shouldRejectNegativeEventCount() {

        assertThrows(IllegalArgumentException.class,
                () -> new Alert(
                        "ACCOUNT_FAILURES",
                        Alert.HIGH,
                        "192.168.1.10",
                        "admin",
                        "Repeated failures",
                        -1
                ));
    }

    @Test
    void shouldIdentifyHighSeverityAlert() {

        Alert alert = new Alert(
                "ACCOUNT_FAILURES",
                Alert.HIGH,
                "192.168.1.10",
                "admin",
                "Repeated failures",
                5
        );

        assertTrue(alert.isHighSeverity());
    }

    @Test
    void shouldNormalizeSeverityToUppercase() {

        Alert alert = new Alert(
                "ACCOUNT_FAILURES",
                "high",
                "192.168.1.10",
                "admin",
                "Repeated failures",
                5
        );

        assertEquals(Alert.HIGH, alert.getSeverity());
    }

    @Test
    void shouldHandleNullDescription() {

        Alert alert = new Alert(
                "ACCOUNT_FAILURES",
                Alert.MEDIUM,
                "192.168.1.10",
                "admin",
                null,
                3
        );

        assertNotNull(alert);
    }
}
