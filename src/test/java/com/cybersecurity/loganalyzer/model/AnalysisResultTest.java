
package com.cybersecurity.loganalyzer.model;

import org.junit.jupiter.api.Test;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AnalysisResultTest {

    private AnalysisResult createValidResult() {
        return new AnalysisResult(
                "DETECTION_ENGINE",
                10,
                6,
                4,
                List.of(),
                List.of(),
                1000L,
                "success",
                "Analysis completed"
        );
    }

    @Test
    void shouldCreateValidAnalysisResult() {
        AnalysisResult result = createValidResult();

        assertEquals("DETECTION_ENGINE", result.getEngineName());
        assertEquals(10, result.getTotalEntries());
        assertEquals(6, result.getFailedLogins());
        assertEquals(4, result.getSuccessfulLogins());
    }

    @Test
    void shouldRejectBlankEngineName() {
        assertThrows(IllegalArgumentException.class,
                () -> new AnalysisResult(" ", 10, 5, 5,
                        List.of(), List.of(), 1000L,
                        "SUCCESS", "Completed"));
    }

    @Test
    void shouldRejectNegativeTotalEntries() {
        assertThrows(IllegalArgumentException.class,
                () -> new AnalysisResult("ENGINE", -1, 0, 0,
                        List.of(), List.of(), 1000L,
                        "SUCCESS", "Completed"));
    }

    @Test
    void shouldRejectNegativeFailedLogins() {
        assertThrows(IllegalArgumentException.class,
                () -> new AnalysisResult("ENGINE", 10, -1, 2,
                        List.of(), List.of(), 1000L,
                        "SUCCESS", "Completed"));
    }

    @Test
    void shouldRejectNegativeSuccessfulLogins() {
        assertThrows(IllegalArgumentException.class,
                () -> new AnalysisResult("ENGINE", 10, 2, -1,
                        List.of(), List.of(), 1000L,
                        "SUCCESS", "Completed"));
    }

    @Test
    void shouldRejectLoginCountsGreaterThanTotalEntries() {
        assertThrows(IllegalArgumentException.class,
                () -> new AnalysisResult("ENGINE", 5, 4, 3,
                        List.of(), List.of(), 1000L,
                        "SUCCESS", "Completed"));
    }

    @Test
    void shouldRejectNegativeProcessingTime() {
        assertThrows(IllegalArgumentException.class,
                () -> new AnalysisResult("ENGINE", 5, 2, 3,
                        List.of(), List.of(), -1L,
                        "SUCCESS", "Completed"));
    }

    @Test
    void shouldNormalizeStatusToUppercase() {
        AnalysisResult result = createValidResult();
        assertEquals("SUCCESS", result.getStatus());
    }

    @Test
    void shouldHandleNullAlertsAndSuspiciousIps() {
        AnalysisResult result = new AnalysisResult(
                "ENGINE", 5, 2, 3,
                null, null, 1000L,
                "SUCCESS", "Completed"
        );

        assertNotNull(result.getAlerts());
        assertNotNull(result.getSuspiciousIps());
        assertTrue(result.getAlerts().isEmpty());
        assertTrue(result.getSuspiciousIps().isEmpty());
    }

    @Test
    void shouldReportAlertsAndSuspiciousIps() {
        Alert alert = new Alert(
                "ACCOUNT_FAILURES",
                Alert.HIGH,
                "192.168.1.10",
                "admin",
                "Repeated failures",
                5
        );

        AnalysisResult result = new AnalysisResult(
                "ENGINE", 5, 5, 0,
                List.of(alert),
                List.of("192.168.1.10"),
                1000L,
                "SUCCESS",
                "Completed"
        );

        assertTrue(result.hasAlerts());
        assertTrue(result.hasSuspiciousIps());
    }
    @Test
void shouldPreventIntegerOverflowInLoginCountValidation() {

    assertThrows(
        IllegalArgumentException.class,
        () -> new AnalysisResult(
            "TEST_ENGINE",
            Integer.MAX_VALUE,
            Integer.MAX_VALUE,
            1,
            List.of(),
            List.of(),
            0L,
            "SUCCESS",
            "Test message"
        )
    );
}
}
