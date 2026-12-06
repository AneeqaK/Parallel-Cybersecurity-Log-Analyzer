package com.cybersecurity.loganalyzer.model;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class LogEntryTest {

    @Test
    void shouldCreateValidLogEntry() {

        LogEntry entry = new LogEntry(
                Instant.parse("2026-12-05T10:00:00Z"),
                "192.168.1.10",
                "admin",
                LogEntry.FAILED,
                "Failed login attempt"
        );

        assertEquals("192.168.1.10", entry.getSourceIp());
        assertEquals("admin", entry.getUsername());
        assertTrue(entry.isFailed());
    }
    @Test
void shouldRejectNullTimestamp() {

    assertThrows(
            IllegalArgumentException.class,
            () -> new LogEntry(
                    (Instant) null,
                    "192.168.1.10",
                    "admin",
                    LogEntry.FAILED,
                    "Failed login attempt"
            )
    );
}
@Test
void shouldRejectBlankSourceIp() {

    assertThrows(
            IllegalArgumentException.class,
            () -> new LogEntry(
                    Instant.parse("2026-12-05T10:00:00Z"),
                    " ",
                    "admin",
                    LogEntry.FAILED,
                    "Failed login attempt"
            )
    );
}
@Test
void shouldRejectBlankUsername() {

    assertThrows(
            IllegalArgumentException.class,
            () -> new LogEntry(
                    Instant.parse("2026-12-05T10:00:00Z"),
                    "192.168.1.10",
                    " ",
                    LogEntry.FAILED,
                    "Failed login attempt"
            )
    );
}
@Test
void shouldRejectInvalidLoginStatus() {

    assertThrows(
            IllegalArgumentException.class,
            () -> new LogEntry(
                    Instant.parse("2026-12-05T10:00:00Z"),
                    "192.168.1.10",
                    "admin",
                    "PENDING",
                    "Unknown login status"
            )
    );
}
@Test
void shouldIdentifySuccessfulLogin() {

    LogEntry entry = new LogEntry(
            Instant.parse("2026-12-05T10:00:00Z"),
            "192.168.1.20",
            "user1",
            LogEntry.SUCCESS,
            "Successful login"
    );

    assertTrue(entry.isSuccessful());
    assertFalse(entry.isFailed());
}
@Test
void shouldIdentifyFailedLogin() {

    LogEntry entry = new LogEntry(
            Instant.parse("2026-12-05T10:00:00Z"),
            "192.168.1.30",
            "user2",
            LogEntry.FAILED,
            "Failed login attempt"
    );

    assertTrue(entry.isFailed());
    assertFalse(entry.isSuccessful());
}
@Test
void shouldRejectBlankStatus() {

    assertThrows(
            IllegalArgumentException.class,
            () -> new LogEntry(
                    Instant.parse("2026-12-05T10:00:00Z"),
                    "192.168.1.10",
                    "admin",
                    " ",
                    "Invalid login status"
            )
    );
}
@Test
void shouldAllowNullRawLine() {

    LogEntry entry = new LogEntry(
            Instant.parse("2026-12-05T10:00:00Z"),
            "192.168.1.10",
            "admin",
            LogEntry.FAILED,
            null
    );

    assertNotNull(entry);
    assertTrue(entry.isFailed());
}
@Test
void shouldRejectNullSourceIp() {

    assertThrows(
            IllegalArgumentException.class,
            () -> new LogEntry(
                    Instant.parse("2026-12-05T10:00:00Z"),
                    null,
                    "admin",
                    LogEntry.FAILED,
                    "Failed login attempt"
            )
    );
}
@Test
void shouldRejectNullUsername() {
    assertThrows(IllegalArgumentException.class,
            () -> new LogEntry(
                    Instant.parse("2026-12-05T10:00:00Z"),
                    "192.168.1.10",
                    null,
                    LogEntry.FAILED,
                    null
            ));
}

@Test
void shouldRejectNullStatus() {
    assertThrows(IllegalArgumentException.class,
            () -> new LogEntry(
                    Instant.parse("2026-12-05T10:00:00Z"),
                    "192.168.1.10",
                    "admin",
                    null,
                    null
            ));
}



}
