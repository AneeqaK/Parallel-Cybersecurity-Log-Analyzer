package com.cybersecurity.loganalyzer.logprocessing;

import com.cybersecurity.loganalyzer.model.LogEntry;
import com.cybersecurity.loganalyzer.model.LogReadResult;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.Month;
import java.time.Year;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads Linux OpenSSH authentication logs (e.g. /var/log/auth.log) and
 * converts "Failed password" and "Accepted password/publickey" lines into
 * {@link LogEntry} records. Lines of any other kind are ignored, because
 * real auth logs contain a lot of unrelated messages.
 *
 * auth.log timestamps carry no year, so the year is supplied (default:
 * current year).
 */
public class AuthLogReader {

    private static final Pattern LINE = Pattern.compile(
            "^([A-Z][a-z]{2})\\s+(\\d{1,2})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\s+\\S+\\s+sshd(?:\\[\\d+\\])?:\\s+"
          + "(Failed|Accepted)\\s+\\S+\\s+for\\s+(?:invalid user\\s+)?(\\S+)\\s+from\\s+"
          + "(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})\\b.*$");

    private final int year;

    public AuthLogReader() {
        this(Year.now().getValue());
    }

    public AuthLogReader(int year) {
        this.year = year;
    }

    public LogReadResult read(Path file) {
        LogReadResult result = new LogReadResult();
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                LogEntry entry = parseLine(line);
                if (entry != null) {
                    result.addValidRecord(entry);
                }
            }
        } catch (IOException e) {
            result.addError("Unable to read file: " + e.getMessage());
            return result;
        }
        if (result.getTotalValidRecords() == 0) {
            result.addError("No SSH login events (Failed/Accepted) found in this auth log.");
        }
        return result;
    }

    /** Returns null when the line is not an SSH login event. */
    public LogEntry parseLine(String line) {
        Matcher m = LINE.matcher(line);
        if (!m.matches()) {
            return null;
        }
        try {
            Month month = Month.valueOf(monthName(m.group(1)));
            LocalDateTime ts = LocalDateTime.of(year, month,
                    Integer.parseInt(m.group(2)), Integer.parseInt(m.group(3)),
                    Integer.parseInt(m.group(4)), Integer.parseInt(m.group(5)));
            for (String octet : m.group(8).split("\\.")) {
                if (Integer.parseInt(octet) > 255) {
                    return null; // not a valid IPv4 address
                }
            }
            String status = m.group(6).equals("Failed") ? LogEntry.FAILED : LogEntry.SUCCESS;
            return new LogEntry(ts, m.group(8), m.group(7), status, line);
        } catch (RuntimeException e) {
            return null; // invalid month/day/IP etc.: skip the line
        }
    }

    private static String monthName(String abbrev) {
        for (Month mo : Month.values()) {
            if (mo.name().substring(0, 3).equalsIgnoreCase(abbrev)) {
                return mo.name();
            }
        }
        return abbrev.toUpperCase(Locale.ROOT);
    }
}
