package com.cybersecurity.tools;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.Random;

/**
 * Generates a large synthetic login log (valid CSV for the analyzer)
 * containing normal traffic plus injected attacks: brute force,
 * password spraying, rapid attempts and success-after-failure.
 *
 * Usage: java com.cybersecurity.tools.LogGenerator test-data/huge-logs.csv 500000
 */
public final class LogGenerator {

    private LogGenerator() { }

    public static void generate(Path out, int rows, long seed) throws IOException {
        if (rows < 1) throw new IllegalArgumentException("Rows must be positive.");
        Random rnd = new Random(seed);
        LocalDateTime t = LocalDateTime.parse("2026-12-01T00:00:00");
        String[] spray = {"root", "guest", "test", "oracle", "postgres", "ubuntu", "support", "pi"};

        try (BufferedWriter w = Files.newBufferedWriter(out, StandardCharsets.UTF_8)) {
            w.write("timestamp,sourceIp,username,status\n");
            int written = 0;
            while (written < rows) {
                t = t.plusSeconds(1 + rnd.nextInt(3));
                double roll = rnd.nextDouble();

                if (roll < 0.0004 && written + 12 < rows) {                 // brute force + success
                    String ip = "203.0." + rnd.nextInt(255) + "." + (1 + rnd.nextInt(254));
                    String user = "user" + rnd.nextInt(500);
                    for (int i = 0; i < 8; i++) { line(w, t.plusSeconds(i * 5L), ip, user, "FAILED"); written++; }
                    line(w, t.plusSeconds(60), ip, user, "SUCCESS"); written++;
                } else if (roll < 0.0007 && written + 10 < rows) {          // password spraying
                    String ip = "198.51." + rnd.nextInt(255) + "." + (1 + rnd.nextInt(254));
                    for (int i = 0; i < spray.length; i++) {
                        line(w, t.plusSeconds(i * 20L), ip, spray[i], "FAILED"); written++;
                    }
                } else {                                                      // normal traffic
                    String ip = "10." + rnd.nextInt(8) + "." + rnd.nextInt(255) + "." + (1 + rnd.nextInt(254));
                    String user = "user" + rnd.nextInt(500);
                    line(w, t, ip, user, rnd.nextDouble() < 0.04 ? "FAILED" : "SUCCESS");
                    written++;
                }
            }
        }
    }

    private static void line(BufferedWriter w, LocalDateTime ts, String ip, String user, String status)
            throws IOException {
        w.write(ts.withNano(0).toString().length() == 16 ? ts + ":00" : ts.withNano(0).toString());
        w.write(',');
        w.write(ip);
        w.write(',');
        w.write(user);
        w.write(',');
        w.write(status);
        w.write('\n');
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 2) {
            System.out.println("Usage: LogGenerator <output.csv> <rows>");
            return;
        }
        generate(Path.of(args[0]), Integer.parseInt(args[1]), 42L);
        System.out.println("Generated " + args[1] + " rows in " + args[0]);
    }
}
