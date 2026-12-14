package com.cybersecurity.alerts;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class FolderWatcherTest {

    @Test
    void folderWatcherReportsNewFileOnce() throws Exception {
        Path dir = Files.createTempDirectory("watch");
        var seen = new java.util.concurrent.CopyOnWriteArrayList<Path>();
        FolderWatcher w = new FolderWatcher(dir, seen::add);
        w.start();
        try {
            Files.writeString(dir.resolve("ignored.json"), "x");
            Files.writeString(dir.resolve("new.csv"), "timestamp,sourceIp,username,status\n");
            long end = System.currentTimeMillis() + 8000;
            while (seen.isEmpty() && System.currentTimeMillis() < end) Thread.sleep(100);
            Thread.sleep(1500);
            assertEquals(1, seen.size());
            assertEquals("new.csv", seen.get(0).getFileName().toString());
        } finally {
            w.stop();
        }
    }
}
