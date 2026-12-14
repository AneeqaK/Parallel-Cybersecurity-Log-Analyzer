package com.cybersecurity.alerts;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Watches a folder and calls back once for every new or changed .csv, .txt
 * or .log file. A file is reported only after its size has stopped changing
 * for about a second, so half-written files are not analysed.
 */
public class FolderWatcher {

    private static final long SETTLE_MS = 1000;

    private final Path folder;
    private final Consumer<Path> onFile;
    private volatile boolean running;
    private Thread thread;

    public FolderWatcher(Path folder, Consumer<Path> onFile) {
        this.folder = folder;
        this.onFile = onFile;
    }

    public synchronized void start() throws IOException {
        if (running) return;
        if (!Files.isDirectory(folder)) {
            throw new IOException("Not a folder: " + folder);
        }
        WatchService ws = FileSystems.getDefault().newWatchService();
        folder.register(ws, StandardWatchEventKinds.ENTRY_CREATE, StandardWatchEventKinds.ENTRY_MODIFY);
        running = true;
        thread = new Thread(() -> loop(ws), "folder-watcher");
        thread.setDaemon(true);
        thread.start();
    }

    public synchronized void stop() {
        running = false;
        if (thread != null) thread.interrupt();
    }

    public boolean isRunning() {
        return running;
    }

    static boolean supported(Path p) {
        String n = p.getFileName().toString().toLowerCase();
        return n.endsWith(".csv") || n.endsWith(".txt") || n.endsWith(".log");
    }

    private void loop(WatchService ws) {
        Map<Path, long[]> pending = new HashMap<>();   // path -> {lastSize, lastChangeMillis}
        Map<Path, Long> done = new HashMap<>();        // path -> lastModified already reported
        try (ws) {
            while (running) {
                WatchKey key = ws.poll(300, TimeUnit.MILLISECONDS);
                long now = System.currentTimeMillis();
                if (key != null) {
                    for (WatchEvent<?> ev : key.pollEvents()) {
                        if (ev.context() instanceof Path name) {
                            Path full = folder.resolve(name);
                            if (supported(full)) {
                                pending.put(full, new long[]{-1, now});
                            }
                        }
                    }
                    key.reset();
                }
                var it = pending.entrySet().iterator();
                while (it.hasNext()) {
                    var e = it.next();
                    Path file = e.getKey();
                    long[] st = e.getValue();
                    try {
                        if (!Files.exists(file)) { it.remove(); continue; }
                        long size = Files.size(file);
                        if (size != st[0]) { st[0] = size; st[1] = now; continue; }
                        if (now - st[1] >= SETTLE_MS && size > 0) {
                            long modified = Files.getLastModifiedTime(file).toMillis();
                            it.remove();
                            if (!Long.valueOf(modified).equals(done.get(file))) {
                                done.put(file, modified);
                                onFile.accept(file);
                            }
                        }
                    } catch (IOException ex) {
                        it.remove();
                    }
                }
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        } catch (IOException ignored) {
            // closing the watch service
        } finally {
            running = false;
        }
    }
}
