package cfgcov;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Thread-safe set of visited original-bytecode edges, one dump per JVM. */
public final class Recorder {
    private static final Set<Long> HITS = ConcurrentHashMap.newKeySet();
    private static final String OUT = System.getProperty("cfg.coverage.out");
    private static final String DIGEST = System.getProperty("cfg.manifest.sha256");
    private static final int HANDLER_ENTRY = -4;
    // Opt-in ordered functional trace; bounded and explicitly single-thread.
    private static final String TRACE = System.getProperty("cfg.trace.out");
    private static final List<String> EVENTS = new ArrayList<>();
    private static boolean traceInvalid = false;
    private static long traceThread = -1;
    private static synchronized void event(String value) {
        if (TRACE == null) return;
        long current = Thread.currentThread().getId();
        if (traceThread == -1) traceThread = current;
        if (traceThread != current || EVENTS.size() >= 1000000) { traceInvalid = true; return; }
        EVENTS.add(value);
    }
    // Called only by an explicitly identified direct return-value assertion
    // in a functional regression driver, once per selected invocation.
    public static void index(int index) { event("I\t"+index); }
    public static void oracle(boolean valid, boolean passed) {
        event("O\t"+valid+"\t"+passed);
    }
    static {
        if (OUT == null || DIGEST == null || !DIGEST.matches("[a-f0-9]{64}")) {
            throw new IllegalStateException("Set cfg.coverage.out and cfg.manifest.sha256");
        }
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try { dump(); } catch (IOException e) { System.err.println("[cfgcov] DUMP FAILED: " + e); }
        }, "cfgcov-dump"));
    }
    private Recorder() {}
    // 17 bits each for endpoints (including negative sentinels), one kind bit.
    // A JVM method has at most 65535 bytes of code, hence <=65535 instructions.
    private static long key(int method, int from, int to, boolean handler) {
        return ((long) method << 35) | ((long)(from + 4) << 18)
                | ((long)(to + 4) << 1) | (handler ? 1L : 0L);
    }
    public static void step(int method, int from, int to) {
        // The exception trampoline has already recorded this transfer.
        if (from != HANDLER_ENTRY) HITS.add(key(method, from, to, false));
        event("S\t"+method+"\t"+from+"\t"+to);
    }
    public static void handler(int method, int from, int to) {
        HITS.add(key(method, from, to, true));
        event("H\t"+method+"\t"+from+"\t"+to);
    }
    public static synchronized void dump() throws IOException {
        if (TRACE != null) {
            Path trace = Paths.get(TRACE).toAbsolutePath();
            Files.createDirectories(trace.getParent());
            List<String> lines = new ArrayList<>();
            lines.add("# cfgtrace-v1 manifest_sha256="+DIGEST);
            lines.addAll(EVENTS);
            lines.add(traceInvalid ? "# invalid" : "# complete");
            Files.write(trace, lines, StandardCharsets.UTF_8);
        }
        Path out = Paths.get(OUT).toAbsolutePath();
        Path parent = out.getParent();
        Files.createDirectories(parent);
        Path tmp = Files.createTempFile(parent, "cfgcov-", ".tmp");
        List<Long> keys = new ArrayList<>(HITS);
        Collections.sort(keys);
        try (BufferedWriter w = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
            w.write("# cfgcov-v1 manifest_sha256=" + DIGEST + "\n");
            w.write("method\tfrom\tto\tkind\n");
            for (long k : keys) {
                long m = k >>> 35;
                long from = ((k >>> 18) & 0x1ffffL) - 4;
                long to = ((k >>> 1) & 0x1ffffL) - 4;
                w.write(m + "\t" + from + "\t" + to + "\t" + ((k & 1) == 0 ? "normal" : "handler") + "\n");
            }
        }
        try { Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
        catch (AtomicMoveNotSupportedException e) { Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING); }
    }
}
