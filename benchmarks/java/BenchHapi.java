import ca.uhn.hl7v2.DefaultHapiContext;
import ca.uhn.hl7v2.HapiContext;
import ca.uhn.hl7v2.model.Message;
import ca.uhn.hl7v2.parser.PipeParser;
import ca.uhn.hl7v2.util.Terser;
import ca.uhn.hl7v2.validation.impl.NoValidation;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

public class BenchHapi {
    static List<String> splitMessages(String raw) {
        List<String> out = new ArrayList<>();
        int idx = 0;
        int len = raw.length();
        while (idx < len) {
            int pos = raw.indexOf("MSH|", idx);
            if (pos < 0) break;
            int next = raw.indexOf("\nMSH|", pos + 4);
            int end = (next < 0) ? len : next;
            String chunk = raw.substring(pos, end).trim();
            if (!chunk.isEmpty()) {
                out.add(chunk);
            }
            idx = end;
        }
        return out;
    }

    static String runBench(String workload, List<String> msgs, RunnableWithCount fn) throws Exception {
        // Warmup JVM JIT thoroughly
        fn.run();
        fn.run();
        long bestNs = Long.MAX_VALUE;
        long checksum = 0;
        for (int i = 0; i < 3; i++) {
            long t0 = System.nanoTime();
            checksum = fn.run();
            long dt = System.nanoTime() - t0;
            if (dt < bestNs) bestNs = dt;
        }
        long totalBytes = 0;
        for (String m : msgs) totalBytes += m.getBytes(StandardCharsets.UTF_8).length;
        double secs = bestNs / 1e9;
        double mbPerSec = (totalBytes / (1024.0 * 1024.0)) / secs;
        double msgsPerSec = msgs.size() / secs;
        double usPerMsg = (secs * 1e6) / msgs.size();
        System.out.printf("  [%-24s] %-30s %9.2f MiB/s | %11.1f msg/s | %8.2f us/msg%n",
                workload, "HAPI HL7v2 (Java)", mbPerSec, msgsPerSec, usPerMsg);
        return String.format(
                "{\"workload\":\"%s\",\"library\":\"HAPI HL7v2\",\"language\":\"Java\",\"messages\":%d,\"bytes\":%d,\"seconds\":%.6f,\"mb_per_sec\":%.2f,\"msgs_per_sec\":%.1f,\"us_per_msg\":%.3f,\"note\":\"JIT warmed, checksum=%d\"}",
                workload, msgs.size(), totalBytes, secs, mbPerSec, msgsPerSec, usPerMsg, checksum
        );
    }

    @FunctionalInterface
    interface RunnableWithCount {
        long run() throws Exception;
    }

    public static void main(String[] args) throws Exception {
        Path dataDir = Paths.get("..", "data");
        Path resultsDir = Paths.get("..", "results");
        Files.createDirectories(resultsDir);

        HapiContext ctx = new DefaultHapiContext();
        ctx.setValidationContext(new NoValidation());
        PipeParser parser = ctx.getPipeParser();

        System.out.println("Java " + System.getProperty("java.version") + " | HAPI HL7v2 (NoValidation)");
        List<String> jsonEntries = new ArrayList<>();

        String[][] workloads = {
                {"small_adt_parse", "small_adt.hl7"},
                {"medium_oru_parse", "medium_oru.hl7"},
                {"large_oru_parse", "large_oru.hl7"}
        };

        for (String[] wk : workloads) {
            String raw = Files.readString(dataDir.resolve(wk[1]), StandardCharsets.UTF_8);
            List<String> msgs = splitMessages(raw);
            jsonEntries.add(runBench(wk[0], msgs, () -> {
                long c = 0;
                for (String s : msgs) {
                    Message m = parser.parse(s);
                    c += m.getNames().length;
                }
                return c;
            }));

            if ("medium_oru_parse".equals(wk[0])) {
                jsonEntries.add(runBench("medium_oru_extract", msgs, () -> {
                    long c = 0;
                    for (String s : msgs) {
                        Message m = parser.parse(s);
                        Terser t = new Terser(m);
                        String v1 = t.get("/MSH-9-1");
                        String v2 = t.get("/MSH-10");
                        String v3 = t.get("/.PID-3-1");
                        String v4 = t.get("/.PID-5-1");
                        String v5 = t.get("/.PV1-19");
                        String v6 = t.get("/.OBX(0)-5");
                        if (v1 != null) c += v1.length();
                        if (v2 != null) c += v2.length();
                        if (v3 != null) c += v3.length();
                        if (v4 != null) c += v4.length();
                        if (v5 != null) c += v5.length();
                        if (v6 != null) c += v6.length();
                    }
                    return c;
                }));
            }
        }

        String json = "{\n  \"java_version\": \"" + System.getProperty("java.version") + "\",\n  \"results\": [\n    "
                + String.join(",\n    ", jsonEntries) + "\n  ]\n}\n";
        Files.writeString(resultsDir.resolve("java.json"), json, StandardCharsets.UTF_8);
    }
}
