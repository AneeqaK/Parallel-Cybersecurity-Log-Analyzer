package com.cybersecurity.benchmark;

import com.cybersecurity.loganalyzer.config.DetectionConfig;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class BenchmarkRunnerTest {

    @Test
    void reportsEveryThreadCountAndConfirmsIdenticalResults() {
        var data = SyntheticLogGenerator.generate(10_000, 7L);
        List<BenchmarkPoint> pts = BenchmarkRunner.run(data, new int[]{1, 2, 4}, 1, 3,
                DetectionConfig.defaultConfig(), null);
        assertEquals(4, pts.size());
        assertEquals("Serial", pts.get(0).getLabel());
        for (BenchmarkPoint p : pts) {
            assertTrue(p.isSameAsSerial(), p.getLabel());
            assertTrue(p.getMillis() > 0);
            assertTrue(p.getThreadingGain() > 0);
        }
    }

    @Test
    void generatorIsReproducible() {
        var a = SyntheticLogGenerator.generate(500, 1L);
        var b = SyntheticLogGenerator.generate(500, 1L);
        assertEquals(a.get(123).getTimestamp(), b.get(123).getTimestamp());
        assertEquals(a.get(123).getSourceIp(), b.get(123).getSourceIp());
        assertThrows(IllegalArgumentException.class, () -> SyntheticLogGenerator.generate(0, 1L));
    }
}
