package com.cybersecurity.loganalyzer.engine;
import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.LogEntry;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
public class DetectionEngineTest {

    private final DetectionConfig config =
            DetectionConfig.defaultConfig();

    private final DetectionEngine engine =
            new DetectionEngine(config);

}