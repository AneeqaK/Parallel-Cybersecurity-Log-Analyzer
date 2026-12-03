package com.cybersecurity.loganalyzer.engine;
import com.cybersecurity.loganalyzer.config.DetectionConfig;
import com.cybersecurity.loganalyzer.model.Alert;
import com.cybersecurity.loganalyzer.model.AnalysisResult;
import com.cybersecurity.loganalyzer.model.LogEntry;

import java.util.ArrayList;
import java.util.List;

/**
 * Implements cybersecurity detection rules
 * for identifying suspicious login activities.
 */
public class DetectionEngine {
    private final DetectionConfig config;
    public DetectionEngine(DetectionConfig config) {

    if (config == null) {
        throw new IllegalArgumentException(
                "Detection configuration cannot be null.");
    }

    this.config = config;
}
    


}