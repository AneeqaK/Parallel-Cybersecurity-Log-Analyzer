package com.cybersecurity.ai;

/** Configuration for the optional local Ollama language model. No API key is used. */
public final class AiConfig {
    public static final String DEFAULT_MODEL = "llama3.2:3b";
    public static final String DEFAULT_URL = "http://localhost:11434";

    private final String baseUrl;
    private final String model;
    private final int timeoutSeconds;

    public AiConfig(String baseUrl, String model, int timeoutSeconds) {
        this.baseUrl = (baseUrl == null || baseUrl.isBlank() ? DEFAULT_URL : baseUrl.trim())
                .replaceAll("/+$", "");
        this.model = model == null || model.isBlank() ? DEFAULT_MODEL : model.trim();
        this.timeoutSeconds = timeoutSeconds <= 0 ? 90 : timeoutSeconds;
    }

    public static AiConfig fromEnvironment() {
        return new AiConfig(System.getenv("OLLAMA_HOST"), System.getenv("OLLAMA_MODEL"), 90);
    }

    /** True when local model settings exist; the Ollama process may still need to be started. */
    public boolean isEnabled() { return !baseUrl.isBlank() && !model.isBlank(); }
    public String getBaseUrl() { return baseUrl; }
    public String getModel() { return model; }
    public int getTimeoutSeconds() { return timeoutSeconds; }
}
