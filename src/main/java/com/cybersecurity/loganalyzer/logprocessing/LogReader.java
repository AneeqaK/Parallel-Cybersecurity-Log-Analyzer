public LogReadResult readFile(Path file) {

    LogReadResult result = new LogReadResult();

    // Check whether the file path is valid
    if (file == null || !Files.exists(file)) {
        result.addError("File does not exist: " + file);
        return result;
    }

    return result;
}