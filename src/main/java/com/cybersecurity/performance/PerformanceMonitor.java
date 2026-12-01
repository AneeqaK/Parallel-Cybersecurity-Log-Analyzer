public double calculateParallelTime(
        long startTime,
        long endTime) {

    return (endTime - startTime) / 1_000_000.0;
}
