public void startProcessing()
{
    Callable<Integer> task;

    System.out.println(
            "Parallel Processing Started");

    System.out.println(
            "Thread Pool Size = 4");

    executor.execute(() ->
    {
        System.out.println(
                "Task 1 : "
                + Thread.currentThread().getName());
    });

    executor.execute(() ->
    {
        System.out.println(
                "Task 2 : "
                + Thread.currentThread().getName());
    });

    executor.execute(() ->
    {
        System.out.println(
                "Task 3 : "
                + Thread.currentThread().getName());
    });

    executor.execute(() ->
    {
        System.out.println(
                "Task 4 : "
                + Thread.currentThread().getName());
    });

    executor.shutdown();

    System.out.println(
            "Parallel Processing Completed");
}