#include <stdio.h>

__global__ void detectSuspicious(
    int* failedCounts,
    int threshold,
    int* results,
    int n)
{
    int idx = blockIdx.x * blockDim.x + threadIdx.x;

    if(idx < n)
    {
        if(failedCounts[idx] >= threshold)
        {
            results[idx] = 1;
        }
        else
        {
            results[idx] = 0;
        }
    }
}

int main()
{
    const int records = 6;
    const int threshold = 3;

    int failedCounts[records] =
    {
        1,
        2,
        3,
        0,
        4,
        1
    };

    int results[records];

    int *d_failed;
    int *d_results;

    cudaMalloc(&d_failed,
               records*sizeof(int));

    cudaMalloc(&d_results,
               records*sizeof(int));

    cudaMemcpy(
        d_failed,
        failedCounts,
        records*sizeof(int),
        cudaMemcpyHostToDevice);

    detectSuspicious<<<1,records>>>(
        d_failed,
        threshold,
        d_results,
        records);

    cudaMemcpy(
        results,
        d_results,
        records*sizeof(int),
        cudaMemcpyDeviceToHost);

    printf("Total Records: %d\n",
           records);

    printf("Threshold: %d\n",
           threshold);

    printf("\nDetection Results\n");

    for(int i=0;i<records;i++)
    {
        printf(
            "Record %d -> %s\n",
            i,
            results[i]
            ? "SUSPICIOUS"
            : "NORMAL");
    }

    cudaFree(d_failed);
    cudaFree(d_results);

    return 0;
}
