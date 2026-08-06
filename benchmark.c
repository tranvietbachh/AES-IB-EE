#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include "aes.h"


int file_exists(const char *filename)
{
    FILE *fp = fopen(filename, "r");

    if (fp)
    {
        fclose(fp);
        return 1;
    }

    return 0;
}

typedef struct
{
    uint8_t *buffer;

    size_t start;

    size_t length;

    size_t startBlock;

    uint8_t key[16];

    uint8_t iv[16];

} ThreadData;
void *ecb_worker(void *arg)
{
    ThreadData *data = (ThreadData *)arg;

    struct AES_ctx ctx;

    AES_init_ctx(&ctx, data->key);

    size_t end = data->start + data->length;

    for(size_t i = data->start; i < end; i += 16)
    {
        AES_ECB_encrypt(&ctx, data->buffer + i);
    }

    return NULL;
}

void *ctr_worker(void *arg)
{
    ThreadData *data = (ThreadData *)arg;

    struct AES_ctx ctx;

    uint8_t local_iv[16];

    memcpy(local_iv, data->iv, 16);

    increment_iv(local_iv, data->startBlock);

    AES_init_ctx_iv(&ctx, data->key, local_iv);

    AES_CTR_xcrypt_buffer(
        &ctx,
        data->buffer + data->start,
        data->length);

    return NULL;
}
void increment_iv(uint8_t iv[16], size_t blocks)
{
    for(size_t b = 0; b < blocks; b++)
    {
        for(int i = 15; i >= 0; i--)
        {
            iv[i]++;

            if(iv[i] != 0)
                break;
        }
    }
}

int main(int argc, char *argv[])
{
    if (argc != 5)
    {
        printf("Usage:\n");
        printf("./benchmark <ECB|CTR> <threads> <buffer_size_MB> <repetitions>\n");
        return 1;
    }

    char *mode = argv[1];
    int threads = atoi(argv[2]);
    int bufferMB = atoi(argv[3]);
    int repetitions = atoi(argv[4]);

    if (threads <= 0)
    {
        printf("Invalid thread count.\n");
        return 1;
    }

    if (bufferMB <= 0)
    {
        printf("Invalid buffer size.\n");
        return 1;
    }

    if (repetitions <= 0)
    {
        printf("Invalid repetition count.\n");
        return 1;
    }

    size_t BUFFER_SIZE = (size_t)bufferMB * 1024 * 1024;

    printf("=====================================\n");
    printf("AES Benchmark\n");
    printf("=====================================\n");
    printf("Mode        : %s\n", mode);
    printf("Threads     : %d\n", threads);
    printf("Buffer Size : %d MB\n", bufferMB);
    printf("Runs        : %d\n\n", repetitions);

    uint8_t *originalBuffer = malloc(BUFFER_SIZE);
    uint8_t *buffer = malloc(BUFFER_SIZE);

    if (originalBuffer == NULL || buffer == NULL)
    {
        printf("Memory allocation failed.\n");
        return 1;
    }

    srand(42);

    for (size_t i = 0; i < BUFFER_SIZE; i++)
    {
        originalBuffer[i] = rand() % 256;
    }

    uint8_t key[16] =
    {
        0x00,0x01,0x02,0x03,
        0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,
        0x0C,0x0D,0x0E,0x0F
    };

    uint8_t iv[16] =
    {
        0x00,0x01,0x02,0x03,
        0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,
        0x0C,0x0D,0x0E,0x0F
    };

    FILE *csv;

    if (!file_exists("results.csv"))
    {
        csv = fopen("results.csv", "w");

        fprintf(csv,
                "Mode,Threads,BufferMB,Run,TimeSeconds,ThroughputMBps\n");
    }
    else
    {
        csv = fopen("results.csv", "a");
    }

    double totalTime = 0.0;
    double totalThroughput = 0.0;

    for (int run = 1; run <= repetitions; run++)
    {
        memcpy(buffer, originalBuffer, BUFFER_SIZE);

        struct AES_ctx ctx;
        struct timespec start, end;

        if(strcmp(mode, "ECB") == 0)
{
    clock_gettime(CLOCK_MONOTONIC, &start);

    if(threads == 1)
    {
        struct AES_ctx ctx;

        AES_init_ctx(&ctx, key);

        for(size_t i = 0; i < BUFFER_SIZE; i += 16)
        {
            AES_ECB_encrypt(&ctx, buffer + i);
        }
    }
else
{
    pthread_t tid[threads];

    ThreadData td[threads];

    size_t chunk = BUFFER_SIZE / threads;

    chunk = (chunk / 16) * 16;

    for(int t = 0; t < threads; t++)
    {
        td[t].buffer = buffer;

        td[t].start = t * chunk;

        if(t == threads - 1)
            td[t].length = BUFFER_SIZE - td[t].start;
        else
            td[t].length = chunk;

        memcpy(td[t].key, key, 16);

        pthread_create(
            &tid[t],
            NULL,
            ecb_worker,
            &td[t]);
    }

    for(int t = 0; t < threads; t++)
    {
        pthread_join(tid[t], NULL);
    }
}
    printf("First 16 encrypted bytes:\n");

for(int i=0;i<16;i++)
{
    printf("%02X", buffer[i]);
}

printf("\n");

    clock_gettime(CLOCK_MONOTONIC, &end);
}
   else if(strcmp(mode, "CTR") == 0)
{
    clock_gettime(CLOCK_MONOTONIC, &start);

    if(threads == 1)
    {
        struct AES_ctx ctx;

        AES_init_ctx_iv(&ctx, key, iv);

        AES_CTR_xcrypt_buffer(&ctx,
                              buffer,
                              BUFFER_SIZE);
    }
    else
    {
        pthread_t tid[threads];

        ThreadData td[threads];

        size_t chunk = BUFFER_SIZE / threads;

        chunk = (chunk / 16) * 16;

        for(int t = 0; t < threads; t++)
        {
            td[t].buffer = buffer;

            td[t].start = t * chunk;

            if(t == threads - 1)
                td[t].length = BUFFER_SIZE - td[t].start;
            else
                td[t].length = chunk;

            td[t].startBlock = td[t].start / 16;

            memcpy(td[t].key, key, 16);

            memcpy(td[t].iv, iv, 16);

            pthread_create(
                &tid[t],
                NULL,
                ctr_worker,
                &td[t]);
        }

        for(int t = 0; t < threads; t++)
            pthread_join(tid[t], NULL);
    }

    clock_gettime(CLOCK_MONOTONIC, &end);
}
        else
        {
            printf("Unknown AES mode.\n");
            printf("Supported modes: ECB CTR\n");

            fclose(csv);

            free(originalBuffer);
            free(buffer);

            return 1;
        }

        double elapsed =
            (end.tv_sec - start.tv_sec) +
            (end.tv_nsec - start.tv_nsec) / 1000000000.0;

        double throughput =
            (double)bufferMB / elapsed;

        totalTime += elapsed;
        totalThroughput += throughput;

        printf("Run %2d | Time: %.6f s | Throughput: %.2f MB/s\n",
               run,
               elapsed,
               throughput);

        fprintf(csv,
                "%s,%d,%d,%d,%.6f,%.2f\n",
                mode,
                threads,
                bufferMB,
                run,
                elapsed,
                throughput);
    }
    
    fclose(csv);

    printf("\n=====================================\n");
    printf("Average Results\n");
    printf("=====================================\n");

    printf("Average Time       : %.6f s\n",
           totalTime / repetitions);

    printf("Average Throughput : %.2f MB/s\n",
           totalThroughput / repetitions);

    printf("\nResults appended to results.csv\n");

    free(originalBuffer);
    free(buffer);

    return 0;
}