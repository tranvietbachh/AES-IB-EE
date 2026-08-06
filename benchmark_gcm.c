#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <pthread.h>

#include "aes.h"
#include "gcm.h"

typedef struct
{
    const unsigned char *key;
    unsigned char iv[12];
    size_t iv_len;

    const unsigned char *add;
    size_t add_len;

    const unsigned char *input;
    unsigned char *output;

    size_t length;

    unsigned char tag[16];
} ThreadData;
operation_result encryption (const unsigned char *key,
	const unsigned char *iv,
    size_t iv_len,
    const unsigned char *add,
    size_t add_len,
    const unsigned char *input,
    size_t length,
    unsigned char *output,
    unsigned char *tag,
    size_t tag_len) {

	void * context = gcm_init();
	if ( !context ) { 
		printf("malloc failed.\n");
		return OPERATION_FAIL;
	}
	
	operation_result flag = gcm_setkey(context, key, 128 );
	if ( OPERATION_FAIL == flag ) { return OPERATION_FAIL; }

	gcm_crypt_and_tag(context,
		iv, iv_len,
		add, add_len,
		input, length,
		output,
		tag, tag_len);

	gcm_free( context);

	return OPERATION_SUC;

}

operation_result decryption (const unsigned char *key,
	const unsigned char *iv,
    size_t iv_len,
    const unsigned char *add,
    size_t add_len,
    const unsigned char *tag,
    size_t tag_len,
    const unsigned char *input,
    size_t length,
    unsigned char *output ) {

	void * context = gcm_init();
	if ( !context ) { 
		printf("malloc failed.\n");
		return 0;
	}
	
	operation_result flag = gcm_setkey(context, key, 128);
	if ( OPERATION_FAIL == flag ) { return OPERATION_FAIL; }

	gcm_auth_decrypt( context,
		iv, iv_len,
		add, add_len,
		tag, tag_len,
		input, length,
		output);

	gcm_free( context);

	return OPERATION_SUC;

}
void *gcm_worker(void *arg)
{
    ThreadData *d = (ThreadData *)arg;

    encryption(
        d->key,
        d->iv,
        d->iv_len,
        d->add,
        d->add_len,
        d->input,
        d->length,
        d->output,
        d->tag,
        16);

    return NULL;
}
int main(int argc,char *argv[])
{
    if(argc!=4)
    {
        printf("Usage:\n");
        printf("./benchmark_gcm threads bufferMB repetitions\n");
        return 1;
    }

    int threads=atoi(argv[1]);
    int bufferMB=atoi(argv[2]);
    int repetitions=atoi(argv[3]);

    size_t length=(size_t)bufferMB*1024*1024;
	uint8_t *input=malloc(length);
uint8_t *output=malloc(length);

if(input==NULL||output==NULL)
{
    printf("Memory allocation failed.\n");
    return 1;
}

srand(42);

for(size_t i=0;i<length;i++)
    input[i]=rand()%256;
uint8_t key[16] =
{
    0x00,0x01,0x02,0x03,
    0x04,0x05,0x06,0x07,
    0x08,0x09,0x0A,0x0B,
    0x0C,0x0D,0x0E,0x0F
};

uint8_t iv[12] =
{
    0x00,0x01,0x02,0x03,
    0x04,0x05,0x06,0x07,
    0x08,0x09,0x0A,0x0B
};

size_t iv_len = 12;

uint8_t add[16] = {0};

size_t add_len = 0;
uint8_t tag[16];
size_t tag_len = 16;

double totalTime = 0.0;
FILE *csv;

csv = fopen("results_gcm.csv","a");

if(ftell(csv)==0)
{
    fprintf(csv,
        "Threads,BufferMB,Run,TimeSeconds,ThroughputMBps\n");
}

printf("=====================================\n");
printf("AES-GCM Benchmark\n");
printf("=====================================\n");
printf("Threads     : %d\n", threads);
printf("Buffer Size : %d MB\n", bufferMB);
printf("Runs        : %d\n\n", repetitions);

for(int run=1; run<=repetitions; run++)
{
    

    struct timespec start, end;

    clock_gettime(CLOCK_MONOTONIC, &start);

    pthread_t tid[threads];
ThreadData td[threads];

size_t chunk = length / threads;

/* Make every chunk a multiple of 16 bytes */
chunk = (chunk / 16) * 16;

size_t offset = 0;

for(int t=0;t<threads;t++)
{
    td[t].key = key;

    memcpy(td[t].iv, iv, 12);

/* Make every IV unique */
td[t].iv[11] ^= t;
    td[t].iv_len = iv_len;

    td[t].add = add;
    td[t].add_len = add_len;

    td[t].input = input + offset;
    td[t].output = output + offset;

    if(t == threads-1)
        td[t].length = length - offset;
    else
        td[t].length = chunk;

    pthread_create(
        &tid[t],
        NULL,
        gcm_worker,
        &td[t]);

    offset += chunk;
}

for(int t=0;t<threads;t++)
{
    pthread_join(tid[t],NULL);
}

    clock_gettime(CLOCK_MONOTONIC, &end);

    double elapsed =
        (end.tv_sec-start.tv_sec) +
        (end.tv_nsec-start.tv_nsec)/1000000000.0;

    double throughput =
        (double)bufferMB / elapsed;

    printf("Run %2d | Time: %.6f s | Throughput: %.2f MB/s\n",
            run,
            elapsed,
            throughput);
	fprintf(csv,
    "%d,%d,%d,%.6f,%.2f\n",
    threads,
    bufferMB,
    run,
    elapsed,
    throughput);

    totalTime += elapsed;
}

printf("\n=====================================\n");
printf("Average Results\n");
printf("=====================================\n");

printf("Average Time       : %.6f s\n",
        totalTime/repetitions);

printf("Average Throughput : %.2f MB/s\n",
        (double)bufferMB/(totalTime/repetitions));
fclose(csv);
free(input);
free(output);

return 0;

}
