#include <stdio.h>
#include <pthread.h>
#include <mycustomlib.h>
#include <math.h>

static void *worker(void *arg)
{
	(void)arg;
	return NULL;
}

int main(void) {
    const char *msg = "Hello World!";
    pthread_t thread;

    pthread_create(&thread, NULL, worker, NULL);
    pthread_join(thread, NULL);

    printf("%s\n", msg);
    printf("sqrt(2) = %f\n", sqrt(2.0));
    printf("mycustomlib: %s\n", mycustomlib_version());
    return 0;
}