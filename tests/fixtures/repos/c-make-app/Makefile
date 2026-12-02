CC = gcc
CFLAGS = -Wall -g $(shell pkg-config --cflags libxml-2.0)

LDFLAGS = -L/usr/local/lib
LDLIBS = -lssl -lcrypto -lz $(shell pkg-config --cflags libxml-2.0)

all: main

main: main.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o main main.o $(LDLIBS)

main.o: main.c
	$(CC) $(CFLAGS) -c main.c

clean:
	rm -f *.o main

.PHONY: all clean
